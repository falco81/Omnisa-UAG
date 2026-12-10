#!/usr/bin/env python3
"""
horizon_sessions.py - Omnissa Horizon session report with a built-in web UI.

Start the script, open the web UI, enter the Horizon Connection Server
credentials in the browser (optionally saving them), and browse sessions.
Default view: DISCONNECTED sessions that have been disconnected for more than
N days, sorted by that time (longest first). --filter-by / the "Filter by" box
switch the day limit to "since last connected" or "since logon" (Duration). Selected sessions (single or bulk, after filtering)
can be logged off or reset (VM power reset, VDI only) from the UI; every action
is written to horizon_sessions_audit.log next to the config file. Use
--read-only to disable actions, --debug / --debug-body to trace API calls.

Credentials entered in the UI can be saved to a JSON file in the directory the
script was started from (default: ./horizon_sessions.json). On the next start
the script connects automatically with the saved credentials.

The web server runs HTTPS by default with a self-signed certificate that is
generated on first start and kept next to the config file, so the browser
exception survives restarts. Use --cert/--key for your own certificate, or
--http for plain HTTP (not recommended: the Horizon password crosses the wire).

Requirements:
  pip install requests colorama cryptography

Examples:
  python horizon_sessions.py                         # https://127.0.0.1:8443/
  python horizon_sessions.py --listen 0.0.0.0 --web-user admin
  python horizon_sessions.py --no-web --days 30      # console, uses saved config
  python horizon_sessions.py --debug                 # trace every API call
  python horizon_sessions.py --debug-body --debug-file api_debug.log
"""

import argparse
import base64
import getpass
import hmac
import json
import os
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:
    import requests
    import urllib3
except ImportError:
    sys.exit("Missing dependency: pip install requests")

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init()
except ImportError:  # run without colours
    class _NoColor:
        def __getattr__(self, _):
            return ""
    Fore = Style = _NoColor()

PAGE_SIZE = 1000

# --------------------------------------------------------------------------- #
# Debug output for API calls (--debug / --debug-body)
# --------------------------------------------------------------------------- #
DEBUG = {"level": 0, "max": 2000, "file": None}
SECRET_KEYS = {"password", "access_token", "refresh_token", "id_token"}
_print_lock = threading.Lock()


def _redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if k in SECRET_KEYS else _redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(x) for x in obj]
    return obj


def debug(msg):
    if not DEBUG["level"]:
        return
    stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    line = f"{Fore.BLUE}[api {stamp}]{Style.RESET_ALL} {msg}"
    with _print_lock:
        print(line, file=sys.stderr, flush=True)
        if DEBUG["file"]:
            plain = line
            for code in (Fore.BLUE, Fore.GREEN, Fore.YELLOW, Fore.RED, Fore.CYAN, Fore.MAGENTA, Style.RESET_ALL, Style.DIM):
                if code:
                    plain = plain.replace(code, "")
            with open(DEBUG["file"], "a", encoding="utf-8") as f:
                f.write(plain + "\n")


def _short(data):
    text = data if isinstance(data, str) else json.dumps(_redact(data), ensure_ascii=False)
    limit = DEBUG["max"]
    return text if len(text) <= limit else text[:limit] + f"... [{len(text) - limit} more chars]"


def dbg_call(method, path, params, body, resp, elapsed, error=None):
    if not DEBUG["level"]:
        return
    q = ("?" + "&".join(f"{k}={v}" for k, v in params.items())) if params else ""
    ms = f"{elapsed * 1000:.0f} ms"
    if error is not None:
        debug(f"{Fore.RED}{method} {path}{q} -> {type(error).__name__}: {error} ({ms}){Style.RESET_ALL}")
        return
    colour = Fore.GREEN if resp.status_code < 300 else (Fore.YELLOW if resp.status_code < 500 else Fore.RED)
    extra = f"{len(resp.content) / 1024:.1f} KB"
    try:
        js = resp.json() if resp.content else None
    except ValueError:
        js = None
    if isinstance(js, list):
        extra += f", items={len(js)}"
    debug(f"{colour}{method} {path}{q} -> {resp.status_code} {resp.reason}{Style.RESET_ALL} ({ms}, {extra})")
    if resp.status_code >= 400 and DEBUG["level"] < 2:
        debug(f"   response: {_short(js if js is not None else resp.text)}")
    if DEBUG["level"] >= 2:
        if body is not None:
            debug(f"   request body: {_short(body)}")
        hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("set-cookie",)}
        debug(f"   response headers: {_short(hdrs)}")
        debug(f"   response body: {_short(js if js is not None else resp.text)}")


# --------------------------------------------------------------------------- #
# Horizon REST client
# --------------------------------------------------------------------------- #
class HorizonClient:
    def __init__(self, server, username, password, domain, verify=True, timeout=60):
        self.base = f"https://{server}/rest"
        self.username, self.password, self.domain = username, password, domain
        self.session = requests.Session()
        self.verify = verify  # passed per request: env CA vars would override session.verify
        self.timeout = timeout
        self.access_token = None
        self.refresh_token = None
        self._lock = threading.Lock()

    # -- low level call with optional debug output ------------------------- #
    def _call(self, method, path, body=None, params=None, auth=True):
        url = f"{self.base}{path}"
        headers = {}
        if auth:
            headers["Authorization"] = f"Bearer {self.access_token}"
        t0 = time.perf_counter()
        try:
            r = self.session.request(method, url, headers=headers, json=body, params=params,
                                     timeout=self.timeout, verify=self.verify)
        except requests.RequestException as e:
            dbg_call(method, path, params, body, None, time.perf_counter() - t0, error=e)
            raise
        dbg_call(method, path, params, body, r, time.perf_counter() - t0)
        return r

    def login(self):
        r = self._call("POST", "/login",
                       {"username": self.username, "password": self.password, "domain": self.domain},
                       auth=False)
        if r.status_code != 200:
            raise RuntimeError(f"Horizon login failed: HTTP {r.status_code} {r.text[:300]}")
        data = r.json()
        self.access_token = data["access_token"]
        self.refresh_token = data.get("refresh_token")

    def _refresh(self):
        if self.refresh_token:
            r = self._call("POST", "/refresh", {"refresh_token": self.refresh_token}, auth=False)
            if r.status_code == 200:
                self.access_token = r.json()["access_token"]
                return
        self.login()

    def logout(self):
        if self.refresh_token:
            try:
                self._call("POST", "/logout", {"refresh_token": self.refresh_token}, auth=False)
            except requests.RequestException:
                pass

    def _authed(self, method, path, body=None, params=None):
        for attempt in range(2):
            with self._lock:
                if not self.access_token:
                    self.login()
            r = self._call(method, path, body, params)
            if r.status_code == 401 and attempt == 0:
                debug(f"{Fore.YELLOW}401 on {path} -> refreshing access token and retrying{Style.RESET_ALL}")
                with self._lock:
                    self._refresh()
                continue
            return r
        raise RuntimeError(f"Unauthorized on {path}")

    def get(self, path, params=None):
        r = self._authed("GET", path, params=params)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    def post(self, path, body, params=None):
        r = self._authed("POST", path, body, params)
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else []

    def session_action(self, action, session_ids, forced=True, batch=50, delay=2.0):
        """POST /inventory/v1/sessions/action/{logoff|reset} in batches -> list of BulkItemResponseInfo.

        The API only *accepts* the request; the agent / vCenter do the work afterwards
        (asynchronously, throttled by the vCenter concurrency limits), so callers must verify.
        """
        params = {"forced": "true" if forced else "false"} if action == "logoff" else None
        results, batch = [], max(1, int(batch))
        total = (len(session_ids) + batch - 1) // batch
        for n, i in enumerate(range(0, len(session_ids), batch), 1):
            chunk = session_ids[i:i + batch]
            debug(f"{action} batch {n}/{total}: {len(chunk)} session(s)")
            try:
                res = self.post(f"/inventory/v1/sessions/action/{action}", chunk, params=params) or []
            except Exception as e:  # keep going with the next batch, report this one as failed
                res = [{"id": sid, "status_code": 0, "error_messages": [f"batch request failed: {e}"]} for sid in chunk]
            if isinstance(res, list):
                results.extend(res)
                bad = sum(1 for x in res if isinstance(x, dict) and not 200 <= int(x.get("status_code") or 0) < 300)
                debug(f"{action} batch {n}/{total}: response items={len(res)} not_ok={bad}")
            if n < total and delay > 0:
                time.sleep(delay)
        return results

    def session_states(self):
        """Current {session_id: state} straight from Horizon (used to verify actions)."""
        return {x.get("id"): x.get("session_state") for x in self.get_all("/inventory/v1/sessions")}

    def get_all(self, path):
        """Fetch every page of a paginated inventory endpoint."""
        items, page = [], 1
        while True:
            chunk = self.get(path, params={"page": page, "size": PAGE_SIZE}) or []
            items.extend(chunk)
            if len(chunk) < PAGE_SIZE or page > 500:
                return items
            page += 1


# --------------------------------------------------------------------------- #
# Data collection
# --------------------------------------------------------------------------- #
class SessionCollector:
    def __init__(self, client, resolve_users=True, threads=10, dump_dir=None):
        self.client = client
        self.dump_dir = dump_dir
        self.pool_info = []   # all desktop pools with session counts, for the UI
        self.resolve_users = resolve_users
        self.threads = threads
        self.user_cache = {}

    def _name_map(self, path, keys=("name",)):
        try:
            result = {}
            for obj in self.client.get_all(path):
                for k in keys:
                    if obj.get(k):
                        result[obj["id"]] = obj[k]
                        break
            return result
        except requests.HTTPError as e:
            print(f"{Fore.YELLOW}Warning: cannot read {path}: {e}{Style.RESET_ALL}", file=sys.stderr)
            return {}

    def _lookup_user(self, sid):
        if sid in self.user_cache:
            return self.user_cache[sid]
        name = sid
        try:
            u = self.client.get(f"/external/v1/ad-users-or-groups/{sid}")
            if u:
                login = u.get("login_name") or u.get("name") or sid
                dom = u.get("domain")
                name = f"{dom}\\{login}" if dom and "\\" not in login else login
                disp = u.get("display_name")
                if disp and disp not in (login, name) and not name.endswith("\\" + disp):
                    name = f"{name} ({disp})"
        except requests.RequestException:
            pass
        self.user_cache[sid] = name
        return name

    def _get_all_safe(self, path):
        try:
            return self.client.get_all(path)
        except requests.HTTPError as e:
            print(f"{Fore.YELLOW}Warning: cannot read {path}: {e}{Style.RESET_ALL}", file=sys.stderr)
            return []

    def _dump(self, name, data):
        if not self.dump_dir:
            return
        os.makedirs(self.dump_dir, exist_ok=True)
        path = os.path.join(self.dump_dir, f"{datetime.now():%Y%m%d_%H%M%S}_{name}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        debug(f"dumped {len(data) if isinstance(data, list) else 1} item(s) -> {path}")

    def _resolve_missing_pools(self, pool_objs, sessions, machine_objs):
        """Pools referenced by sessions/machines but missing in the pool list: look them up one by one."""
        known = {p["id"] for p in pool_objs}
        ref_s, ref_m = {}, {}
        for x in sessions:
            if x.get("desktop_pool_id"):
                ref_s[x["desktop_pool_id"]] = ref_s.get(x["desktop_pool_id"], 0) + 1
        for x in machine_objs:
            if x.get("desktop_pool_id"):
                ref_m[x["desktop_pool_id"]] = ref_m.get(x["desktop_pool_id"], 0) + 1
        missing = (set(ref_s) | set(ref_m)) - known
        debug(f"pools: listed={len(known)} referenced_by_sessions={len(ref_s)} "
              f"referenced_by_machines={len(ref_m)} missing_from_list={len(missing)}")
        for pid in sorted(missing):
            obj = None
            for ver in ("v1", "v2"):
                try:
                    obj = self.client.get(f"/inventory/{ver}/desktop-pools/{pid}")
                except requests.HTTPError:
                    obj = None
                if obj:
                    break
            note = f"resolved as '{obj.get('name')}'" if obj else "NOT readable by this account"
            print(f"{Fore.YELLOW}Pool {pid} ({ref_s.get(pid, 0)} sessions, {ref_m.get(pid, 0)} machines) "
                  f"is missing from /inventory/v1/desktop-pools: {note}{Style.RESET_ALL}", file=sys.stderr)
            pool_objs.append(obj if obj else {"id": pid, "name": f"unknown-pool-{pid[:8]}"})
        return pool_objs

    def collect(self):
        sessions = self.client.get_all("/inventory/v1/sessions")
        machine_objs = self._get_all_safe("/inventory/v1/machines")
        machines = {m["id"]: m.get("dns_name") or m.get("name") for m in machine_objs}
        rds = self._name_map("/inventory/v1/rds-servers", ("dns_name", "name"))
        pool_objs = self._get_all_safe("/inventory/v1/desktop-pools")
        farm_objs = self._get_all_safe("/inventory/v1/farms")
        farms = {f["id"]: f.get("display_name") or f.get("name") for f in farm_objs}
        for name, data in (("sessions", sessions), ("machines", machine_objs),
                           ("desktop_pools", pool_objs), ("farms", farm_objs)):
            self._dump(name, data)
        pool_objs = self._resolve_missing_pools(pool_objs, sessions, machine_objs)
        pools = {p["id"]: p.get("display_name") or p.get("name") for p in pool_objs}
        pool_ids = {p["id"]: p.get("name") or p.get("display_name") for p in pool_objs}

        def disc_timeout(pool):  # pool setting "Log off after disconnect" in minutes (None = never)
            ss = ((pool.get("settings") or {}).get("session_settings") or {})
            pol = ss.get("disconnected_session_timeout_policy")
            if pol == "IMMEDIATE":
                return 0
            if pol == "AFTER":
                return ss.get("disconnected_session_timeout_minutes")
            return None
        pool_timeout = {p["id"]: disc_timeout(p) for p in pool_objs}

        if self.resolve_users:
            sids = {s.get("user_id") for s in sessions if s.get("user_id")}
            sids -= set(self.user_cache)
            with ThreadPoolExecutor(max_workers=self.threads) as ex:
                list(ex.map(self._lookup_user, sids))

        now_ms = time.time() * 1000
        rows = []
        for s in sessions:
            start = s.get("start_time")
            disc = s.get("disconnected_time")
            client = s.get("client_data") or {}
            gw = s.get("security_gateway_data") or {}
            machine_id = s.get("machine_id")
            rds_id = s.get("rds_server_id")
            pool_id = s.get("desktop_pool_id")
            last_ms = s.get("last_session_duration_ms")
            # Start of the current/last connection period (logon or later reconnect):
            #   connected    -> now - duration of current connection
            #   disconnected -> disconnect time - duration of last connection
            last_conn = None
            if last_ms is not None:
                if s.get("session_state") == "CONNECTED":
                    last_conn = int(now_ms - last_ms)
                elif disc:
                    last_conn = int(disc - last_ms)
            if last_conn is None or (start and last_conn < start):
                last_conn = start
            sid = s.get("user_id")
            rows.append({
                "id": s.get("id"),
                "user": self.user_cache.get(sid, sid) if sid else "",
                "pool": pools.get(pool_id, pool_id or ""),
                "pool_id": pool_ids.get(pool_id, pool_id or ""),
                "pool_disc_timeout_min": pool_timeout.get(pool_id),
                "farm": farms.get(s.get("farm_id"), s.get("farm_id") or ""),
                "machine": machines.get(machine_id) or rds.get(rds_id) or machine_id or rds_id or "",
                "session_type": s.get("session_type", ""),
                "resettable": bool(machine_id) and s.get("session_type", "DESKTOP") == "DESKTOP" and not rds_id,
                "state": s.get("session_state", ""),
                "protocol": s.get("session_protocol", ""),
                "client_name": client.get("name", ""),
                "client_address": client.get("address", ""),
                "client_type": client.get("type", ""),
                "client_version": client.get("version", ""),
                "gateway": gw.get("domain_name") or gw.get("address") or "",
                "agent_version": s.get("agent_version", ""),
                "start_time": start,
                "disconnected_time": disc,
                "last_connected_time": last_conn,
                "reconnected": bool(start and last_conn and last_conn - start > 60000),
                "duration_s": int((now_ms - start) / 1000) if start else None,
                # only meaningful while the session is actually disconnected
                "disconnected_for_s": int((now_ms - disc) / 1000)
                if disc and s.get("session_state") != "CONNECTED" else None,
                "overdue": bool(disc and s.get("session_state") != "CONNECTED"
                                and pool_timeout.get(pool_id) is not None
                                and (now_ms - disc) / 60000 > pool_timeout[pool_id] + 15),
                "since_last_connected_s": int((now_ms - last_conn) / 1000) if last_conn else None,
                "last_session_s": int(s["last_session_duration_ms"] / 1000)
                if s.get("last_session_duration_ms") else None,
                "idle_s": int(s["idle_duration"]) * 60 if isinstance(s.get("idle_duration"), (int, float)) else None,
            })
        counts = {}
        for r in rows:
            counts[r["pool_id"]] = counts.get(r["pool_id"], 0) + 1
        self.pool_info = sorted(
            [{"name": pool_ids[p["id"]], "display_name": pools[p["id"]], "sessions": counts.get(pool_ids[p["id"]], 0),
              "disc_timeout_min": pool_timeout.get(p["id"]), "enabled": p.get("enabled")} for p in pool_objs],
            key=lambda x: x["name"] or "")
        return rows


class Cache:
    """Thread-safe cache so many browsers do not hammer the Connection Server."""

    def __init__(self, collector, ttl):
        self.collector, self.ttl = collector, ttl
        self.rows, self.fetched_at, self.error = [], 0.0, None
        self._lock = threading.Lock()

    def get(self, force=False):
        with self._lock:
            if force or not self.fetched_at or time.time() - self.fetched_at > self.ttl:
                try:
                    self.rows = self.collector.collect()
                    self.fetched_at = time.time()
                    self.error = None
                except Exception as e:  # keep serving stale data on failure
                    self.error = str(e)
                    print(f"{Fore.RED}Refresh failed: {e}{Style.RESET_ALL}", file=sys.stderr)
            return self.rows, self.fetched_at, self.error


def invalidate(cache):
    with cache._lock:
        cache.fetched_at = 0.0


# What "older than N days" is measured on
FILTER_BY = {
    "disconnected": ("disconnected_for_s", "disconnected for more than"),
    "last_connected": ("since_last_connected_s", "last connected more than"),
    "logon": ("duration_s", "logged on more than"),
}


def filter_rows(rows, min_days, state="DISCONNECTED", by="disconnected"):
    key = FILTER_BY.get(by, FILTER_BY["disconnected"])[0]
    limit = min_days * 86400
    out = [r for r in rows
           if (state == "ALL" or r["state"] == state)
           and (limit <= 0 or (r[key] is not None and r[key] >= limit))]
    return sorted(out, key=lambda r: (r[key] is not None, r[key] or 0, r["duration_s"] or 0), reverse=True)


# --------------------------------------------------------------------------- #
# Console output
# --------------------------------------------------------------------------- #
def fmt_duration(seconds):
    if seconds is None:
        return ""
    d, rem = divmod(int(seconds), 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d}d {h:02d}h {m:02d}m" if d else f"{h}h {m:02d}m"


def fmt_ts(ms):
    if not ms:
        return ""
    return datetime.fromtimestamp(ms / 1000).strftime("%Y-%m-%d %H:%M")


def print_console(rows, min_days, state, by="disconnected"):
    metric, text = FILTER_BY.get(by, FILTER_BY["disconnected"])
    cols = [("User", "user"), ("Machine", "machine"), ("Pool", "pool_id"),
            ("Client", "client_name"), ("Ver", "client_version"),
            ("Start", "start_time"), ("Last conn.", "last_connected_time"), ("Duration", "duration_s"),
            ("Disc. since", "disconnected_time"), ("Disc. for", "disconnected_for_s"), ("State", "state")]

    def cell(r, key):
        v = r[key]
        if key in ("start_time", "disconnected_time", "last_connected_time"):
            return fmt_ts(v)
        if key.endswith("_s"):
            return fmt_duration(v)
        return str(v or "")

    table = [[cell(r, k) for _, k in cols] for r in rows]
    widths = [min(40, max([len(h)] + [len(t[i]) for t in table])) for i, (h, _) in enumerate(cols)]

    print(f"\n{Style.BRIGHT}{Fore.CYAN}Horizon sessions | state={state} | "
          f"{text} {min_days:g} days | {len(rows)} sessions{Style.RESET_ALL}\n")
    print(Style.BRIGHT + "  ".join(h.ljust(w) for (h, _), w in zip(cols, widths)) + Style.RESET_ALL)
    print("-" * (sum(widths) + 2 * (len(widths) - 1)))
    for r, t in zip(rows, table):
        days = (r[metric] or 0) / 86400
        colour = Fore.RED if days >= 2 * max(min_days, 1) else Fore.YELLOW
        if r["state"] == "CONNECTED":
            colour = Fore.GREEN
        print(colour + "  ".join(v[:w].ljust(w) for v, w in zip(t, widths)) + Style.RESET_ALL)

    by_pool = {}
    for r in rows:
        by_pool[r["pool_id"] or "-"] = by_pool.get(r["pool_id"] or "-", 0) + 1
    if by_pool:
        print(f"\n{Style.BRIGHT}Per pool:{Style.RESET_ALL}")
        for p, c in sorted(by_pool.items(), key=lambda x: -x[1]):
            print(f"  {Fore.CYAN}{p:<40}{Style.RESET_ALL} {c}")
    print()


# --------------------------------------------------------------------------- #
# Saved configuration (JSON in the start directory)
# --------------------------------------------------------------------------- #
CONFIG_FIELDS = ("server", "domain", "username", "password", "insecure", "ca_bundle")


def load_config(path):
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
        return {k: cfg.get(k) for k in CONFIG_FIELDS}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        print(f"{Fore.YELLOW}Warning: cannot read {path}: {e}{Style.RESET_ALL}", file=sys.stderr)
        return {}


def save_config(path, cfg):
    data = {k: cfg.get(k) for k in CONFIG_FIELDS}
    data["saved_at"] = datetime.now().isoformat(timespec="seconds")
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # owner-only where supported
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


class AppState:
    """Holds the current Horizon connection; replaced when the user logs in from the UI."""

    def __init__(self, config_path, cache_ttl, resolve_users, read_only=False, dump_dir=None,
                 batch=None, batch_delay=None):
        self.batch = batch or {"logoff": 50, "reset": 20}
        self.batch_delay = batch_delay or {"logoff": 2.0, "reset": 10.0}
        self.dump_dir = dump_dir
        self.read_only = read_only
        self.audit_path = os.path.join(os.path.dirname(os.path.abspath(config_path)), "horizon_sessions_audit.log")
        self.config_path = config_path
        self.cache_ttl = cache_ttl
        self.resolve_users = resolve_users
        self.lock = threading.Lock()
        self.client = None
        self.cache = None
        self.info = {}
        self.last_error = None

    def connect(self, cfg):
        if cfg.get("insecure"):
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        verify = cfg.get("ca_bundle") or (not cfg.get("insecure"))
        client = HorizonClient(cfg["server"], cfg["username"], cfg["password"], cfg["domain"], verify=verify)
        client.login()  # raises on failure
        cache = Cache(SessionCollector(client, resolve_users=self.resolve_users, dump_dir=self.dump_dir), self.cache_ttl)
        with self.lock:
            old = self.client
            self.client, self.cache = client, cache
            self.info = {k: cfg.get(k) for k in ("server", "domain", "username", "insecure", "ca_bundle")}
            self.last_error = None
        if old:
            old.logout()
        print(f"{Fore.GREEN}Connected to {cfg['server']} as {cfg['domain']}\\{cfg['username']}{Style.RESET_ALL}")

    def disconnect(self):
        with self.lock:
            old, self.client, self.cache = self.client, None, None
        if old:
            old.logout()

    def audit(self, line):
        stamp = datetime.now().isoformat(timespec="seconds")
        try:
            with open(self.audit_path, "a", encoding="utf-8") as f:
                f.write(f"{stamp} {line}\n")
        except OSError as e:
            print(f"{Fore.YELLOW}Audit log write failed: {e}{Style.RESET_ALL}", file=sys.stderr)

    def status(self):
        saved = load_config(self.config_path)
        with self.lock:
            return {
                "connected": self.client is not None,
                "read_only": self.read_only,
                "connection": self.info if self.client else None,
                "last_error": self.last_error,
                "config_file": os.path.abspath(self.config_path),
                "saved": {k: saved.get(k) for k in ("server", "domain", "username", "insecure", "ca_bundle")}
                if saved else None,
                "saved_has_password": bool(saved.get("password")),
            }


# --------------------------------------------------------------------------- #
# Web UI
# --------------------------------------------------------------------------- #
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Horizon sessions</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#6b7280;--line:#e5e7eb;--acc:#0b6bcb;--red:#c62828;--amb:#b26a00;--grn:#2e7d32}
@media(prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1c2027;--fg:#e6e8eb;--mut:#9aa1ab;--line:#2c313a;--acc:#5aa9ff;--red:#ff6b6b;--amb:#ffb547;--grn:#6bd17a}}
*{box-sizing:border-box}body{margin:0;font:14px/1.4 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:12px 24px;display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end;border-bottom:1px solid var(--line);background:var(--card);position:sticky;top:0;z-index:2}
h1{font-size:18px;margin:0 16px 4px 0}
label{color:var(--mut);font-size:12px;display:flex;flex-direction:column;gap:2px}
label.chk{flex-direction:row;align-items:center;gap:6px;font-size:13px;color:var(--fg)}
input,select,button{font:inherit;padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
button{cursor:pointer;background:var(--acc);color:#fff;border:none}button.sec{background:transparent;color:var(--acc);border:1px solid var(--acc)}
button:disabled{opacity:.6;cursor:wait}
main{padding:16px 24px}
.conn{margin-left:auto;font-size:12px;color:var(--mut);text-align:right}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:140px}
.stat b{display:block;font-size:20px}.stat span{color:var(--mut);font-size:12px}
.err{color:var(--red);margin-bottom:8px;white-space:pre-wrap}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}
th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{cursor:pointer;user-select:none;font-size:12px;color:var(--mut);position:sticky;top:0;background:var(--card)}
th.sorted::after{content:attr(data-dir);margin-left:4px}
tr:hover td{background:rgba(127,127,127,.08)}
.d-red{color:var(--red);font-weight:600}td[title]{cursor:help}.d-amb{color:var(--amb)}.s-CONNECTED{color:var(--grn)}
.muted{color:var(--mut);font-size:12px}
.wrap{overflow:auto;max-height:calc(100vh - 270px)}
.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px;padding:8px 12px;background:var(--card);border:1px solid var(--line);border-radius:8px}
button.danger{background:var(--red)}button.reset{background:#8e24aa}button.danger:disabled{opacity:.4;cursor:not-allowed}
td.cb,th.cb{width:28px;text-align:center;padding:4px}
tr.sel td{background:rgba(11,107,203,.10)}
.result{font-size:13px;white-space:pre-wrap}.ok{color:var(--grn)}.bad{color:var(--red)}
#login{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;align-items:center;justify-content:center;z-index:10}
#login .box{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:24px;width:min(440px,92vw);display:flex;flex-direction:column;gap:10px}
#login h2{margin:0 0 4px;font-size:18px}
.row{display:flex;gap:8px;justify-content:flex-end;margin-top:6px}
.warn{font-size:12px;color:var(--amb)}
</style></head><body>
<header>
  <h1>Horizon sessions</h1>
  <label>Filter by<select id="by" title="What the day limit is measured on">
    <option value="disconnected">Disconnected for</option>
    <option value="last_connected">Since last connected</option>
    <option value="logon">Since logon (Duration)</option></select></label>
  <label>More than (days)<input id="days" type="number" min="0" step="1" style="width:80px"></label>
  <label>State<select id="state"><option>DISCONNECTED</option><option>CONNECTED</option><option>ALL</option></select></label>
  <label>Pool<select id="pool"><option value="">All pools</option></select></label>
  <label>Search<input id="q" placeholder="user, machine, client..." style="width:200px"></label>
  <label>Auto refresh<select id="auto"><option value="0">Off</option><option value="60">1 min</option><option value="300">5 min</option><option value="900">15 min</option></select></label>
  <button id="reload">Reload from Horizon</button>
  <button id="csv" class="sec">Export CSV</button>
  <div class="conn"><div id="connInfo">Not connected</div><div id="ts"></div>
    <a href="#" id="openLogin">Connection settings</a></div>
</header>
<main>
  <div class="err" id="err"></div>
  <div class="stats" id="stats"></div>
  <div class="actions" id="actions">
    <b id="selCount">0 selected</b>
    <button class="sec" id="selAll">Select all filtered</button>
    <button class="sec" id="selNone">Clear selection</button>
    <label class="chk" title="Without force, Horizon only logs off sessions that are not locked. Disconnected sessions are usually locked."><input type="checkbox" id="forced" checked> Forced logoff (also locked sessions)</label>
    <button class="danger" id="logoff" disabled>Log off selected</button>
    <button class="danger reset" id="reset" disabled title="Hard power reset of the virtual machine (VDI desktops only)">Reset selected</button>
    <span class="result" id="result"></span>
  </div>
  <div class="wrap"><table><thead><tr id="head"></tr></thead><tbody id="body"></tbody></table></div>
</main>

<div id="login"><form class="box" id="loginForm" autocomplete="on">
  <h2>Connect to Horizon</h2>
  <label>Connection Server (FQDN)<input id="f_server" required placeholder="cs01.example.local"></label>
  <label>Domain (NetBIOS)<input id="f_domain" required></label>
  <label>Username<input id="f_user" required autocomplete="username"></label>
  <label>Password<input id="f_pass" type="password" autocomplete="current-password"></label>
  <div class="muted" id="savedHint"></div>
  <label>CA bundle path on the server (optional)<input id="f_ca" placeholder="C:\certs\ca.pem"></label>
  <label class="chk"><input type="checkbox" id="f_insecure"> Do not verify Connection Server certificate</label>
  <label class="chk"><input type="checkbox" id="f_save" checked> Save connection settings</label>
  <label class="chk"><input type="checkbox" id="f_savepw"> Also save password</label>
  <div class="warn">The password is stored in plain text in <span id="cfgFile"></span>. Use a dedicated service account and protect the folder.</div>
  <div class="err" id="loginErr"></div>
  <div class="row">
    <button type="button" class="sec" id="forget">Delete saved settings</button>
    <button type="button" class="sec" id="cancel">Cancel</button>
    <button type="submit" id="connectBtn">Connect</button>
  </div>
</form></div>

<script>
const COLS=[["user","User"],["machine","Machine"],["pool_id","Pool"],["farm","Farm"],["session_type","Type"],["state","State"],
["protocol","Protocol"],["client_name","Client"],["client_address","Client IP"],["client_type","Client OS"],["client_version","Client ver"],
["agent_version","Agent ver"],["gateway","Gateway"],["start_time","Logon (start)"],["last_connected_time","Last connected"],["duration_s","Duration"],
["disconnected_time","Disconnected at"],["disconnected_for_s","Disconnected for"],["pool_disc_timeout_min","Pool logoff after disc."],["last_session_s","Last session"]];
const BY_KEY={disconnected:"disconnected_for_s",last_connected:"last_connected_time",logon:"duration_s"};
let data=[],sortKey="disconnected_for_s",sortDir=-1,timer=null,status=null;const sel=new Set();
const $=id=>document.getElementById(id);
$("days").value=__DEFAULT_DAYS__;$("state").value="__DEFAULT_STATE__";$("by").value="__DEFAULT_BY__";
sortKey=BY_KEY[$("by").value];sortDir=sortKey==="last_connected_time"?1:-1;
function dur(s){if(s==null)return"";const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);
 return d?`${d}d ${String(h).padStart(2,"0")}h ${String(m).padStart(2,"0")}m`:`${h}h ${String(m).padStart(2,"0")}m`}
function ts(ms){return ms?new Date(ms).toLocaleString():""}
function fmt(k,v){if(k==="pool_disc_timeout_min")return v==null?"never":v===0?"immediately":dur(v*60);if(k.endsWith("_s"))return dur(v);if(k.endsWith("_time"))return ts(v);return v??""}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}
async function post(url,body){const r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body||{})});
  const j=await r.json().catch(()=>({error:"HTTP "+r.status}));if(!r.ok)throw new Error(j.error||("HTTP "+r.status));return j}

async function refreshStatus(){
  status=await (await fetch("api/status")).json();
  const c=status.connection;
  $("connInfo").textContent=status.connected?`Connected: ${c.domain}\\${c.username} @ ${c.server}`:"Not connected";
  $("cfgFile").textContent=status.config_file;
  return status;
}
function openLogin(){
  const s=status.saved||{},c=status.connection||{};
  $("f_server").value=c.server||s.server||"";$("f_domain").value=c.domain||s.domain||"";$("f_user").value=c.username||s.username||"";
  $("f_ca").value=c.ca_bundle||s.ca_bundle||"";$("f_insecure").checked=!!(c.insecure??s.insecure);
  $("f_pass").value="";$("f_savepw").checked=status.saved_has_password;
  $("savedHint").textContent=status.saved_has_password?"Leave password empty to use the saved one.":"";
  $("loginErr").textContent=status.last_error||"";$("cancel").style.display=status.connected?"":"none";
  $("login").style.display="flex";($("f_server").value?$("f_pass"):$("f_server")).focus();
}
$("loginForm").onsubmit=async e=>{e.preventDefault();$("connectBtn").disabled=true;$("connectBtn").textContent="Connecting...";$("loginErr").textContent="";
  try{await post("api/connect",{server:$("f_server").value.trim(),domain:$("f_domain").value.trim(),username:$("f_user").value.trim(),
      password:$("f_pass").value,ca_bundle:$("f_ca").value.trim()||null,insecure:$("f_insecure").checked,
      save:$("f_save").checked,save_password:$("f_savepw").checked});
    $("login").style.display="none";await refreshStatus();load(true);
  }catch(err){$("loginErr").textContent=err.message}
  $("connectBtn").disabled=false;$("connectBtn").textContent="Connect"};
$("cancel").onclick=()=>$("login").style.display="none";
$("forget").onclick=async()=>{if(!confirm("Delete saved settings file?"))return;await post("api/forget");await refreshStatus();openLogin()};
$("openLogin").onclick=e=>{e.preventDefault();openLogin()};

async function load(force){
  if(!status||!status.connected){openLogin();return}
  const p=new URLSearchParams({days:$("days").value||0,state:$("state").value,by:$("by").value});if(force)p.set("refresh","1");
  $("reload").disabled=true;$("reload").textContent="Loading...";
  try{const r=await fetch("api/sessions?"+p);const j=await r.json();
    if(r.status===409){await refreshStatus();openLogin();return}
    data=j.sessions||[];const ids=new Set(data.map(r=>r.id));[...sel].forEach(id=>{if(!ids.has(id))sel.delete(id)});$("err").textContent=j.error?("Last refresh failed: "+j.error):"";
    $("ts").textContent=j.fetched_at?("Data from "+new Date(j.fetched_at*1000).toLocaleTimeString()+" | sessions in pod: "+j.total):"";
    const cur=$("pool").value,shown={};data.forEach(r=>shown[r.pool_id]=(shown[r.pool_id]||0)+1);
    const plist=(j.pools||[]).map(p=>p.name);Object.keys(shown).filter(p=>p&&!plist.includes(p)).forEach(p=>(j.pools=j.pools||[]).push({name:p,sessions:shown[p]}));
    $("pool").innerHTML=`<option value="">All pools (${(j.pools||[]).length})</option>`+(j.pools||[]).map(p=>
      `<option value="${esc(p.name)}">${esc(p.name)}${p.display_name&&p.display_name!==p.name?" - "+esc(p.display_name):""} (${shown[p.name]||0}/${p.sessions})${p.enabled===false?" [disabled]":""}</option>`).join("");
    $("pool").value=(j.pools||[]).some(p=>p.name===cur)?cur:"";
    render();
  }catch(e){$("err").textContent="Request failed: "+e}
  finally{$("reload").disabled=false;$("reload").textContent="Reload from Horizon"}
}
function view(){
  const q=$("q").value.toLowerCase(),pool=$("pool").value;
  let rows=data.filter(r=>(!pool||r.pool_id===pool)&&(!q||COLS.some(([k])=>String(r[k]??"").toLowerCase().includes(q))));
  return rows.sort((a,b)=>{const x=a[sortKey],y=b[sortKey];if(x==y)return 0;if(x==null)return 1;if(y==null)return -1;return(x>y?1:-1)*sortDir});
}
function render(){
  const rows=view(),days=+$("days").value||0;
  const allSel=rows.length&&rows.every(r=>sel.has(r.id));
  $("head").innerHTML=`<th class="cb"><input type="checkbox" id="cbAll" title="Select all filtered" ${allSel?"checked":""}></th>`+
    COLS.map(([k,l])=>`<th data-k="${k}" class="${k===sortKey?"sorted":""}" data-dir="${sortDir<0?"\u25BC":"\u25B2"}">${l}</th>`).join("");
  $("body").innerHTML=rows.map(r=>`<tr class="${sel.has(r.id)?"sel":""}"><td class="cb"><input type="checkbox" data-id="${esc(r.id)}" ${sel.has(r.id)?"checked":""}></td>`+COLS.map(([k])=>{let c="",t="";
    if(k==="last_connected_time"&&r.reconnected)t=' title="Reconnected after logon"';
    const mk=$("by").value==="last_connected"?"since_last_connected_s":BY_KEY[$("by").value];
    if(k===BY_KEY[$("by").value]){const d=(r[mk]||0)/86400;c=days>0&&d>=2*days?"d-red":"d-amb"}
    if(k==="state")c="s-"+r[k];
    if(k==="disconnected_for_s"&&r.overdue){c="d-red";t=' title="Disconnected longer than the pool logoff-after-disconnect timeout"'}return `<td class="${c}"${t}>${esc(fmt(k,r[k]))}${k==="last_connected_time"&&r.reconnected?" \u21BB":""}${k==="disconnected_for_s"&&r.overdue?" \u26A0":""}</td>`}).join("")+"</tr>").join("");
  const max=rows.length?Math.max(...rows.map(r=>r.duration_s||0)):0;
  $("stats").innerHTML=[["Sessions shown",rows.length],["Distinct users",new Set(rows.map(r=>r.user)).size],["Longest",dur(max)],
    ["Pools",new Set(rows.map(r=>r.pool_id)).size],["Over pool timeout \u26A0",rows.filter(r=>r.overdue).length]].map(([l,v])=>`<div class="stat"><b>${v}</b><span>${l}</span></div>`).join("");
  document.querySelectorAll("th[data-k]").forEach(th=>th.onclick=()=>{const k=th.dataset.k;sortDir=k===sortKey?-sortDir:-1;sortKey=k;render()});
  $("cbAll").onclick=e=>{rows.forEach(r=>e.target.checked?sel.add(r.id):sel.delete(r.id));render()};
  document.querySelectorAll("td.cb input").forEach(cb=>cb.onclick=()=>{cb.checked?sel.add(cb.dataset.id):sel.delete(cb.dataset.id);
    cb.closest("tr").classList.toggle("sel",cb.checked);updateSel()});
  updateSel();
}
function updateSel(){
  const ro=status&&status.read_only;
  $("actions").style.display=ro?"none":"flex";
  $("selCount").textContent=sel.size+" selected";$("logoff").disabled=$("reset").disabled=!sel.size;
  $("logoff").textContent=sel.size?`Log off selected (${sel.size})`:"Log off selected";
  $("reset").textContent=sel.size?`Reset selected (${sel.size})`:"Reset selected";
}
$("selAll").onclick=()=>{view().forEach(r=>sel.add(r.id));render()};
$("selNone").onclick=()=>{sel.clear();render()};
async function runAction(action){
  const rows=data.filter(r=>sel.has(r.id));if(!rows.length)return;
  const isReset=action==="reset",forced=$("forced").checked,conn=rows.filter(r=>r.state==="CONNECTED").length;
  const skip=isReset?rows.filter(r=>!r.resettable).length:0;
  const what=isReset?"RESET the virtual machine(s) of":`Log off${forced?" (FORCED)":""}`;
  let msg=`${what} ${rows.length} session(s)?\n\n`+rows.slice(0,15).map(r=>`${r.user}  |  ${r.machine}  |  ${r.state}`).join("\n")+
    (rows.length>15?`\n... and ${rows.length-15} more`:"")+
    (isReset?"\n\nReset = hard power reset of the VM, like pressing the reset button. Unsaved work is lost and the session ends.":"")+
    (skip?`\n${skip} RDS/application session(s) will be skipped (reset works only for VDI desktops).`:"")+
    (conn?`\n\nWARNING: ${conn} of them are CONNECTED - users will lose unsaved work.`:"");
  if(!confirm(msg))return;
  if(isReset||rows.length>10||conn){const t=prompt(`Type ${rows.length} to confirm ${action} of ${rows.length} session(s):`);if(t===null||t.trim()!==String(rows.length))return}
  $("logoff").disabled=$("reset").disabled=true;$("result").className="result";$("result").textContent=(isReset?"Resetting":"Logging off")+"...";
  try{const j=await post("api/action",{action,ids:rows.map(r=>r.id),forced});
    const bad=j.results.filter(x=>!x.ok);
    $("result").className="result "+(bad.length?"bad":"ok");
    $("result").textContent=`${isReset?"Reset":"Logoff"} sent: ${j.results.length-bad.length} OK, ${bad.length} failed.`+
      (bad.length?"\n"+bad.slice(0,10).map(x=>`${x.user} @ ${x.machine}: ${x.error}`).join("\n"):"");
    sel.clear();bad.forEach(x=>sel.add(x.id));
    const accepted=j.results.filter(x=>x.ok);
    if(accepted.length)verify(action,accepted,$("result").textContent);
  }catch(e){$("result").className="result bad";$("result").textContent=`${isReset?"Reset":"Logoff"} failed: `+e.message}
  updateSel();
}
// Horizon only accepts the request; poll until the sessions are really gone
async function verify(action,items,head){
  const ids=items.map(x=>x.id),max=action==="reset"?40:24;   // ~10 / 6 minutes at 15 s
  for(let i=1;i<=max;i++){
    await new Promise(r=>setTimeout(r,15000));
    let j;try{j=await post("api/verify",{ids})}catch(e){continue}
    const rem=Object.keys(j.remaining),done=ids.length-rem.length;
    $("result").className="result "+(rem.length?"":"ok");
    $("result").textContent=`${head}\nVerification ${i}/${max}: ${done}/${ids.length} session(s) gone`+
      (rem.length?`, ${rem.length} still present (${[...new Set(Object.values(j.remaining))].join(", ")})`:" - done.");
    if(!rem.length){load(true);return}
  }
  const j=await post("api/verify",{ids}).catch(()=>({remaining:{}}));const rem=Object.keys(j.remaining||{});
  rem.forEach(id=>sel.add(id));load(true);
  const byId=Object.fromEntries(items.map(x=>[x.id,x]));
  $("result").className="result bad";
  $("result").textContent=`${head}\nAfter waiting, ${rem.length} of ${ids.length} session(s) still exist - they are selected again so you can retry:\n`+
    rem.slice(0,10).map(id=>`${byId[id].user} @ ${byId[id].machine} (${j.remaining[id]})`).join("\n")+(rem.length>10?"\n...":"");
}
$("logoff").onclick=()=>runAction("logoff");
$("reset").onclick=()=>runAction("reset");
function csv(){
  const rows=view(),lines=[COLS.map(c=>c[1]).join(";")].concat(rows.map(r=>COLS.map(([k])=>'"'+String(fmt(k,r[k])).replace(/"/g,'""')+'"').join(";")));
  const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\ufeff"+lines.join("\n")],{type:"text/csv"}));
  a.download="horizon_sessions_"+new Date().toISOString().slice(0,10)+".csv";a.click();
}
$("reload").onclick=()=>load(true);$("csv").onclick=csv;
$("days").onchange=$("state").onchange=()=>load(false);
$("by").onchange=()=>{sortKey=BY_KEY[$("by").value];sortDir=sortKey==="last_connected_time"?1:-1;load(false)};$("q").oninput=$("pool").onchange=render;
$("auto").onchange=()=>{clearInterval(timer);const s=+$("auto").value;if(s)timer=setInterval(()=>load(true),s*1000)};
refreshStatus().then(()=>load(false));
</script></body></html>"""


def make_handler(app, default_days, default_state, default_by, web_user, web_password):
    page = (HTML_PAGE.replace("__DEFAULT_DAYS__", str(int(default_days)))
                     .replace("__DEFAULT_STATE__", default_state)
                     .replace("__DEFAULT_BY__", default_by)).encode("utf-8")
    expected = None
    if web_user:
        expected = "Basic " + base64.b64encode(f"{web_user}:{web_password}".encode()).decode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "HorizonSessions/4.0"

        def log_message(self, fmt, *args):
            sys.stderr.write(f"{Fore.BLUE}[web]{Style.RESET_ALL} {self.address_string()} {fmt % args}\n")

        def _authorized(self):
            if not expected:
                return True
            got = self.headers.get("Authorization", "")
            if hmac.compare_digest(got.encode(), expected.encode()):
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Horizon sessions"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def _send(self, code, body, ctype="application/json"):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._authorized():
                return
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                return self._send(200, page, "text/html; charset=utf-8")
            if url.path == "/api/status":
                return self._send(200, app.status())
            if url.path == "/api/sessions":
                with app.lock:
                    cache = app.cache
                if not cache:
                    return self._send(409, {"error": "Not connected"})
                qs = parse_qs(url.query)
                try:
                    days = float(qs.get("days", [default_days])[0])
                except ValueError:
                    days = default_days
                state = qs.get("state", [default_state])[0].upper()
                if state not in ("DISCONNECTED", "CONNECTED", "ALL"):
                    state = default_state
                by = qs.get("by", [default_by])[0]
                if by not in FILTER_BY:
                    by = default_by
                rows, fetched_at, error = cache.get(force=qs.get("refresh", ["0"])[0] == "1")
                return self._send(200, {"sessions": filter_rows(rows, days, state, by),
                                        "pools": cache.collector.pool_info,
                                        "total": len(rows), "fetched_at": fetched_at, "error": error})
            self._send(404, {"error": "Not found"})

        def do_POST(self):
            if not self._authorized():
                return
            # JSON-only POSTs: a cross-site form cannot send this content type without CORS preflight
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(415, {"error": "Content-Type must be application/json"})
            try:
                length = min(int(self.headers.get("Content-Length", 0)), 65536)
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, {"error": "Invalid JSON"})
            path = urlparse(self.path).path

            if path == "/api/connect":
                cfg = {k: body.get(k) for k in CONFIG_FIELDS}
                for k in ("server", "domain", "username"):
                    cfg[k] = (cfg.get(k) or "").strip()
                    if not cfg[k]:
                        return self._send(400, {"error": f"Missing {k}"})
                cfg["insecure"] = bool(cfg.get("insecure"))
                if not cfg.get("password"):  # reuse saved password for the same account
                    saved = load_config(app.config_path)
                    if all(saved.get(k) == cfg[k] for k in ("server", "domain", "username")):
                        cfg["password"] = saved.get("password")
                if not cfg.get("password"):
                    return self._send(400, {"error": "Password is required"})
                try:
                    app.connect(cfg)
                except Exception as e:
                    app.last_error = str(e)
                    return self._send(502, {"error": f"Login failed: {e}"})
                if body.get("save"):
                    to_save = dict(cfg)
                    if not body.get("save_password"):
                        to_save["password"] = None
                    try:
                        save_config(app.config_path, to_save)
                    except OSError as e:
                        return self._send(200, {"ok": True, "warning": f"Connected, but saving failed: {e}"})
                return self._send(200, {"ok": True})

            if path in ("/api/action", "/api/logoff"):
                action = body.get("action", "logoff") if path == "/api/action" else "logoff"
                if action not in ("logoff", "reset"):
                    return self._send(400, {"error": "action must be logoff or reset"})
                if app.read_only:
                    return self._send(403, {"error": "Started with --read-only"})
                with app.lock:
                    client, cache, who = app.client, app.cache, dict(app.info)
                if not client:
                    return self._send(409, {"error": "Not connected"})
                ids = body.get("ids")
                if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
                    return self._send(400, {"error": "ids must be a non-empty list of session ids"})
                ids = list(dict.fromkeys(ids))
                known = {r["id"]: r for r in cache.rows}
                unknown = [i for i in ids if i not in known]
                if unknown:
                    return self._send(400, {"error": f"{len(unknown)} unknown session id(s); reload the data first"})
                forced = bool(body.get("forced", True)) if action == "logoff" else None
                actor = (f"web_user={web_user or '-'} ip={self.client_address[0]} "
                         f"horizon={who.get('domain')}\\{who.get('username')}")
                tag = action.upper() + (" FORCED" if forced else "")

                results, send = [], []
                for sid in ids:  # reset is only possible for VDI desktop sessions (VM in vCenter)
                    if action == "reset" and not known[sid].get("resettable"):
                        r = known[sid]
                        err = "Reset not supported for RDS/application sessions"
                        results.append({"id": sid, "ok": False, "error": err, "user": r["user"], "machine": r["machine"]})
                        app.audit(f"{tag} result=SKIPPED user={r['user']} machine={r['machine']} session={sid} {actor} error={err}")
                    else:
                        send.append(sid)

                print(f"{Fore.MAGENTA}{tag} {len(send)} session(s) by {actor}{Style.RESET_ALL}")
                if send:
                    try:
                        raw = client.session_action(action, send, forced=bool(forced),
                                                    batch=app.batch[action], delay=app.batch_delay[action])
                    except Exception as e:
                        app.audit(f"{tag}_ERROR count={len(send)} {actor} error={e}")
                        return self._send(502, {"error": str(e)})
                    by_id = {x.get("id"): x for x in raw if isinstance(x, dict)}
                    for sid in send:
                        r, x = known[sid], by_id.get(sid, {})
                        code = x.get("status_code", 200 if not by_id else None)
                        ok = code is not None and 200 <= int(code) < 300
                        err = "; ".join(x.get("error_messages") or []) or (
                            "" if ok else ("no result for this id in Horizon response" if code is None else f"status {code}"))
                        results.append({"id": sid, "ok": ok, "error": err, "user": r["user"], "machine": r["machine"]})
                        app.audit(f"{tag} result={'OK' if ok else 'FAIL'} user={r['user']} machine={r['machine']} "
                                  f"pool={r['pool_id']} state={r['state']} session={sid} {actor}"
                                  f"{' error=' + err if err else ''}")
                invalidate(cache)
                return self._send(200, {"action": action, "results": results})

            if path == "/api/verify":
                with app.lock:
                    client, cache = app.client, app.cache
                if not client:
                    return self._send(409, {"error": "Not connected"})
                ids = body.get("ids") or []
                try:
                    states = client.session_states()
                except Exception as e:
                    return self._send(502, {"error": str(e)})
                remaining = {i: states[i] for i in ids if i in states}
                if not remaining:
                    invalidate(cache)
                return self._send(200, {"remaining": remaining, "checked": len(ids)})

            if path == "/api/disconnect":
                app.disconnect()
                return self._send(200, {"ok": True})

            if path == "/api/forget":
                try:
                    os.remove(app.config_path)
                except FileNotFoundError:
                    pass
                return self._send(200, {"ok": True})

            self._send(404, {"error": "Not found"})

    return Handler


def ensure_self_signed(cert_path, key_path):
    """Create a self-signed certificate once and reuse it on later starts."""
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        sys.exit("HTTPS needs: pip install cryptography  (or use --cert/--key, or --http)")
    import datetime as dt
    import ipaddress
    import socket
    host = socket.gethostname()
    sans = [x509.DNSName(host), x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    try:
        fqdn = socket.getfqdn()
        if fqdn and fqdn != host:
            sans.append(x509.DNSName(fqdn))
    except OSError:
        pass
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=825))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(key, hashes.SHA256()))
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    print(f"{Fore.CYAN}Generated self-signed certificate: {cert_path}{Style.RESET_ALL}")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def parse_args():
    p = argparse.ArgumentParser(description="Omnissa Horizon session report with web UI (read-only).")
    p.add_argument("--config", default=os.path.join(os.getcwd(), "horizon_sessions.json"),
                   help="Saved settings file (default: ./horizon_sessions.json in the start directory)")
    p.add_argument("--read-only", action="store_true", help="Disable logoff/reset actions in the web UI")
    a = p.add_argument_group("Bulk actions")
    a.add_argument("--logoff-batch", type=int, default=50, help="Sessions per logoff API call (default 50)")
    a.add_argument("--logoff-delay", type=float, default=2, help="Seconds between logoff batches (default 2)")
    a.add_argument("--reset-batch", type=int, default=20, help="Sessions per reset API call (default 20)")
    a.add_argument("--reset-delay", type=float, default=10, help="Seconds between reset batches (default 10)")
    d = p.add_argument_group("Troubleshooting")
    d.add_argument("--debug", action="store_true",
                   help="Print every Horizon API call (method, URL, status, time, size) to the console")
    d.add_argument("--debug-body", action="store_true",
                   help="Like --debug, plus request/response bodies and headers (secrets redacted)")
    d.add_argument("--debug-max", type=int, default=2000, help="Max characters of a body to print (default 2000)")
    d.add_argument("--debug-file", help="Also append debug lines to this file")
    d.add_argument("--dump-dir", help="Write full raw API responses (sessions, machines, pools, farms) as JSON here")
    p.add_argument("--no-user-lookup", action="store_true", help="Show user SIDs instead of names (faster)")

    f = p.add_argument_group("Filter defaults")
    f.add_argument("--days", type=float, default=7, help="Only sessions older than N days (default 7, 0 = all)")
    f.add_argument("--filter-by", default="disconnected", choices=list(FILTER_BY),
                   help="What --days is measured on: disconnected = time since disconnect (default), "
                        "last_connected = time since last (re)connect, logon = time since original logon")
    f.add_argument("--state", default="DISCONNECTED", choices=["DISCONNECTED", "CONNECTED", "ALL"])

    w = p.add_argument_group("Web server")
    w.add_argument("--no-web", action="store_true", help="Console report with saved settings, then exit")
    w.add_argument("--listen", default="127.0.0.1", help="Bind address (default 127.0.0.1)")
    w.add_argument("--port", type=int, default=8443)
    w.add_argument("--http", action="store_true", help="Plain HTTP instead of HTTPS (not recommended)")
    w.add_argument("--cert", help="Own TLS certificate (PEM)")
    w.add_argument("--key", help="Own TLS private key (PEM)")
    w.add_argument("--web-user", help="Require basic auth for the web UI with this user")
    w.add_argument("--web-password", default=os.environ.get("HZ_WEB_PASSWORD"),
                   help="Basic auth password (or env HZ_WEB_PASSWORD; prompted if missing)")
    w.add_argument("--cache-ttl", type=int, default=120, help="Seconds before data is re-read from Horizon")
    return p.parse_args()


def main():
    args = parse_args()
    DEBUG["level"] = 2 if args.debug_body else (1 if args.debug else 0)
    DEBUG["max"], DEBUG["file"] = args.debug_max, args.debug_file
    if DEBUG["level"]:
        print(f"{Fore.BLUE}API debug enabled (level {DEBUG['level']})"
              f"{' -> ' + args.debug_file if args.debug_file else ''}{Style.RESET_ALL}")
    app = AppState(args.config, args.cache_ttl, resolve_users=not args.no_user_lookup, read_only=args.read_only,
                   dump_dir=args.dump_dir,
                   batch={"logoff": args.logoff_batch, "reset": args.reset_batch},
                   batch_delay={"logoff": args.logoff_delay, "reset": args.reset_delay})

    saved = load_config(args.config)
    if saved.get("server") and saved.get("username"):
        if args.no_web and not saved.get("password"):
            saved["password"] = getpass.getpass(f"Horizon password for {saved['domain']}\\{saved['username']}: ")
        if saved.get("password"):
            try:
                print(f"{Fore.CYAN}Connecting with saved settings from {args.config} ...{Style.RESET_ALL}")
                app.connect(saved)
            except Exception as e:
                app.last_error = str(e)
                print(f"{Fore.RED}Saved login failed: {e}{Style.RESET_ALL}", file=sys.stderr)

    if args.no_web:
        if not app.cache:
            sys.exit(f"{Fore.RED}No working saved settings in {args.config}. "
                     f"Start the web UI once and save the connection.{Style.RESET_ALL}")
        rows, _, err = app.cache.get(force=True)
        app.disconnect()
        if err:
            sys.exit(f"{Fore.RED}{err}{Style.RESET_ALL}")
        print_console(filter_rows(rows, args.days, args.state, args.filter_by), args.days, args.state, args.filter_by)
        return

    if app.cache:  # show the console report on start too
        rows, _, err = app.cache.get(force=True)
        if not err:
            print_console(filter_rows(rows, args.days, args.state, args.filter_by), args.days, args.state, args.filter_by)

    if args.web_user and not args.web_password:
        args.web_password = getpass.getpass("Web UI password: ")
    if args.listen not in ("127.0.0.1", "localhost", "::1") and not args.web_user:
        print(f"{Fore.YELLOW}Warning: listening on {args.listen} without --web-user; anyone who can reach "
              f"the port can see session data and change the Horizon connection.{Style.RESET_ALL}")

    httpd = ThreadingHTTPServer((args.listen, args.port),
                                make_handler(app, args.days, args.state, args.filter_by, args.web_user, args.web_password))
    scheme = "http"
    if not args.http:
        if args.cert:
            cert, key = args.cert, args.key
        else:
            base = os.path.dirname(os.path.abspath(args.config))
            cert, key = os.path.join(base, "horizon_sessions_cert.pem"), os.path.join(base, "horizon_sessions_key.pem")
            ensure_self_signed(cert, key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    elif args.listen not in ("127.0.0.1", "localhost", "::1"):
        print(f"{Fore.YELLOW}Warning: plain HTTP on a network interface sends the Horizon password "
              f"unencrypted.{Style.RESET_ALL}")

    host = "127.0.0.1" if args.listen in ("0.0.0.0", "::") else args.listen
    print(f"{Fore.GREEN}{Style.BRIGHT}Web UI: {scheme}://{host}:{args.port}/{Style.RESET_ALL}  (Ctrl+C to stop)")
    if not app.cache:
        print(f"{Fore.CYAN}Open the page and enter the Horizon credentials.{Style.RESET_ALL}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ...")
    finally:
        httpd.server_close()
        app.disconnect()


if __name__ == "__main__":
    main()
