# Test-FSLogixContainers.ps1

Health check, consistency check and (optional) file-system repair for **FSLogix profile and Office (ODFC) containers** (`.vhd` / `.vhdx`) used by Horizon VDI desktops, with full support for **FSLogix Cloud Cache (HA with multiple CCD locations)**.

The script works in three modes that build on each other:

| Mode | Switch | Touches the original container? | Needs admin |
|---|---|---|---|
| **Scan** | *(default)* | **No** – read-only | No |
| **Deep scan** | `-DeepScan` | **No** – works on a local copy | Yes |
| **Repair** | `-Repair` | **Yes** – replaces a damaged container with a verified repaired copy, original kept as backup | Yes |

Every run produces an **HTML and CSV report** with the status of each container, creation and last-modification time, size, and a description of every problem found.

---

## Table of contents

- [Quick start](#quick-start)
- [Requirements](#requirements)
- [Installation](#installation)
- [Parameters](#parameters)
- [Workflow overview](#workflow-overview)
- [Mode 1 – Scan (default)](#mode-1--scan-default)
- [Mode 2 – Deep scan](#mode-2--deep-scan)
- [Mode 3 – Repair](#mode-3--repair)
- [Cloud Cache (HA)](#cloud-cache-ha)
- [What is changed where – summary](#what-is-changed-where--summary)
- [Reports](#reports)
- [Status values](#status-values)
- [Exit codes](#exit-codes)
- [Recommended operating procedure](#recommended-operating-procedure)
- [Manual recovery](#manual-recovery)
- [Scheduling](#scheduling)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)

---

## Quick start

```powershell
# 1. Read-only health check (safe at any time)
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache

# 2. Including file-system check on local copies (elevated, outside business hours)
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -DeepScan -WorkFolder E:\Temp\FslScan

# 3. Preview what a repair would do (nothing is changed)
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -Repair -WorkFolder E:\Temp\FslScan -WhatIf

# 4. Repair with confirmation for every container
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -Repair -WorkFolder E:\Temp\FslScan
```

> If your containers have `.meta` / `.lock` files next to them, you are using **Cloud Cache**. Always pass **all** CCD locations together with `-CloudCache`; otherwise each replica is evaluated (and repaired) on its own. The script warns about this in *Scan issues*.

## Requirements

| Item | Requirement |
|---|---|
| OS | Windows Server 2016+ / Windows 10+; a management server, **not** a session host |
| PowerShell | Windows PowerShell 5.1 or PowerShell 7.x (inline C# must be allowed – no Constrained Language Mode) |
| Scan | Read access (share **and** NTFS) to all container files |
| Deep scan | + elevated PowerShell, `Storage` module (`Mount-DiskImage`, `Repair-Volume`), local work folder with free space ≥ largest container + 10 % + 1 GB |
| Repair | + **write / modify** permission on the container folders (rename, create, replace files) and permission to keep the owner / ACL of the files |

FSLogix shares are usually secured with `CREATOR OWNER` permissions. Use an account with explicit permissions on the user folders (read for scan, modify for repair).

## Installation

```powershell
Unblock-File .\Test-FSLogixContainers.ps1
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
Get-Help .\Test-FSLogixContainers.ps1 -Full
```

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Path` | *(mandatory)* | One or more locations: local path, mapped drive or UNC. For Cloud Cache pass **all** CCD locations. |
| `-CloudCache` | off | Treat the locations as Cloud Cache providers holding replicas of the same containers. |
| `-DeepScan` | off | File-system check on a local copy of each container. |
| `-Repair` | off | Repair file-system errors (implies `-DeepScan`). |
| `-WhatIf` | off | With `-Repair`: show what would be repaired, change nothing. |
| `-Force` | off | With `-Repair`: no interactive confirmation (needed for unattended runs). `-Confirm:$false` has the same effect. |
| `-RepairMinIdleMinutes` | `30` | Repair only containers not modified for at least this many minutes. |
| `-IgnoreLockFile` | off | Repair even if a Cloud Cache `.lock` file exists. Use only when you are sure the user is logged off. |
| `-WorkFolder` | `%TEMP%\FSLogixHealthCheck` | Local folder for deep-scan and repair copies (not UNC, not compressed, not EFS-encrypted). |
| `-ReportFolder` | `.\FSLogixReports` next to the script | Output folder for the reports. |
| `-ReplicaToleranceMinutes` | `60` | Max. allowed `LastWriteTime` difference between Cloud Cache replicas. |
| `-StaleDays` | `90` | Note for containers not modified for this many days (`0` = off). |
| `-MinFreeSpacePercent` | `10` | Deep scan: warning when free space inside the container is lower. |
| `-NoRecurse` | off | Do not scan sub folders. |
| `-CsvDelimiter` | culture list separator | CSV delimiter (`;` on Czech systems). |
| `-PassThru` | off | Also return the result objects to the pipeline. |

## Workflow overview

```
                 ┌──────────────────────────────────────────────┐
                 │ 1. Preparation                               │
                 │    parameters, admin check, reach locations  │
                 └──────────────────────┬───────────────────────┘
                                        ▼
                 ┌──────────────────────────────────────────────┐
                 │ 2. Enumeration  (*.vhd, *.vhdx + companions)  │
                 └──────────────────────┬───────────────────────┘
                                        ▼
   for every container ┌────────────────────────────────────────┐
                       │ 3. SCAN        read-only, on the share  │  always
                       │ 4. DEEP SCAN   on a local copy          │  -DeepScan / -Repair
                       └──────────────────────┬─────────────────┘
                                              ▼
                 ┌──────────────────────────────────────────────┐
                 │ 5. Cross checks: duplicates, Cloud Cache      │
                 │    replica comparison                         │
                 └──────────────────────┬───────────────────────┘
                                        ▼
                 ┌──────────────────────────────────────────────┐
                 │ 6. REPAIR  (only -Repair, only FS errors)     │  writes to the share
                 └──────────────────────┬───────────────────────┘
                                        ▼
                 ┌──────────────────────────────────────────────┐
                 │ 7. Status, HTML + CSV report, exit code       │
                 └──────────────────────────────────────────────┘
```

---

## Mode 1 – Scan (default)

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$
```

### What it does

For every `*.vhd` / `*.vhdx` file:

1. **Naming** – user name and SID from `Profile_<user>` / `ODFC_<user>` and the folder `<SID>_<user>` or `<user>_<SID>`.
2. **Companion files** – lists files such as `Profile_x.VHDX.meta` / `.lock` (Cloud Cache) next to the container.
3. **In-use test** – opens the file for reading with *read sharing* for a few milliseconds. If another process holds a write handle (attached session) → `InUse = Yes`. Access problems → `AccessDenied`.
4. **Structural check** of the binary format (file opened read-only with full sharing, only a few MB are read):

   **VHDX**
   - file type signature `vhdxfile`
   - header 1 and 2: signature, CRC-32C checksum, version (one damaged header = warning, both = error)
   - log GUID → *log replay pending* = container was not cleanly detached
   - log region inside the file
   - region table 1 and 2: signature, CRC-32C, identical content
   - BAT and metadata regions present and inside the file (**truncated file** detection)
   - unknown *required* regions
   - metadata: signature, block size, virtual size, sector size, disk type
   - every BAT entry: valid state, block inside the file, no overlap with header / log / BAT / metadata, no **cross-linked** blocks

   **VHD (legacy)**
   - footer cookie and checksum, footer copy at offset 0, dynamic header cookie and checksum
   - every BAT entry inside the file, no overlaps, no cross-links, fixed-disk size, saved-state flag

5. **Other checks** – extension vs. real format, several containers of the same type in one folder, stale containers.

### What it changes

| Where | Change |
|---|---|
| Container files on the share | **Nothing.** Opened read-only with `FileShare.ReadWrite/Delete`; timestamps, content, locks, ACLs unchanged. |
| Companion files (`.meta`, `.lock`) | Nothing (only listed). |
| Session hosts / Cloud Cache | Nothing. |
| Local machine | Report files in `-ReportFolder`; inline C# helper compiled into the PowerShell session (memory only). |

### Load / risk

- A few MB of reads per container over SMB.
- The in-use test holds a read handle for milliseconds; it could theoretically coincide with a logon. Practically negligible; avoid running it during the logon storm if you want to be strict.
- Safe to run at any time, also during business hours.

---

## Mode 2 – Deep scan

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$ -DeepScan -WorkFolder E:\Temp\FslScan
```

Everything from **Scan**, plus a file-system check inside each container.

### Workflow per container

| Step | Action | Where |
|---|---|---|
| 1 | Skip if `InUse` ≠ `No` or structural errors were found (attaching would fail or disturb a session). | – |
| 2 | Check free space in the work folder (container size × 1.1 + 1 GB). | local |
| 3 | **Copy** the container to `WorkFolder\scan_<random>_<name>` (`Copy-Item`, reads the whole file). | share → local |
| 4 | **Attach the copy** read-write (`Mount-DiskImage`). Result goes to the `Attach` column. Attach failure = *Error* (FSLogix would fail the same way). The VHDX log of the copy is replayed by Windows during attach. | local copy |
| 5 | Wait for the disk, assign a **temporary drive letter** to the copy's partition (FSLogix disks have the *no default drive letter* attribute). | local copy |
| 6 | Volume checks: no volume or RAW / unknown file system = *Error* (`Attach = Yes (no volume)` / `Yes (RAW volume)`, `Data = No`); free space vs. `-MinFreeSpacePercent`. | local copy |
| 6a | **Data readability check** (before the file-system scan, so the copy still reflects the original): root of the volume can be listed; expected folder `\Profile` / `\ODFC` exists; for profile containers `NTUSER.DAT` exists and starts with the registry signature `regf`; a **sample of up to 200 files** is opened and the first 64 KB of each is read (profile junctions / reparse points are not followed). Result in `DataReadable` + `DataCheck`. | local copy |
| 7 | **File-system scan**: `Repair-Volume -Scan`, fallback read-only `chkdsk` (without `/f`). Anything other than *NoErrorsFound* = *Error*, marked as **repairable**. If the scan cannot run at all, the real reason is reported as a warning, together with the NTFS health status of the volume. | local copy |
| 9 | **Detach and delete** the copy (retries; warning if it cannot be deleted). | local |

### Attach and data readability

| `Attach` | `DataReadable` | Meaning |
|---|---|---|
| `Yes` | `Yes` | Container attaches, the volume is readable, `NTUSER.DAT` is valid, all sampled files can be read. |
| `Yes` | `Partial` | Attaches, but some files / folders cannot be read (I/O errors) → damaged files or file system. **Error.** |
| `Yes` | `No` | Attaches, but the profile is unusable: `\Profile` or `NTUSER.DAT` missing / invalid, or nothing can be read. **Error** – the user would get a broken or temporary profile. |
| `Yes` | `AccessDenied` | Files inside are protected against the scanning account; result inconclusive. **Warning.** |
| `Yes (no volume)` / `Yes (RAW volume)` | `No` | Virtual disk attaches, but contains no usable partition / file system. **Error.** |
| `No` | `No` | Container cannot be attached at all. **Error** – FSLogix would fail the same way. |
| `NotTested …` | `NotTested` / `No` | Scan without `-DeepScan`, container in use, or structural damage (then `Data = No`, restore needed). |

Read errors in the sample are listed (first three files) in `DataCheck`, so you can see which part of the profile is affected.

### What it changes

| Where | Change |
|---|---|
| Container files on the share | **Nothing.** The file is only read (copied). |
| Local work folder | Temporary copy of one container at a time; deleted after the check. |
| Local machine | The copy is attached as a virtual disk for a short time and gets a temporary drive letter; detached afterwards. `Repair-Volume -Scan` may perform *online* fixes – **only on the copy**, which is deleted. |
| Session hosts / Cloud Cache | Nothing. |

### Load / risk

- Reads every container completely over the network → plan the bandwidth and time (e.g. 2 TB of containers ≈ 2 TB of reads).
- Needs elevated rights and local disk space.
- Run on a management server, never on a session host (a session host might have the same disk attached).

---

## Mode 3 – Repair

```powershell
# preview
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$ -Repair -WorkFolder E:\Temp\FslScan -WhatIf
# repair with confirmation
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$ -Repair -WorkFolder E:\Temp\FslScan
# unattended
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$ -Repair -WorkFolder E:\Temp\FslScan -Force
```

`-Repair` implies `-DeepScan`. The full scan + deep scan runs first; repair is a **separate phase after all containers have been checked**.

### What is repaired and what is not

| Finding | Repaired? | Why |
|---|---|---|
| File-system inconsistencies found by the deep scan (NTFS errors) | **Yes** | `chkdsk /f`-type repair on a copy is safe and verifiable. |
| Truncated file, damaged headers / region tables, corrupt BAT, cross-linked blocks | **No** → `NotRepairable` | The virtual-disk container itself is broken; data are missing. Restore from a replica or backup. |
| Container cannot be attached, RAW file system, no volume | **No** → `NotRepairable` | Same as above. |
| Access denied | **No** | Fix permissions first. |
| Warnings only (redundancy lost, log replay pending, low free space, out-of-sync replica …) | **No** | Not file-system errors; see the report for the recommended action. |
| Container in use / recently modified / Cloud Cache `.lock` present | **No** → `Skipped` | A user may be logged on. |

### Selection of repair jobs

- **Without `-CloudCache`**: every repairable container is one job; it replaces only itself.
- **With `-CloudCache`** (replicas matched by relative path):
  - if at least one replica of the container is **healthy** (no errors, deep scan passed) → **no repair**, status `Skipped`, note *restore from the healthy replica*;
  - if **all** replicas are damaged → the **newest** damaged replica is repaired once and the repaired copy **replaces all replicas** on all providers (so the providers stay identical).

### Confirmation

| Switch | Behaviour |
|---|---|
| *(none)* | Interactive prompt per job: *Yes / Yes to All / No / No to All*. |
| `-WhatIf` | No prompt, **nothing changed**; report shows `Repair = WhatIf` and what would be replaced. Scan and deep scan still run. |
| `-Force` or `-Confirm:$false` | No prompt (scheduled tasks). |
| non-interactive session without `-Force` | Job skipped (`Skipped`, *use -Force*). |

`-WhatIf` / `-Confirm` apply **only** to the repair step; scan, deep scan and report files work normally.

### Workflow per repair job

| Step | Action | Where | Original touched? |
|---|---|---|---|
| 1 | **Pre-check every target file**: still exists; size and `LastWriteTime` unchanged since the scan; not modified within `-RepairMinIdleMinutes`; no `.lock` file (unless `-IgnoreLockFile`); not in use. Any failure → whole job `Skipped`. | share (read) | No |
| 2 | Free-space check of the work folder. | local | No |
| 3 | **Fresh copy** of the source container to `WorkFolder\repair_<random>_<name>`. | share → local | No (read) |
| 4 | Attach the copy read-write, temporary drive letter. | local copy | No |
| 5 | For each volume: scan; if not clean → **`Repair-Volume -OfflineScanAndFix`**, fallback **`chkdsk /f /x`**. | local copy | No |
| 6 | **Verify**: scan again – must be *NoErrorsFound* / chkdsk exit 0. Otherwise `Failed`, stop. | local copy | No |
| 6a | **Data check of the repaired copy** (same as deep scan). `DataReadable = No` → `Failed`, original is **not** replaced. `Partial` → repair continues, a warning lists files that stayed unreadable (lost during the corruption). | local copy | No |
| 7 | Detach the copy; **structural check** of the repaired VHDX. Errors → `Failed`, stop. | local copy | No |
| 8 | **Pre-check the target again** (same as step 1). Changed meanwhile → this target `Skipped`. | share (read) | No |
| 9 | Upload the repaired copy next to the original as `<container>.repair-tmp`. | local → share | No |
| 10 | **Swap** with `File.Replace`: original → `<container>.<yyyyMMdd_HHmmss>.bak`, `.repair-tmp` → original name. Owner, ACL, attributes and creation time of the original are kept. Fallback (if the share does not support it): two renames + ACL copied from the original. | share | **Yes** – renamed to `.bak` |
| 11 | **Verify** the new file on the share (structural check). | share (read) | – |
| 12 | **Rollback** if step 9–11 fails: the new file is removed and the `.bak` is renamed back to the original name. If even that fails, the report shows an explicit *ORIGINAL COULD NOT BE RESTORED* error with the backup path. | share | Restored |
| 13 | Delete the local work copy and any `.repair-tmp`. | local / share | – |

Steps 3–7 are repeated **once per job**; steps 8–12 are repeated **for every target** (one container, or all Cloud Cache replicas).

### What it changes

| Where | Change |
|---|---|
| **Container file** on the share | **Replaced** by the repaired copy (same name, same ACL / owner / creation time, new content, new `LastWriteTime`, possibly different size). |
| **Backup** on the share | New file `<container>.<timestamp>.bak` in the same folder = the untouched original. **Not deleted automatically.** Needs the same disk space as the container. |
| Temporary file on the share | `<container>.repair-tmp` during the swap; removed afterwards (also on failure). |
| Cloud Cache `.meta` / `.lock` files | **Not touched.** |
| Other replicas (`-CloudCache`) | Replaced with the same repaired copy (each gets its own `.bak`). Providers where the replica was missing are **not** populated. |
| Local work folder | Temporary copy, deleted afterwards. |
| Local machine | Copy attached temporarily, temporary drive letter, detached afterwards. |
| Session hosts / user sessions | Nothing directly. The user gets the repaired container at the next logon. |
| Report | `Repair` column (`Repaired`, `Failed`, `Skipped`, `Declined`, `WhatIf`, `NotRepairable`), backup file name, *Findings before repair* note. |

### Effect on the user profile

- The repair fixes **file-system metadata** (like `chkdsk /f`). Files that NTFS cannot recover may be moved to `\found.000` or truncated inside the container – exactly as with chkdsk on a physical disk. The user usually does not notice anything; in rare cases individual files (cache, temp, broken documents) are lost.
- The `.bak` file contains the state before repair, so data can still be extracted from it manually (attach the backup **read-only** on a management server).

### Rules for safe use

1. Run `-WhatIf` first and read the report.
2. Make sure the affected users are **logged off** (and ideally blocked from logging on, e.g. Horizon entitlement / maintenance window).
3. With Cloud Cache always use **all** providers and `-CloudCache`.
4. After the repair let the user log on and verify the profile, then delete the `.bak` files.
5. Keep an independent backup / snapshot of the shares.

---

## Cloud Cache (HA)

With Cloud Cache every container exists as a replica on each CCD location (provider), together with `.meta` (and during a session `.lock`) files.

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache
```

| Check | Result |
|---|---|
| Replica missing on a provider | Warning – not highly available |
| Replica older than the newest by more than `-ReplicaToleranceMinutes` | Warning – out of sync |
| One replica damaged, another healthy | Note with the path of the healthy replica (recovery source); **repair skipped** |
| All replicas damaged (FS errors) | Repair of the newest, written to all replicas |
| Provider unreachable | *Scan issues*; its replicas reported as missing |
| `.lock` present | Note *session may be active*; repair skipped unless `-IgnoreLockFile` |
| `.meta` / `.lock` found but `-CloudCache` not used | *Scan issues* hint |

Notes:

- Scan the **CCD locations** (shares), not the local cache on session hosts (`C:\ProgramData\FSLogix\Cache`, `Proxy`).
- Cloud Cache does not necessarily hold an open handle on the provider copies during a session. That is why the `.lock` file and `-RepairMinIdleMinutes` are used as additional protection, and why *log replay pending* on a logged-on user's container is expected.
- After a repair with Cloud Cache, test a logon of the affected user and check the Cloud Cache logs on the session host (`%ProgramData%\FSLogix\Logs\CloudCache`).

---

## What is changed where – summary

| | Scan | Deep scan | Repair |
|---|---|---|---|
| Original container content | – | – | **replaced** (verified copy) |
| Original container timestamps | – | – | `LastWriteTime` new, creation time kept |
| Original ACL / owner | – | – | kept |
| Backup on share | – | – | `<container>.<timestamp>.bak` |
| Temporary files on share | – | – | `.repair-tmp` (removed) |
| `.meta` / `.lock` | – | – | – |
| Network load | few MB / container | full read of every checked container | + full read and write of repaired containers |
| Local work folder | – | one copy at a time (deleted) | one copy at a time (deleted) |
| Local disk attach | – | copy only | copy only |
| Admin rights | no | yes | yes + modify on share |
| Safe during business hours | yes | yes, but heavy on network | **no – users must be logged off** |

---

## Reports

Files in `-ReportFolder`:

```
FSLogix_HealthReport_yyyyMMdd_HHmmss.html
FSLogix_HealthReport_yyyyMMdd_HHmmss.csv
```

The same timestamp is used for the `.bak` files of a repair run, so backup and report belong together.

### HTML

- Summary: containers, OK, warning, error, repaired, in use, total size; mode flags (Cloud Cache, deep scan, repair)
- Cards *Not attachable / no usable volume* and *Data not / partially readable* (deep scan only)
- Per-location table
- *Scan issues* (unreachable locations, enumeration errors, Cloud Cache hint)
- Detail table sorted by severity with text filter, status buttons and sortable columns

### CSV columns

| Column | Description |
|---|---|
| `Status` | `OK`, `Warning`, `Error`, `Repaired` |
| `Problems` | Errors and warnings (` \| ` separated) |
| `Notes` | Informational notes, repair log, findings before repair |
| `UserName`, `SID`, `ContainerType` | From naming |
| `Location`, `RelativePath`, `FullPath` | File location |
| `Created`, `LastModified`, `DaysSinceModified` | Timestamps (`yyyy-MM-dd HH:mm:ss`) |
| `Format`, `DiskType` | `VHD`/`VHDX`, `Dynamic`/`Fixed`/`Differencing` |
| `FileSizeGB`, `MaxSizeGB`, `AllocatedGB` | File size, virtual size, allocated blocks |
| `InUse` | `Yes`, `No`, `AccessDenied`, `Unknown` |
| `LogReplayPending` | VHDX not cleanly detached |
| `ReplicaCount` | Cloud Cache: present / expected |
| `DeepScan` | `NotRequested`, `Passed`, `Failed`, `Skipped`, `Passed (after repair)` |
| `Attach` | `Yes`, `No`, `Yes (no volume)`, `Yes (RAW volume)`, `NotTested`, `NotTested (in use)`, `NotTested (structural errors - attach would fail)` |
| `DataReadable` | `Yes`, `Partial`, `No`, `AccessDenied`, `NotTested` |
| `DataCheck` | What was verified: NTUSER.DAT signature, number of sample files read OK / with errors, first failed files |
| `FileSystem`, `FreeSpacePercent` | From deep scan |
| `Repair` | `NotRequested`, `Repaired`, `Failed`, `Skipped`, `Declined`, `WhatIf`, `NotRepairable` |
| `BackupFile` | Path of the `.bak` created by the repair |
| `LockFile` | Cloud Cache `.lock` present |
| `CompanionFiles` | Files next to the container |
| `ErrorCount`, `WarningCount` | Number of findings |

## Status values

| Status | Meaning |
|---|---|
| **OK** | No problems found. |
| **Warning** | Usable, but needs attention (redundancy lost, unclean detach, replica missing / out of sync, low free space, duplicates, scan could not run). |
| **Error** | Damaged or unreadable; or repair failed / not possible. |
| **Repaired** | File system repaired in this run; original kept as `.bak`. Verify the logon, then delete the backup. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All OK |
| `1` | Warnings and/or containers repaired, no errors |
| `2` | At least one error |

## Recommended operating procedure

1. **Daily / weekly**: Scan (scheduled, read-only) with `-CloudCache` and all providers.
2. **Weekly / monthly, off-hours**: Deep scan.
3. **On findings**:
   - *Error, structural* → restore from a healthy replica or backup ([Manual recovery](#manual-recovery)).
   - *Error, file system* → maintenance window: log off / block the user → `-Repair -WhatIf` → `-Repair` → test logon → delete `.bak`.
   - *Warning* → follow the message (free space, sync, duplicates …).

## Manual recovery

**From a healthy Cloud Cache replica** (user logged off):

```powershell
$bad  = '\\fs01\FSLogix$\S-1-5-21-..._jnovak\Profile_jnovak.VHDX'
$good = '\\fs02\FSLogix$\S-1-5-21-..._jnovak\Profile_jnovak.VHDX'
Rename-Item $bad ($bad + '.broken')
Copy-Item  $good $bad
# check owner / ACL of the new file, test the logon, then delete *.broken
```

**Inspect a backup** (read-only, management server):

```powershell
Mount-DiskImage -ImagePath 'D:\Restore\Profile_jnovak.VHDX.20261210_152935.bak' -Access ReadOnly
# copy files out, then
Dismount-DiskImage -ImagePath 'D:\Restore\Profile_jnovak.VHDX.20261210_152935.bak'
```

(Copy the `.bak` locally and rename it to `.vhdx` first if Windows refuses the extension.)

## Scheduling

Read-only scan every day at 05:00:

```powershell
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
           -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\Test-FSLogixContainers.ps1" -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -ReportFolder D:\Reports\FSLogix'
$trigger = New-ScheduledTaskTrigger -Daily -At 05:00
Register-ScheduledTask -TaskName 'FSLogix container health check' -Action $action -Trigger $trigger `
    -User 'DOMAIN\svc-fslcheck' -Password '<password>' -RunLevel Highest
```

Unattended repair is possible (`-Repair -Force`), but recommended only inside a maintenance window where logons are blocked. *Last Run Result* = exit code (`0x0`, `0x1`, `0x2`).

## Troubleshooting

| Problem | Solution |
|---|---|
| `Location not reachable or not a folder` | Path / DNS / permissions; in scheduled tasks use UNC, not mapped drives. |
| `Access denied` | Account lacks NTFS rights on user folders (`CREATOR OWNER`). |
| `-DeepScan requires an elevated PowerShell` | Run as administrator. |
| *file system scan could not be run* | Message contains the `Repair-Volume` error. Check that the work folder is a local NTFS volume and no policy blocks drive-letter assignment / mounting. |
| *Container cannot be attached* | Container broken, work folder compressed / encrypted, or a disk with the same identity is attached on this machine. |
| Repair `Skipped – file changed / lock file / modified less than … ago` | User is (or was recently) logged on. Log the user off and retry later. |
| Repair `Skipped – confirmation not possible` | Non-interactive run; add `-Force`. |
| *ORIGINAL COULD NOT BE RESTORED* | Immediately rename the `.bak` named in the message back to the container name. |
| Work copy not deleted | `Get-DiskImage` / `Dismount-DiskImage`, then delete files in `-WorkFolder`. |
| Deep scan `Failed` although the container attaches fine | Not an attach problem: `Repair-Volume -Scan` found NTFS metadata errors (e.g. `ScanErrorsFixedOnlineAlsoNeedSpotFix` = some errors fixed online on the scan copy, the rest needs an offline spot fix). Windows attaches such volumes normally; the errors are inside the file system. Repair with `-Repair` (or `chkdsk /f` on an attached copy). |
| `Add-Type` error | Constrained Language Mode / AppLocker blocks inline C#; run from an allowed admin context. |

## Limitations

- Structural checks do not read user data; file-system errors are found only with `-DeepScan`.
- The repair fixes **file-system** errors only; damaged virtual-disk structures must be restored.
- Parent chains of differencing disks are not verified.
- Containers in use are not deep-scanned or repaired.
- `CreationTime` reflects the creation in that location (copy / migration / Cloud Cache rehydration resets it).
- Replica comparison uses relative path and `LastWriteTime`, not file content.
- Custom naming (`SIDDirNamePattern`, `SIDDirNameMatch`, `VolumeType`) may prevent user / SID detection; checks still run.
- Cloud Cache internals (`.meta`) are not modified by the repair; always test a logon after repairing Cloud Cache replicas.
