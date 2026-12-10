# Test-FSLogixContainers.ps1

Health and consistency check for **FSLogix profile and Office (ODFC) containers** (`.vhd` / `.vhdx`) used by Horizon VDI desktops, with full support for **FSLogix Cloud Cache (HA with multiple CCD locations)**.

The script scans one or more locations (local path, mapped drive or UNC share), validates every container file **without attaching it**, optionally performs a file-system deep scan on a local copy, compares Cloud Cache replicas across providers, and produces an **HTML and CSV report**.

---

## Table of contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Parameters](#parameters)
- [What is checked](#what-is-checked)
- [Cloud Cache (HA) mode](#cloud-cache-ha-mode)
- [Deep scan](#deep-scan)
- [Reports](#reports)
- [Status and messages](#status-and-messages)
- [Exit codes](#exit-codes)
- [Scheduling](#scheduling)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Safety notes](#safety-notes)

---

## Features

- Works with **local paths, mapped drives and UNC paths**; multiple locations in one run.
- **Read-only, non-locking** structural validation of VHDX and VHD files (headers, checksums, region tables, metadata, block allocation table).
- Detects **truncated files, corrupted headers, corrupt BAT, cross-linked blocks, unclean detach (pending log replay)**.
- Detects **files in use** (active sessions) and **access-denied** files.
- Extracts **user name and SID** from the FSLogix folder / file naming.
- Reports **creation time, last modification time, age, file size, maximum (virtual) size and allocated size**.
- **Cloud Cache replica comparison**: missing replicas, out-of-sync replicas, pointer to a healthy replica for recovery.
- Optional **deep scan**: attach a *copy* of the container, scan NTFS, check free space and expected root folder.
- **HTML report** (summary, per-location table, filterable / sortable detail table) and **CSV report**.
- Exit codes suitable for **scheduled tasks and monitoring**.

## Requirements

| Item | Requirement |
|---|---|
| OS | Windows Server 2016+ / Windows 10+ (management server recommended) |
| PowerShell | Windows PowerShell 5.1 or PowerShell 7.x |
| Permissions | Read access (share **and** NTFS) to all container files |
| Deep scan only | Elevated session (local administrator), `Storage` module (`Mount-DiskImage`, `Repair-Volume`), enough free local disk space for the largest container |

> FSLogix shares are usually secured with `CREATOR OWNER` permissions, so a regular admin account may not be able to read user containers. Use an account with explicit read permission on the container folders.

## Installation

1. Copy `Test-FSLogixContainers.ps1` to a management server (not a session host).
2. If needed, unblock the file and allow script execution:

   ```powershell
   Unblock-File .\Test-FSLogixContainers.ps1
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```

3. Display the built-in help:

   ```powershell
   Get-Help .\Test-FSLogixContainers.ps1 -Full
   ```

## Usage

### Single location (UNC)

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$
```

### Mapped drive, custom report folder

```powershell
.\Test-FSLogixContainers.ps1 -Path Z:\Profiles -ReportFolder D:\Reports\FSLogix
```

### Cloud Cache with two providers

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache
```

### Deep scan (elevated PowerShell)

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$ -DeepScan -WorkFolder E:\Temp\FslScan
```

### Pipeline output for further processing

```powershell
$result = .\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$ -PassThru
$result | Where-Object Status -eq 'Error' | Select-Object UserName, FullPath, Problems
```

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Path` | string[] | *(mandatory)* | One or more locations to scan (local, mapped drive, UNC). For Cloud Cache pass **all** CCD locations. |
| `-CloudCache` | switch | off | Treat the locations as Cloud Cache providers and compare replicas. |
| `-DeepScan` | switch | off | Copy each container locally, attach the copy and scan the file system. Requires admin. |
| `-WorkFolder` | string | `%TEMP%\FSLogixHealthCheck` | Local folder for deep-scan copies (must not be UNC). |
| `-ReportFolder` | string | `.\FSLogixReports` next to the script | Output folder for HTML and CSV reports. |
| `-ReplicaToleranceMinutes` | int | `60` | Maximum allowed `LastWriteTime` difference between Cloud Cache replicas. |
| `-StaleDays` | int | `90` | Containers not modified for this many days get an informational note (`0` = disabled). |
| `-MinFreeSpacePercent` | int | `10` | Deep scan: warn if free space inside the container is below this value. |
| `-NoRecurse` | switch | off | Do not scan sub folders. |
| `-CsvDelimiter` | char | culture list separator | CSV delimiter (`;` on Czech / most European systems). |
| `-PassThru` | switch | off | Return the result objects to the pipeline. |

## What is checked

### Structural checks (always, file is only read)

**VHDX**

- File type signature (`vhdxfile`)
- Header 1 and header 2: signature, CRC-32C checksum, version; damaged header = redundancy lost
- Log state: non-empty log GUID = **log replay pending** (container was not cleanly detached)
- Log region inside the file
- Region table 1 and 2: signature, CRC-32C checksum, identical content
- BAT and metadata regions present and located inside the file (detects **truncated** files)
- Unknown required regions
- Metadata: signature, required items (block size, virtual disk size, logical sector size), plausible values, disk type (dynamic / fixed / differencing)
- Every BAT entry: valid state, data block inside the file, not overlapping headers / log / BAT / metadata, no **cross-linked** blocks

**VHD (legacy)**

- Footer cookie and checksum (also legacy 511-byte footer)
- Footer copy at offset 0 (dynamic / differencing disks)
- Dynamic header cookie and checksum, block size
- Every BAT entry inside the file, no overlaps, no cross-linked blocks
- Fixed disk size vs. declared size, saved-state flag

### Additional checks

- File in use (open write handle from an attached session)
- Access denied
- File extension vs. real format
- More containers of the same type in one folder (leftovers, renamed accounts)
- FSLogix naming (`Profile_<user>`, `ODFC_<user>`, folder `<SID>_<user>` or `<user>_<SID>`)
- Stale containers (informational)
- Companion files next to the container (e.g. Cloud Cache `.lock` / `.meta` files) are listed

## Cloud Cache (HA) mode

With Cloud Cache, every container exists as a replica on each CCD location (provider). Pass **all** providers and use `-CloudCache`:

```powershell
.\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache
```

Containers are matched across providers by their **relative path** (e.g. `S-1-5-21-..._jnovak\Profile_jnovak.VHDX`). For each container the script reports:

| Check | Result |
|---|---|
| Replica missing on a provider | Warning – container is not highly available |
| Replica older than the newest copy by more than `-ReplicaToleranceMinutes` | Warning – replica out of sync |
| One replica damaged, another healthy | Note with the path of the healthy replica (recovery source) |
| Provider unreachable | Listed under *Scan issues*; its replicas are reported as missing |

The `Replicas` column shows `present / expected` (e.g. `2/2`).

Notes:

- Scan the **CCD locations** (shares), not the local Cloud Cache on session hosts (`C:\ProgramData\FSLogix\Cache` / `Proxy`).
- During an active session the provider copies may not always hold an open handle. A *log replay pending* warning for a user who is logged on right now is expected.

## Deep scan

The deep scan verifies the **file system inside the container**. It is optional because it is slow.

How it works for each container:

1. Skipped if the container is in use or already has structural errors.
2. The container is **copied** to `-WorkFolder` (free space is checked first).
3. The **copy** is attached (`Mount-DiskImage`). Attach failure = error (FSLogix would fail the same way).
4. Partitions / volumes are verified; RAW or unknown file system = error.
5. File system scan with `Repair-Volume -Scan` (fallback: read-only `chkdsk`).
6. Free space inside the container is compared to `-MinFreeSpacePercent`.
7. The expected root folder (`Profile` or `ODFC`) is verified.
8. The copy is detached and deleted.

The original container is **never attached or modified**, so timestamps and Cloud Cache replication are not affected.

Recommendations:

- Run on a management server, not on a session host.
- Run outside business hours; copying many large containers takes time and network bandwidth.
- Use a fast local disk with enough free space for the largest container plus 10 %.
- The work folder must not be compressed or EFS-encrypted (virtual disks cannot be attached from there).

## Reports

Both files are written to `-ReportFolder` with a timestamp:

```
FSLogix_HealthReport_yyyyMMdd_HHmmss.html
FSLogix_HealthReport_yyyyMMdd_HHmmss.csv
```

### HTML report

- Summary cards: total, OK, warning, error, in use, total size
- Per-location table
- Scan issues (unreachable locations, enumeration errors)
- Detail table sorted by severity, with text filter, status buttons and sortable columns

### CSV columns

| Column | Description |
|---|---|
| `Status` | `OK`, `Warning`, `Error` |
| `Problems` | All errors and warnings, separated by ` \| ` |
| `Notes` | Informational notes |
| `UserName`, `SID` | Taken from file / folder name |
| `ContainerType` | `Profile`, `Office (ODFC)`, `Unknown` |
| `Location`, `RelativePath`, `FullPath` | Where the file is |
| `Created`, `LastModified` | File creation and last write time (`yyyy-MM-dd HH:mm:ss`) |
| `DaysSinceModified` | Age of the last change in days |
| `Format`, `DiskType` | `VHD` / `VHDX`, `Dynamic` / `Fixed` / `Differencing` |
| `FileSizeGB` | Size of the file on the storage |
| `MaxSizeGB` | Virtual (maximum) disk size |
| `AllocatedGB` | Size of allocated data blocks |
| `InUse` | `Yes`, `No`, `AccessDenied`, `Unknown` |
| `LogReplayPending` | `True` if the VHDX log was not replayed |
| `ReplicaCount` | Cloud Cache: present / expected replicas |
| `DeepScan` | `NotRequested`, `Passed`, `Failed`, `Skipped` |
| `FileSystem`, `FreeSpacePercent` | Deep scan results |
| `CompanionFiles` | Other files next to the container (`.lock`, `.meta`, ...) |
| `ErrorCount`, `WarningCount` | Number of findings |

## Status and messages

| Status | Meaning | Typical causes |
|---|---|---|
| **OK** | No problems found | – |
| **Warning** | Container is usable but needs attention | One header / region table damaged (redundancy lost), log replay pending, Cloud Cache replica missing or out of sync, low free space, duplicates in a folder, extension mismatch |
| **Error** | Container is damaged or unreadable | Truncated file, both headers or region tables invalid, corrupt BAT, cross-linked blocks, access denied, attach failure, RAW file system, file system errors |

Typical actions:

| Finding | Recommended action |
|---|---|
| Truncated file / corrupt BAT | Restore from a healthy Cloud Cache replica or backup |
| Log replay pending (user not logged on) | Normally fixed on next logon; if the logon fails, restore |
| Replica missing / out of sync | Check provider health and Cloud Cache logs (`%ProgramData%\FSLogix\Logs\CloudCache`) on the session hosts |
| Low free space | Increase `SizeInMBs` / expand the disk, clean up the profile |
| Duplicates in a folder | Identify the active container, archive and remove leftovers |
| Access denied | Grant the scanning account read permission |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All containers OK |
| `1` | At least one warning, no errors |
| `2` | At least one error |

The script stops with an exception (non-zero exit code) if no location is reachable or `-DeepScan` is used without elevation.

## Scheduling

Example: daily run at 05:00 with a service account that has read access to the shares:

```powershell
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
           -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\Test-FSLogixContainers.ps1" -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -ReportFolder D:\Reports\FSLogix'
$trigger = New-ScheduledTaskTrigger -Daily -At 05:00
Register-ScheduledTask -TaskName 'FSLogix container health check' -Action $action -Trigger $trigger `
    -User 'DOMAIN\svc-fslcheck' -Password '<password>' -RunLevel Highest
```

Use the exit code (task *Last Run Result*) for monitoring: `0x0` OK, `0x1` warnings, `0x2` errors.

## Troubleshooting

| Problem | Solution |
|---|---|
| `Location not reachable or not a folder` | Check the path, DNS, share permissions; in a scheduled task use UNC paths, not mapped drives |
| Many `Access denied` errors | The account lacks NTFS read rights on user folders (`CREATOR OWNER`) |
| `-DeepScan requires an elevated PowerShell` | Start PowerShell as administrator |
| Deep scan: `Container cannot be attached` | The container itself is broken, or the work folder is compressed / encrypted, or a disk with the same identity is already attached on this machine |
| Deep scan copy not deleted | Detach leftover images (`Get-DiskImage`, `Dismount-DiskImage`) and delete the files in `-WorkFolder` |
| `Add-Type` error | Run in a fresh PowerShell session; Constrained Language Mode / AppLocker may block compiling inline C# |
| Script is slow on large shares | Structural checks read only a few MB per container; slowness usually comes from the network or from `-DeepScan` |

## Limitations

- Structural checks do not read user data; **file system corruption inside a structurally valid container is only found with `-DeepScan`**.
- Parent chains of differencing disks are not verified.
- Containers in use are not deep-scanned.
- `CreationTime` is the creation time of the file in that location; copies, migrations and Cloud Cache rehydration reset it.
- Cloud Cache replica comparison uses relative path and `LastWriteTime`; it does not compare file contents.
- Custom naming (`VolumeType`, `SIDDirNamePattern`, `SIDDirNameMatch`) may prevent user / SID detection; the checks themselves still run.

## Safety notes

- The script **never writes to, locks or attaches** the original container files. Files are opened read-only with full sharing.
- The in-use test opens the file for a few milliseconds with read sharing; in rare cases this can coincide with a logon attempt. Prefer running outside peak logon times.
- Deep scan works only on **local copies**, which are deleted afterwards.
- Test on a small set of containers before scanning the full share.
