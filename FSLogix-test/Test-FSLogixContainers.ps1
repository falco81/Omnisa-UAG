#Requires -Version 5.1
<#
.SYNOPSIS
    Health and consistency check of FSLogix profile / Office (ODFC) containers (VHD / VHDX).

.DESCRIPTION
    Scans one or more locations (local path, mapped drive or UNC share) for FSLogix container
    files (*.vhd, *.vhdx) and checks every file without attaching it:

      VHDX  - file type signature, both headers (signature + CRC-32C), active header version,
              log state (log replay pending = container was not cleanly detached), both region
              tables (signature + CRC-32C, identical), BAT and metadata regions inside the file,
              required metadata items (block size, virtual size, sector size), every BAT entry
              (valid state, block inside the file -> detects truncated copies, no block outside
              the data area, no cross-linked blocks).
      VHD   - footer cookie + checksum, header copy at offset 0, dynamic header (cookie +
              checksum), every BAT entry inside the file, fixed disk size, saved-state flag.

    Additional checks:
      - file in use (open write handle -> active session) and access denied
      - extension vs. real format, empty / tiny files, more containers of the same type in one folder
      - FSLogix naming (Profile_<user> / ODFC_<user>), user name and SID from folder name
      - stale containers (not modified for -StaleDays days) - informational only
      - Cloud Cache (-CloudCache): all given locations are treated as CCD providers holding replicas
        of the same containers. Each container is compared across providers: missing replica,
        replica out of sync (LastWriteTime difference > -ReplicaToleranceMinutes), and a pointer to
        a healthy replica when one copy is damaged.
      - optional -DeepScan: the container is COPIED to a local work folder, the copy is attached,
        the file system is scanned (Repair-Volume -Scan, fallback CHKDSK read-only), free space
        inside the container and the root folder (Profile / ODFC) are checked, then the copy is
        detached and deleted. The original file is never attached nor modified.

      - optional -Repair (implies -DeepScan): containers with file-system errors are repaired on a
        local copy (Repair-Volume -OfflineScanAndFix, fallback chkdsk /f), the copy is re-scanned and
        structurally verified, and only then swapped with the original. The original is kept as
        <container>.<timestamp>.bak next to it; a failed swap is rolled back. With -CloudCache all
        replicas of a container are replaced with the same repaired copy; if a healthy replica exists,
        nothing is repaired (restore from the healthy replica instead). Containers that are in use,
        recently modified, locked by Cloud Cache (.lock) or structurally damaged are not touched.
        -WhatIf shows what would be repaired; confirmation is requested unless -Force is used.

    Output: HTML report + CSV report (and objects with -PassThru).
    Exit code: 0 = all OK, 1 = warnings found or containers repaired, 2 = errors found.

.PARAMETER Path
    One or more locations to scan: local path, mapped drive (Z:\Profiles) or UNC (\\server\share\Profiles).
    For Cloud Cache pass all CCD locations (providers), e.g. -Path \\fs01\fslogix,\\fs02\fslogix -CloudCache

.PARAMETER CloudCache
    Treat the given locations as Cloud Cache providers holding replicas of the same containers
    and compare the replicas with each other.

.PARAMETER DeepScan
    Additionally copy each container (not in use, structurally OK) to -WorkFolder, attach the copy
    and scan its file system. Requires local administrator rights. Slow - plan for it.

.PARAMETER Repair
    Repair file-system errors found by the deep scan (implies -DeepScan). The repair runs on a local
    copy; only a verified, repaired copy replaces the original, the original is kept as
    <container>.<timestamp>.bak next to it. Containers with structural damage (truncated file,
    corrupt BAT/headers) are NOT repaired - restore them from a replica or backup.
    Supports -WhatIf (show what would be repaired) and asks for confirmation unless -Force is used.

.PARAMETER Force
    Repair without the interactive confirmation (needed for scheduled / non-interactive runs).

.PARAMETER RepairMinIdleMinutes
    Repair only containers not modified for at least this many minutes. Default 30.

.PARAMETER IgnoreLockFile
    Repair even if a Cloud Cache lock file (<container>.lock) exists next to the container.
    By default such containers are skipped because a session may be active.

.PARAMETER WorkFolder
    Local folder used for the deep-scan and repair copies. Default: $env:TEMP\FSLogixHealthCheck

.PARAMETER ReportFolder
    Where the reports are written. Default: .\FSLogixReports next to the script.

.PARAMETER ReplicaToleranceMinutes
    Max. allowed difference of LastWriteTime between Cloud Cache replicas. Default 60.

.PARAMETER StaleDays
    Containers not modified for this many days get an informational note. 0 = disabled. Default 90.

.PARAMETER MinFreeSpacePercent
    Deep scan: warn when free space inside the container volume is below this value. Default 10.

.PARAMETER NoRecurse
    Do not scan sub folders.

.PARAMETER CsvDelimiter
    CSV delimiter. Default: list separator of the current culture (';' on Czech systems).

.PARAMETER PassThru
    Also return the result objects to the pipeline.

.EXAMPLE
    .\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$

.EXAMPLE
    .\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -ReportFolder D:\Reports

.EXAMPLE
    .\Test-FSLogixContainers.ps1 -Path Z:\Profiles -DeepScan -WorkFolder E:\Temp\FslScan

.EXAMPLE
    .\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -Repair -WhatIf

.EXAMPLE
    .\Test-FSLogixContainers.ps1 -Path \\fs01\FSLogix$,\\fs02\FSLogix$ -CloudCache -Repair -WorkFolder E:\Temp\FslScan

.NOTES
    - Run under an account that can READ the container files (share + NTFS). FSLogix shares are
      usually locked down with CREATOR OWNER permissions, so use an admin account with explicit read.
    - The scan only reads the files (opened with full sharing), it never locks or changes them.
    - Containers in use (active session) are checked structurally; a pending VHDX log is expected
      for them and is not reported as a problem.
    - With Cloud Cache the provider copies may not always hold an open handle during a session.
      A "log replay pending" warning on a container whose user is logged on right now is expected.
    - Run -DeepScan on a management server, not on a session host, ideally outside business hours.
    - CreationTime reflects when the file was created in that location (a copy / migration /
      Cloud Cache rehydration resets it).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Path,

    [switch]$CloudCache,

    [switch]$DeepScan,

    [switch]$Repair,

    [switch]$Force,

    [ValidateRange(0, 100000)]
    [int]$RepairMinIdleMinutes = 30,

    [switch]$IgnoreLockFile,

    [string]$WorkFolder = (Join-Path -Path $env:TEMP -ChildPath 'FSLogixHealthCheck'),

    [string]$ReportFolder,

    [ValidateRange(1, 100000)]
    [int]$ReplicaToleranceMinutes = 60,

    [ValidateRange(0, 100000)]
    [int]$StaleDays = 90,

    [ValidateRange(0, 100)]
    [int]$MinFreeSpacePercent = 10,

    [switch]$NoRecurse,

    [char]$CsvDelimiter = (Get-Culture).TextInfo.ListSeparator[0],

    [switch]$PassThru
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

#region ---------- Binary inspector (C#, compiled once per session) ----------
$inspectorSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace FslCheck
{
    public class InspectResult
    {
        public string Format = "Unknown";
        public string DiskType = "";
        public long VirtualSize = 0;
        public long BlockSize = 0;
        public long AllocatedBytes = -1;
        public int LogicalSectorSize = 0;
        public bool LogReplayPending = false;
        public bool HasParent = false;
        public List<string> Errors = new List<string>();
        public List<string> Warnings = new List<string>();
        public List<string> Notes = new List<string>();
    }

    public static class Crc32C
    {
        private static readonly uint[] Table = Build();
        private static uint[] Build()
        {
            uint[] t = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int k = 0; k < 8; k++) c = ((c & 1) != 0) ? ((c >> 1) ^ 0x82F63B78u) : (c >> 1);
                t[i] = c;
            }
            return t;
        }
        public static uint Compute(byte[] data, int offset, int count)
        {
            uint crc = 0xFFFFFFFFu;
            int end = offset + count;
            for (int i = offset; i < end; i++) crc = Table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
            return crc ^ 0xFFFFFFFFu;
        }
    }

    public static class VhdInspector
    {
        private const long MB = 1048576;
        private static readonly Guid BatGuid           = new Guid("2DC27766-F623-4200-9D64-115E9BFD4A08");
        private static readonly Guid MetadataGuid      = new Guid("8B7CA206-4790-4B9A-B8FE-575F050F886E");
        private static readonly Guid FileParamsGuid    = new Guid("CAA16737-FA36-4D43-B3B6-33F0AA44E76B");
        private static readonly Guid VirtualSizeGuid   = new Guid("2FA54224-CD1B-4876-B211-5DBED83BF4B8");
        private static readonly Guid LogicalSectorGuid = new Guid("8141BF1D-A96F-4709-BA47-F233A8FAAB5F");

        private class Header
        {
            public bool Valid;
            public string Problem = "";
            public ulong Sequence;
            public Guid LogGuid;
            public int Version;
            public uint LogLength;
            public ulong LogOffset;
        }

        private class Region
        {
            public Guid Id;
            public long Offset;
            public long Length;
            public bool Required;
        }

        public static InspectResult Inspect(string path)
        {
            InspectResult r = new InspectResult();
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                   FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.RandomAccess))
            {
                long len = fs.Length;
                if (len < 512)
                {
                    r.Errors.Add("File is too small to be a virtual disk (" + len + " bytes) - empty or truncated file.");
                    return r;
                }
                byte[] sig = ReadAt(fs, 0, 8, len);
                if (sig != null && Ascii(sig, 0, 8) == "vhdxfile")
                {
                    r.Format = "VHDX";
                    InspectVhdx(fs, len, r);
                }
                else
                {
                    InspectVhd(fs, len, r);
                }
            }
            return r;
        }

        // ------------------------------------------------------------------ VHDX
        private static void InspectVhdx(FileStream fs, long len, InspectResult r)
        {
            if (len < MB)
            {
                r.Errors.Add("VHDX file is smaller than 1 MB - the header area is truncated.");
                return;
            }

            Header h1 = ReadHeader(fs, 64 * 1024, len);
            Header h2 = ReadHeader(fs, 128 * 1024, len);
            if (!h1.Valid && !h2.Valid)
            {
                r.Errors.Add("Both VHDX headers are invalid (header 1: " + h1.Problem + ", header 2: " + h2.Problem + ") - the disk cannot be opened.");
                return;
            }
            if (!h1.Valid) r.Warnings.Add("VHDX header 1 is damaged (" + h1.Problem + "); header 2 is valid, redundancy is lost.");
            if (!h2.Valid) r.Warnings.Add("VHDX header 2 is damaged (" + h2.Problem + "); header 1 is valid, redundancy is lost.");

            Header cur = (h1.Valid && (!h2.Valid || h1.Sequence >= h2.Sequence)) ? h1 : h2;
            if (cur.Version != 1) r.Errors.Add("Unsupported VHDX header version " + cur.Version + ".");
            if (cur.LogGuid != Guid.Empty) r.LogReplayPending = true;
            if (cur.LogLength > 0 && ((long)cur.LogOffset < MB || (long)cur.LogOffset + cur.LogLength > len))
                r.Errors.Add("VHDX log region points outside the file - the file is truncated or the header is corrupt.");

            string p1, p2;
            List<Region> rt1 = ReadRegionTable(fs, 192 * 1024, len, out p1);
            List<Region> rt2 = ReadRegionTable(fs, 256 * 1024, len, out p2);
            if (rt1 == null && rt2 == null)
            {
                r.Errors.Add("Both VHDX region tables are invalid (table 1: " + p1 + ", table 2: " + p2 + ") - the disk cannot be opened.");
                return;
            }
            if (rt1 == null) r.Warnings.Add("VHDX region table 1 is damaged (" + p1 + "); table 2 is valid, redundancy is lost.");
            if (rt2 == null) r.Warnings.Add("VHDX region table 2 is damaged (" + p2 + "); table 1 is valid, redundancy is lost.");
            if (rt1 != null && rt2 != null && !SameRegions(rt1, rt2)) r.Warnings.Add("The two VHDX region tables are not identical.");
            List<Region> rt = rt1 ?? rt2;

            Region bat = null, meta = null;
            bool regionOutside = false;
            foreach (Region e in rt)
            {
                if (e.Id == BatGuid) bat = e;
                else if (e.Id == MetadataGuid) meta = e;
                else if (e.Required) r.Errors.Add("VHDX contains an unknown required region " + e.Id + " - Windows will refuse to open it.");

                if (e.Offset < MB || (e.Offset % MB) != 0 || e.Offset + e.Length > len)
                {
                    regionOutside = true;
                    r.Errors.Add("VHDX " + RegionName(e.Id) + " region lies outside the file (offset " + e.Offset + ", length " + e.Length + ", file size " + len + ") - the file is truncated or corrupt.");
                }
            }
            if (bat == null) { r.Errors.Add("VHDX region table has no BAT region."); return; }
            if (meta == null) { r.Errors.Add("VHDX region table has no metadata region."); return; }
            if (regionOutside) return;

            // ---- metadata
            if (meta.Length > 64 * MB) { r.Errors.Add("VHDX metadata region has an implausible size (" + meta.Length + " bytes)."); return; }
            byte[] md = ReadAt(fs, meta.Offset, (int)meta.Length, len);
            if (md == null || md.Length < 32 || Ascii(md, 0, 8) != "metadata")
            {
                r.Errors.Add("VHDX metadata table has an invalid signature.");
                return;
            }
            int count = BitConverter.ToUInt16(md, 10);
            if (count > 2047 || 32 + count * 32 > md.Length)
            {
                r.Errors.Add("VHDX metadata table has an invalid entry count (" + count + ").");
                return;
            }
            bool haveParams = false, haveSize = false, haveSector = false;
            uint flags = 0;
            for (int i = 0; i < count; i++)
            {
                int o = 32 + i * 32;
                Guid id = GuidAt(md, o);
                uint itemOff = BitConverter.ToUInt32(md, o + 16);
                uint itemLen = BitConverter.ToUInt32(md, o + 20);
                if ((long)itemOff + itemLen > md.Length)
                {
                    r.Errors.Add("VHDX metadata item " + id + " points outside the metadata region.");
                    continue;
                }
                if (id == FileParamsGuid && itemLen >= 8)
                {
                    r.BlockSize = BitConverter.ToUInt32(md, (int)itemOff);
                    flags = BitConverter.ToUInt32(md, (int)itemOff + 4);
                    haveParams = true;
                }
                else if (id == VirtualSizeGuid && itemLen >= 8)
                {
                    r.VirtualSize = (long)BitConverter.ToUInt64(md, (int)itemOff);
                    haveSize = true;
                }
                else if (id == LogicalSectorGuid && itemLen >= 4)
                {
                    r.LogicalSectorSize = (int)BitConverter.ToUInt32(md, (int)itemOff);
                    haveSector = true;
                }
            }
            if (!haveParams || !haveSize || !haveSector)
            {
                r.Errors.Add("VHDX metadata is missing required items (file parameters / virtual disk size / logical sector size).");
                return;
            }
            r.HasParent = (flags & 2) != 0;
            r.DiskType = r.HasParent ? "Differencing" : (((flags & 1) != 0) ? "Fixed" : "Dynamic");

            if (r.BlockSize < MB || r.BlockSize > 256 * MB || (r.BlockSize & (r.BlockSize - 1)) != 0)
            {
                r.Errors.Add("VHDX metadata contains an invalid block size (" + r.BlockSize + ").");
                return;
            }
            if (r.LogicalSectorSize != 512 && r.LogicalSectorSize != 4096)
            {
                r.Errors.Add("VHDX metadata contains an invalid logical sector size (" + r.LogicalSectorSize + ").");
                return;
            }
            if (r.VirtualSize <= 0 || (r.VirtualSize % r.LogicalSectorSize) != 0)
            {
                r.Errors.Add("VHDX metadata contains an invalid virtual disk size (" + r.VirtualSize + ").");
                return;
            }

            // ---- BAT
            long chunkRatio = (8388608L * r.LogicalSectorSize) / r.BlockSize;
            long dataBlocks = (r.VirtualSize + r.BlockSize - 1) / r.BlockSize;
            long total = r.HasParent
                ? ((dataBlocks + chunkRatio - 1) / chunkRatio) * (chunkRatio + 1)
                : dataBlocks + (dataBlocks - 1) / chunkRatio;
            if (total * 8 > bat.Length)
            {
                r.Errors.Add("VHDX BAT region is too small for the declared virtual disk size.");
                return;
            }
            if (total * 8 > 512 * MB)
            {
                r.Notes.Add("BAT is too large to be verified (" + total + " entries) - BAT check skipped.");
                return;
            }
            byte[] b = ReadAt(fs, bat.Offset, (int)(total * 8), len);
            if (b == null) { r.Errors.Add("VHDX BAT could not be read completely."); return; }

            long logStart = (long)cur.LogOffset, logEnd = logStart + cur.LogLength;
            long allocated = 0, beyond = 0, badState = 0, overlap = 0, dup = 0;
            Dictionary<long, bool> seen = new Dictionary<long, bool>();
            for (long i = 0; i < total; i++)
            {
                ulong e = BitConverter.ToUInt64(b, (int)(i * 8));
                int state = (int)(e & 7UL);
                long off = (long)(e >> 20) * MB;
                bool isBitmap = ((i + 1) % (chunkRatio + 1)) == 0;
                long size;
                if (isBitmap)
                {
                    if (state == 0) continue;
                    if (state != 6) { badState++; continue; }
                    size = MB;
                }
                else
                {
                    if (state <= 3) continue;                       // not present / undefined / zero / unmapped
                    if (state == 4 || state == 5) { badState++; continue; }
                    if (state == 7 && !r.HasParent) { badState++; continue; }
                    size = r.BlockSize;
                    allocated++;
                }
                if (off < MB
                    || Intersects(off, size, bat.Offset, bat.Length)
                    || Intersects(off, size, meta.Offset, meta.Length)
                    || (cur.LogLength > 0 && Intersects(off, size, logStart, logEnd - logStart)))
                { overlap++; continue; }
                if (off + size > len) { beyond++; continue; }
                if (seen.ContainsKey(off)) dup++; else seen[off] = true;
            }
            r.AllocatedBytes = allocated * r.BlockSize;

            if (beyond > 0)   r.Errors.Add(beyond + " allocated block(s) point beyond the end of the file - the VHDX is truncated (incomplete copy / interrupted write / full storage).");
            if (overlap > 0)  r.Errors.Add(overlap + " BAT entr(y/ies) point into the header, log, BAT or metadata area - the BAT is corrupt.");
            if (dup > 0)      r.Errors.Add(dup + " block(s) are cross-linked (two BAT entries point to the same data) - the BAT is corrupt.");
            if (badState > 0) r.Errors.Add(badState + " BAT entr(y/ies) have an invalid state - the BAT is corrupt.");
        }

        private static Header ReadHeader(FileStream fs, long off, long len)
        {
            Header h = new Header();
            byte[] b = ReadAt(fs, off, 4096, len);
            if (b == null) { h.Problem = "not readable"; return h; }
            if (Ascii(b, 0, 4) != "head") { h.Problem = "bad signature"; return h; }
            uint stored = BitConverter.ToUInt32(b, 4);
            b[4] = 0; b[5] = 0; b[6] = 0; b[7] = 0;
            if (Crc32C.Compute(b, 0, 4096) != stored) { h.Problem = "checksum mismatch"; return h; }
            h.Valid = true;
            h.Sequence = BitConverter.ToUInt64(b, 8);
            h.LogGuid = GuidAt(b, 48);
            h.Version = BitConverter.ToUInt16(b, 66);
            h.LogLength = BitConverter.ToUInt32(b, 68);
            h.LogOffset = BitConverter.ToUInt64(b, 72);
            return h;
        }

        private static List<Region> ReadRegionTable(FileStream fs, long off, long len, out string problem)
        {
            problem = "";
            byte[] b = ReadAt(fs, off, 65536, len);
            if (b == null) { problem = "not readable"; return null; }
            if (Ascii(b, 0, 4) != "regi") { problem = "bad signature"; return null; }
            uint stored = BitConverter.ToUInt32(b, 4);
            b[4] = 0; b[5] = 0; b[6] = 0; b[7] = 0;
            if (Crc32C.Compute(b, 0, 65536) != stored) { problem = "checksum mismatch"; return null; }
            uint count = BitConverter.ToUInt32(b, 8);
            if (count > 2047) { problem = "invalid entry count"; return null; }
            List<Region> list = new List<Region>();
            for (int i = 0; i < (int)count; i++)
            {
                int o = 16 + i * 32;
                Region e = new Region();
                e.Id = GuidAt(b, o);
                e.Offset = (long)BitConverter.ToUInt64(b, o + 16);
                e.Length = BitConverter.ToUInt32(b, o + 24);
                e.Required = (BitConverter.ToUInt32(b, o + 28) & 1) != 0;
                list.Add(e);
            }
            return list;
        }

        private static bool SameRegions(List<Region> a, List<Region> b)
        {
            if (a.Count != b.Count) return false;
            for (int i = 0; i < a.Count; i++)
                if (a[i].Id != b[i].Id || a[i].Offset != b[i].Offset || a[i].Length != b[i].Length || a[i].Required != b[i].Required) return false;
            return true;
        }

        private static string RegionName(Guid id)
        {
            if (id == BatGuid) return "BAT";
            if (id == MetadataGuid) return "metadata";
            return id.ToString();
        }

        private static bool Intersects(long aStart, long aLen, long bStart, long bLen)
        {
            return aStart < bStart + bLen && bStart < aStart + aLen;
        }

        // ------------------------------------------------------------------ VHD
        private static void InspectVhd(FileStream fs, long len, InspectResult r)
        {
            byte[] footer = ReadAt(fs, len - 512, 512, len);
            long footerPos = len - 512;
            bool footerOk = footer != null && Ascii(footer, 0, 8) == "conectix";
            if (!footerOk)
            {
                byte[] f2 = ReadAt(fs, len - 511, 511, len);  // very old VHDs have a 511 byte footer
                if (f2 != null && Ascii(f2, 0, 8) == "conectix")
                {
                    footer = new byte[512];
                    Buffer.BlockCopy(f2, 0, footer, 0, 511);
                    footerOk = true;
                    footerPos = len - 511;
                }
            }
            byte[] head = ReadAt(fs, 0, 512, len);
            bool headOk = head != null && Ascii(head, 0, 8) == "conectix";

            if (!footerOk && !headOk)
            {
                r.Errors.Add("No VHD or VHDX signature found - the file is not a valid virtual disk or is heavily corrupted.");
                return;
            }
            r.Format = "VHD";
            if (!footerOk)
            {
                r.Errors.Add("VHD footer is missing at the end of the file - the file is truncated (header copy at offset 0 is present).");
                footer = head;
            }

            if (!VhdChecksumOk(footer, 512, 64)) r.Errors.Add("VHD footer checksum mismatch - footer is corrupt.");

            uint diskType = BE32(footer, 60);
            long currentSize = (long)BE64(footer, 48);
            r.VirtualSize = currentSize;
            if (footer[84] != 0) r.Warnings.Add("VHD footer has the 'saved state' flag set.");

            if (diskType == 2)
            {
                r.DiskType = "Fixed";
                if (footerOk && footerPos < currentSize) r.Errors.Add("Fixed VHD is shorter than its declared size - the file is truncated.");
                else if (footerOk && footerPos > currentSize) r.Warnings.Add("Fixed VHD is larger than its declared size.");
                r.AllocatedBytes = currentSize;
                return;
            }
            if (diskType != 3 && diskType != 4)
            {
                r.Errors.Add("VHD footer contains an unknown disk type (" + diskType + ").");
                return;
            }
            r.DiskType = diskType == 3 ? "Dynamic" : "Differencing";
            r.HasParent = diskType == 4;

            if (!headOk) r.Errors.Add("Dynamic VHD has no footer copy at offset 0 - the start of the file is corrupt.");
            else if (footerOk && !SameBytes(head, footer, 512)) r.Warnings.Add("The footer copy at offset 0 differs from the footer at the end of the file.");

            long dataOffset = (long)BE64(footer, 16);
            byte[] dyn = ReadAt(fs, dataOffset, 1024, len);
            if (dyn == null || Ascii(dyn, 0, 8) != "cxsparse")
            {
                r.Errors.Add("VHD dynamic disk header is missing or has an invalid signature.");
                return;
            }
            if (!VhdChecksumOk(dyn, 1024, 36)) r.Errors.Add("VHD dynamic disk header checksum mismatch.");

            long tableOffset = (long)BE64(dyn, 16);
            long maxEntries = BE32(dyn, 28);
            long blockSize = BE32(dyn, 32);
            r.BlockSize = blockSize;
            if (blockSize < 512 || (blockSize & (blockSize - 1)) != 0)
            {
                r.Errors.Add("VHD dynamic header contains an invalid block size (" + blockSize + ").");
                return;
            }
            if (maxEntries * blockSize < currentSize) r.Errors.Add("VHD BAT is too small for the declared disk size.");
            if (maxEntries * 4 > 512 * MB) { r.Notes.Add("VHD BAT too large to be verified."); return; }

            byte[] bat = ReadAt(fs, tableOffset, (int)(maxEntries * 4), len);
            if (bat == null)
            {
                r.Errors.Add("VHD BAT lies outside the file - the file is truncated.");
                return;
            }
            long bitmapSize = ((blockSize / 512 / 8) + 511) / 512 * 512;
            long allocated = 0, beyond = 0, dup = 0, overlap = 0;
            Dictionary<long, bool> seen = new Dictionary<long, bool>();
            for (long i = 0; i < maxEntries; i++)
            {
                uint e = BE32(bat, (int)(i * 4));
                if (e == 0xFFFFFFFFu) continue;
                long off = (long)e * 512;
                allocated++;
                if (off < tableOffset + maxEntries * 4 && off + bitmapSize + blockSize > tableOffset) { overlap++; continue; }
                if (off + bitmapSize + blockSize > footerPos) { beyond++; continue; }
                if (seen.ContainsKey(off)) dup++; else seen[off] = true;
            }
            r.AllocatedBytes = allocated * blockSize;
            if (beyond > 0)  r.Errors.Add(beyond + " allocated block(s) point beyond the end of the data - the VHD is truncated.");
            if (overlap > 0) r.Errors.Add(overlap + " BAT entr(y/ies) point into the BAT area - the BAT is corrupt.");
            if (dup > 0)     r.Errors.Add(dup + " block(s) are cross-linked - the BAT is corrupt.");
        }

        private static bool VhdChecksumOk(byte[] b, int size, int checksumOffset)
        {
            uint sum = 0;
            for (int i = 0; i < size; i++)
            {
                if (i >= checksumOffset && i < checksumOffset + 4) continue;
                sum += b[i];
            }
            return (~sum) == BE32(b, checksumOffset);
        }

        // ------------------------------------------------------------------ helpers
        private static byte[] ReadAt(FileStream fs, long offset, int count, long len)
        {
            if (offset < 0 || count < 0 || offset + count > len) return null;
            byte[] buf = new byte[count];
            fs.Seek(offset, SeekOrigin.Begin);
            int read = 0;
            while (read < count)
            {
                int n = fs.Read(buf, read, count - read);
                if (n <= 0) return null;
                read += n;
            }
            return buf;
        }

        private static string Ascii(byte[] b, int o, int n) { return Encoding.ASCII.GetString(b, o, n); }

        private static Guid GuidAt(byte[] b, int o)
        {
            byte[] g = new byte[16];
            Buffer.BlockCopy(b, o, g, 0, 16);
            return new Guid(g);
        }

        private static uint BE32(byte[] b, int o)
        {
            return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
        }

        private static ulong BE64(byte[] b, int o)
        {
            return ((ulong)BE32(b, o) << 32) | BE32(b, o + 4);
        }

        private static bool SameBytes(byte[] a, byte[] b, int n)
        {
            for (int i = 0; i < n; i++) if (a[i] != b[i]) return false;
            return true;
        }
    }
}
'@

if (-not ('FslCheck.VhdInspector' -as [type])) {
    Add-Type -TypeDefinition $inspectorSource -Language CSharp
}
#endregion

#region ---------- Helper functions ----------
function Get-InnermostException {
    param([System.Exception]$Exception)
    $ex = $Exception
    while ($ex.InnerException) { $ex = $ex.InnerException }
    return $ex
}

function Test-FileInUse {
    # Returns Yes / No / AccessDenied / Unknown.
    # Opening for read with FileShare.Read fails when another process holds a write handle (attached container).
    param([string]$LiteralPath)
    try {
        $fs = [System.IO.File]::Open($LiteralPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        $fs.Dispose()
        return 'No'
    }
    catch {
        $ex = Get-InnermostException $_.Exception
        if ($ex -is [System.UnauthorizedAccessException]) { return 'AccessDenied' }
        if ($ex -is [System.IO.IOException]) {
            $code = $ex.HResult -band 0xFFFF
            if ($code -eq 32 -or $code -eq 33) { return 'Yes' }   # sharing / lock violation
        }
        return 'Unknown'
    }
}

function Test-IsAdmin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return ([System.Security.Principal.WindowsPrincipal]$id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Format-GB {
    param($Bytes)
    if ($null -eq $Bytes -or $Bytes -lt 0) { return $null }
    return [math]::Round($Bytes / 1GB, 2)
}

function ConvertTo-HtmlText {
    param($Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function New-ContainerRecord {
    param([System.IO.FileInfo]$File, [string]$Root)

    $rel = $File.FullName.Substring($Root.Length).TrimStart('\')
    $rec = [pscustomobject]@{
        Status            = ''
        Root              = $Root
        RelativePath      = $rel
        FullName          = $File.FullName
        FileName          = $File.Name
        UserName          = $null
        SID               = $null
        ContainerType     = 'Unknown'
        Format            = ''
        DiskType          = ''
        FileSizeBytes     = $File.Length
        VirtualSizeBytes  = $null
        AllocatedBytes    = $null
        Created           = $File.CreationTime
        LastModified      = $File.LastWriteTime
        DaysSinceModified = [int][math]::Floor(((Get-Date) - $File.LastWriteTime).TotalDays)
        InUse             = ''
        LogReplayPending  = $false
        ReplicaCount      = ''
        DeepScan          = 'NotRequested'
        FileSystem        = ''
        FreeSpacePercent  = $null
        CompanionFiles    = ''
        Attach            = 'NotTested'
        DataReadable      = 'NotTested'
        DataCheck         = ''
        HasLockFile       = $false
        FsRepairable      = $false
        Repair            = 'NotRequested'
        BackupFile        = ''
        FsErrors          = New-Object 'System.Collections.Generic.List[string]'
        Errors            = New-Object 'System.Collections.Generic.List[string]'
        Warnings          = New-Object 'System.Collections.Generic.List[string]'
        Notes             = New-Object 'System.Collections.Generic.List[string]'
    }

    # FSLogix naming: Profile_<user>.vhdx / ODFC_<user>.vhdx, folder <SID>_<user> or <user>_<SID>
    if ($File.BaseName -match '^(?<type>Profile|ODFC)_(?<user>.+)$') {
        if ($Matches['type'] -eq 'ODFC') { $rec.ContainerType = 'Office (ODFC)' } else { $rec.ContainerType = 'Profile' }
        $rec.UserName = $Matches['user']
    }
    else {
        $rec.Notes.Add('File name does not follow the default FSLogix naming (Profile_<user> / ODFC_<user>).')
    }
    $folder = $File.Directory.Name
    if (($folder -match '^(?<sid>S-1-\d+(-\d+)+)_(?<user>.+)$') -or ($folder -match '^(?<user>.+?)_(?<sid>S-1-\d+(-\d+)+)$')) {
        $rec.SID = $Matches['sid']
        if (-not $rec.UserName) { $rec.UserName = $Matches['user'] }
    }
    return $rec
}

function Invoke-StructureCheck {
    param($Record)

    $Record.InUse = Test-FileInUse -LiteralPath $Record.FullName
    if ($Record.InUse -eq 'AccessDenied') {
        $Record.Errors.Add('Access denied - the scanning account cannot read the file (check share and NTFS permissions).')
        return
    }

    try {
        $res = [FslCheck.VhdInspector]::Inspect($Record.FullName)
    }
    catch {
        $ex = Get-InnermostException $_.Exception
        if ($ex -is [System.UnauthorizedAccessException]) {
            $Record.Errors.Add('Access denied - the scanning account cannot read the file (check share and NTFS permissions).')
        }
        else {
            $Record.Errors.Add("File could not be read: $($ex.Message)")
        }
        return
    }

    $Record.Format = $res.Format
    $Record.DiskType = $res.DiskType
    if ($res.VirtualSize -gt 0) { $Record.VirtualSizeBytes = $res.VirtualSize }
    if ($res.AllocatedBytes -ge 0) { $Record.AllocatedBytes = $res.AllocatedBytes }
    $Record.LogReplayPending = $res.LogReplayPending
    foreach ($m in $res.Errors)   { $Record.Errors.Add($m) }
    foreach ($m in $res.Warnings) { $Record.Warnings.Add($m) }
    foreach ($m in $res.Notes)    { $Record.Notes.Add($m) }

    $ext = [System.IO.Path]::GetExtension($Record.FileName).TrimStart('.').ToUpperInvariant()
    if ($res.Format -in 'VHD', 'VHDX' -and $ext -ne $res.Format) {
        $Record.Warnings.Add("File extension .$ext does not match the real format ($($res.Format)).")
    }

    if ($res.LogReplayPending) {
        if ($Record.InUse -eq 'Yes') {
            $Record.Notes.Add('VHDX log is open - expected, the container is attached right now.')
        }
        else {
            $Record.Warnings.Add('VHDX log replay pending - the container was not cleanly detached (session host crash, network/storage outage, forced logoff). Windows replays the log on the next attach; if the attach fails, restore from a replica or backup. Expected if the user is logged on right now via Cloud Cache.')
        }
    }
    if ($res.HasParent) {
        $Record.Notes.Add('Differencing disk (has a parent) - the parent chain is not verified by this script.')
    }
    if ($Record.InUse -eq 'Yes') {
        $Record.Notes.Add('Container is in use (open write handle - active session).')
    }
}

function Test-WorkSpace {
    param([string]$WorkFolder, [long]$Bytes)
    $drive = New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($WorkFolder))
    return ($drive.AvailableFreeSpace -ge ($Bytes * 1.1 + 1GB))
}

function Get-ImageVolumes {
    # Waits until an attached image (always a WORK COPY) surfaces as a disk and returns its data volumes.
    # FSLogix containers carry the "no default drive letter" partition attribute, so a temporary drive
    # letter is assigned to the copy (needed for the CHKDSK fallback and the folder check).
    param([string]$ImagePath)
    $disk = $null
    for ($i = 0; $i -lt 30 -and -not $disk; $i++) {
        $img = Get-DiskImage -ImagePath $ImagePath -ErrorAction SilentlyContinue
        if ($img -and $img.Attached -and $null -ne $img.Number) {
            $disk = Get-Disk -Number $img.Number -ErrorAction SilentlyContinue
        }
        if (-not $disk) { Start-Sleep -Milliseconds 500 }
    }
    if (-not $disk) { return [pscustomobject]@{ Disk = $null; Volumes = @() } }
    Start-Sleep -Seconds 2

    $parts = @(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue | Where-Object { $_.Type -ne 'Reserved' })
    foreach ($part in $parts) {
        if (-not $part.DriveLetter -or $part.DriveLetter -eq [char]0) {
            try { $part | Add-PartitionAccessPath -AssignDriveLetter -ErrorAction Stop } catch { }
        }
    }
    if ($parts.Count -gt 0) { Start-Sleep -Seconds 1 }
    $vols = @(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue |
              Where-Object { $_.Type -ne 'Reserved' } |
              Get-Volume -ErrorAction SilentlyContinue |
              Where-Object { $_.Size -gt 0 })
    return [pscustomobject]@{ Disk = $disk; Volumes = $vols }
}

function Get-VolumeTarget {
    # Drive letter if present, otherwise the volume GUID path (both are accepted by chkdsk).
    param($Volume)
    if ($Volume.DriveLetter -and $Volume.DriveLetter -ne [char]0) { return "$($Volume.DriveLetter):" }
    if ($Volume.Path) { return $Volume.Path.TrimEnd('\') }
    return $null
}

function Test-VolumeFileSystem {
    # Read-only file system scan. Returns Ran / Clean / Detail.
    param($Volume)
    $rvError = $null
    try {
        $res = [string]($Volume | Repair-Volume -Scan -ErrorAction Stop)
        $explain = switch -Wildcard ($res) {
            'NoErrorsFound'        { 'no errors' }
            '*AlsoNeedSpotFix'     { 'the volume attaches and is readable, but NTFS found metadata errors; some were fixed online on the scan copy, the rest needs an offline spot fix (chkdsk /spotfix or /f)' }
            '*SpotFixNeeded*'      { 'the volume attaches and is readable, but NTFS found metadata errors that need an offline spot fix (chkdsk /spotfix or /f)' }
            '*FullRepairNeeded*'   { 'NTFS found errors that need a full offline repair (chkdsk /f)' }
            '*FixedOnline*'        { 'NTFS found errors and fixed them online on the scan copy - the original still contains them' }
            default                { 'see Repair-Volume documentation' }
        }
        return [pscustomobject]@{ Ran = $true; Clean = ($res -eq 'NoErrorsFound'); Detail = "Repair-Volume -Scan: $res = $explain" }
    }
    catch {
        $rvError = (Get-InnermostException $_.Exception).Message
    }
    $target = Get-VolumeTarget -Volume $Volume
    if ($target) {
        $out = & chkdsk.exe $target 2>&1
        $code = $LASTEXITCODE
        $tail = (@($out | Where-Object { "$_".Trim() }) | Select-Object -Last 3) -join ' | '
        if ($code -eq 0) { return [pscustomobject]@{ Ran = $true; Clean = $true; Detail = 'CHKDSK (read-only): no problems' } }
        if ($code -eq 2) { return [pscustomobject]@{ Ran = $true; Clean = $true; Detail = 'CHKDSK (read-only): minor cleanup suggested (exit code 2)' } }
        return [pscustomobject]@{ Ran = $true; Clean = $false; Detail = "CHKDSK (read-only) exit code ${code}: $tail" }
    }
    return [pscustomobject]@{ Ran = $false; Clean = $false; Detail = "Repair-Volume failed ($rvError) and the volume has no drive letter / path for CHKDSK" }
}

function Test-ContainerData {
    # Checks that the data inside an attached container (WORK COPY) can really be read:
    # root listing, expected folder, NTUSER.DAT registry signature (profile containers) and a sample
    # of files read from disk (first 64 KB each). Reparse points (profile junctions) are not followed.
    param([string]$VolumeRoot, [string]$ContainerType, [int]$SampleSize = 200)

    $details = New-Object 'System.Collections.Generic.List[string]'
    $result = [pscustomobject]@{ Readable = 'No'; Detail = ''; MissingFolder = $null; FailedFiles = '' }

    try {
        $top = @(Get-ChildItem -LiteralPath $VolumeRoot -Force -ErrorAction Stop)
    }
    catch {
        $result.Detail = "the root of the volume cannot be listed ($((Get-InnermostException $_.Exception).Message))"
        return $result
    }

    $expected = $null
    if ($ContainerType -eq 'Profile') { $expected = 'Profile' }
    elseif ($ContainerType -eq 'Office (ODFC)') { $expected = 'ODFC' }
    $base = $VolumeRoot
    if ($expected) {
        $exp = Join-Path -Path $VolumeRoot -ChildPath $expected
        if (Test-Path -LiteralPath $exp) { $base = $exp }
        else { $result.MissingFolder = $expected; $details.Add("folder \$expected missing") }
    }
    if ($top.Count -eq 0) { $details.Add('volume is empty') }

    $hiveBad = $false
    if ($ContainerType -eq 'Profile' -and -not $result.MissingFolder) {
        $hive = Join-Path -Path $base -ChildPath 'NTUSER.DAT'
        if (Test-Path -LiteralPath $hive) {
            try {
                $fs = [System.IO.File]::Open($hive, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                try {
                    $sig = New-Object byte[] 4
                    $n = $fs.Read($sig, 0, 4)
                }
                finally { $fs.Dispose() }
                if ($n -eq 4 -and [System.Text.Encoding]::ASCII.GetString($sig) -eq 'regf') { $details.Add('NTUSER.DAT valid (regf)') }
                else { $hiveBad = $true; $details.Add('NTUSER.DAT has no valid registry signature') }
            }
            catch {
                $hiveBad = $true
                $details.Add("NTUSER.DAT not readable ($((Get-InnermostException $_.Exception).Message))")
            }
        }
        else {
            $hiveBad = $true
            $details.Add('NTUSER.DAT missing')
        }
    }

    # sample read
    $ok = 0; $ioErr = 0; $denied = 0; $dirErr = 0
    $failed = New-Object 'System.Collections.Generic.List[string]'
    $buffer = New-Object byte[] 65536
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($base)
    while ($stack.Count -gt 0 -and ($ok + $ioErr + $denied) -lt $SampleSize) {
        $dir = $stack.Pop()
        $entries = $null
        try { $entries = (New-Object System.IO.DirectoryInfo $dir).GetFileSystemInfos() }
        catch {
            $ex = Get-InnermostException $_.Exception
            if ($ex -is [System.UnauthorizedAccessException]) { $denied++ } else { $dirErr++; if ($failed.Count -lt 3) { $failed.Add($dir) } }
            continue
        }
        foreach ($e in $entries) {
            if (($ok + $ioErr + $denied) -ge $SampleSize) { break }
            if ($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            if ($e -is [System.IO.DirectoryInfo]) { $stack.Push($e.FullName); continue }
            try {
                $fs = [System.IO.File]::Open($e.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                try { [void]$fs.Read($buffer, 0, $buffer.Length) } finally { $fs.Dispose() }
                $ok++
            }
            catch {
                $ex = Get-InnermostException $_.Exception
                if ($ex -is [System.UnauthorizedAccessException]) { $denied++ }
                else { $ioErr++; if ($failed.Count -lt 3) { $failed.Add($e.FullName.Substring($VolumeRoot.Length)) } }
            }
        }
    }
    $details.Add(("sample: {0} file(s) read OK, {1} read error(s), {2} folder error(s), {3} access denied" -f $ok, $ioErr, $dirErr, $denied))
    if ($failed.Count -gt 0) { $result.FailedFiles = $failed -join ', '; $details.Add("failed: $($result.FailedFiles)") }

    if ($ContainerType -eq 'Profile' -and ($hiveBad -or $result.MissingFolder)) { $result.Readable = 'No' }
    elseif ($ok -eq 0 -and ($ioErr + $dirErr) -gt 0) { $result.Readable = 'No' }
    elseif (($ioErr + $dirErr) -gt 0) { $result.Readable = 'Partial' }
    elseif ($ok -eq 0 -and $denied -gt 0) { $result.Readable = 'AccessDenied' }
    else { $result.Readable = 'Yes' }

    $result.Detail = $details -join '; '
    return $result
}

function Add-DataResult {
    # Copies a Test-ContainerData result into a record and adds the matching findings.
    param($Record, $Data)
    $Record.DataReadable = $Data.Readable
    $Record.DataCheck = $Data.Detail
    switch ($Data.Readable) {
        'No'           { $Record.Errors.Add("Data inside the container are NOT readable - $($Data.Detail). The user would get a broken or temporary profile.") }
        'Partial'      { $Record.Errors.Add("Data inside the container are only partially readable (read errors = damaged files / file system) - $($Data.Detail).") }
        'AccessDenied' { $Record.Warnings.Add("Data check inconclusive - access to the files inside the container was denied to the scanning account ($($Data.Detail)).") }
    }
    if ($Data.MissingFolder -and $Record.ContainerType -ne 'Profile') {
        $Record.Warnings.Add("Expected root folder '\$($Data.MissingFolder)' not found inside the container.")
    }
}

function Repair-VolumeFileSystem {
    # Offline repair of a volume of a WORK COPY. Returns a short description of what was run.
    param($Volume)
    $rvError = $null
    try {
        $res = [string]($Volume | Repair-Volume -OfflineScanAndFix -ErrorAction Stop)
        return "Repair-Volume -OfflineScanAndFix: $res"
    }
    catch {
        $rvError = (Get-InnermostException $_.Exception).Message
    }
    $target = Get-VolumeTarget -Volume $Volume
    if (-not $target) { throw "Repair-Volume failed ($rvError) and the volume has no drive letter / path for CHKDSK." }
    # /X forces the dismount of the copy's volume; 'N' answers a possible "schedule at restart" prompt.
    $out = 'N' | & chkdsk.exe $target /f /x 2>&1
    $code = $LASTEXITCODE
    $tail = (@($out | Where-Object { "$_".Trim() }) | Select-Object -Last 2) -join ' | '
    return "Repair-Volume failed ($rvError); CHKDSK /F exit code ${code}: $tail"
}

function Remove-WorkCopy {
    param([string]$ImagePath, [bool]$Attached)
    if ($Attached) { Dismount-DiskImage -ImagePath $ImagePath -ErrorAction SilentlyContinue | Out-Null }
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $ImagePath); $i++) {
        try { Remove-Item -LiteralPath $ImagePath -Force -ErrorAction Stop } catch { Start-Sleep -Seconds 1 }
    }
    if (Test-Path -LiteralPath $ImagePath) { Write-Warning "Could not delete the work copy $ImagePath - delete it manually." }
}

function Invoke-DeepScan {
    param($Record, [string]$WorkFolder, [int]$MinFreeSpacePercent)

    if ($Record.InUse -ne 'No') {
        $Record.DeepScan = 'Skipped'
        $Record.Attach = 'NotTested (in use)'
        $Record.Notes.Add('Deep scan skipped - the container is in use or its state is unknown.')
        return
    }
    if ($Record.Errors.Count -gt 0) {
        $Record.DeepScan = 'Skipped'
        $Record.Attach = 'NotTested (structural errors - attach would fail)'
        $Record.DataReadable = 'No'
        $Record.DataCheck = 'container structure is damaged - data not accessible without restore'
        $Record.Notes.Add('Deep scan skipped - structural errors were found already.')
        return
    }

    $copy = Join-Path -Path $WorkFolder -ChildPath ('scan_{0}_{1}' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)), $Record.FileName)
    $attached = $false
    try {
        if (-not (Test-WorkSpace -WorkFolder $WorkFolder -Bytes $Record.FileSizeBytes)) {
            $Record.DeepScan = 'Skipped'
            $Record.Notes.Add('Deep scan skipped - not enough free space in the work folder.')
            return
        }

        Copy-Item -LiteralPath $Record.FullName -Destination $copy -ErrorAction Stop

        try {
            Mount-DiskImage -ImagePath $copy -ErrorAction Stop | Out-Null
            $attached = $true
            $Record.Attach = 'Yes'
        }
        catch {
            $Record.DeepScan = 'Failed'
            $Record.Attach = 'No'
            $Record.DataReadable = 'No'
            $Record.DataCheck = 'container could not be attached'
            $Record.Errors.Add("Container cannot be attached (FSLogix would fail the same way): $((Get-InnermostException $_.Exception).Message)")
            return
        }

        $img = Get-ImageVolumes -ImagePath $copy
        if (-not $img.Disk) {
            $Record.DeepScan = 'Failed'
            $Record.Warnings.Add('Deep scan: disk image attached but no disk object appeared in time.')
            return
        }
        if ($img.Volumes.Count -eq 0) {
            $Record.DeepScan = 'Failed'
            $Record.Attach = 'Yes (no volume)'
            $Record.DataReadable = 'No'
            $Record.DataCheck = 'no partition / volume inside the container'
            $Record.Errors.Add('Deep scan: no partition / volume found inside the container (partition table damaged or disk never formatted).')
            return
        }

        $failed = $false
        foreach ($vol in $img.Volumes) {
            $fsType = [string]$vol.FileSystemType
            $Record.FileSystem = $fsType
            if (-not $fsType -or $fsType -in 'Unknown', 'RAW') {
                $failed = $true
                $Record.Attach = 'Yes (RAW volume)'
                $Record.DataReadable = 'No'
                $Record.DataCheck = 'file system is RAW / not recognized'
                $Record.Errors.Add('Deep scan: file system is RAW / not recognized - the volume inside the container is corrupt (not repairable by this script, restore from replica or backup).')
                continue
            }

            if ($vol.Size -gt 0) {
                $Record.FreeSpacePercent = [math]::Round(($vol.SizeRemaining / $vol.Size) * 100, 1)
                if ($Record.FreeSpacePercent -lt $MinFreeSpacePercent) {
                    $Record.Warnings.Add(("Only {0} % free space inside the container ({1} GB of {2} GB) - the profile may run full." -f $Record.FreeSpacePercent, (Format-GB $vol.SizeRemaining), (Format-GB $vol.Size)))
                }
            }

            # Data readability (before the FS scan, so the copy reflects the original as closely as possible)
            $volRoot = $null
            if ($vol.DriveLetter -and $vol.DriveLetter -ne [char]0) { $volRoot = "$($vol.DriveLetter):\" } elseif ($vol.Path) { $volRoot = $vol.Path }
            if ($volRoot) {
                Add-DataResult -Record $Record -Data (Test-ContainerData -VolumeRoot $volRoot -ContainerType $Record.ContainerType)
            }
            else {
                $Record.DataReadable = 'NotTested'
                $Record.DataCheck = 'volume has no drive letter / path'
            }

            $fs = Test-VolumeFileSystem -Volume $vol
            if (-not $fs.Ran) {
                $Record.Warnings.Add("Deep scan: file system scan could not be run - $($fs.Detail).")
                if ([string]$vol.HealthStatus -notin '', 'Healthy', '0') {
                    $Record.Warnings.Add("Deep scan: NTFS reports the volume health as '$($vol.HealthStatus)' (the volume is flagged as needing a scan / repair).")
                }
            }
            elseif (-not $fs.Clean) {
                $failed = $true
                $msg = "Deep scan: file system inconsistencies found ($($fs.Detail)) - repairable with -Repair or chkdsk /f on an attached copy."
                $Record.Errors.Add($msg)
                $Record.FsErrors.Add($msg)
                $Record.FsRepairable = $true
            }
            else {
                $Record.Notes.Add("Deep scan: $($fs.Detail).")
            }

        }
        if ($failed) { $Record.DeepScan = 'Failed' } else { $Record.DeepScan = 'Passed' }
    }
    catch {
        $Record.DeepScan = 'Failed'
        $Record.Warnings.Add("Deep scan could not be completed: $((Get-InnermostException $_.Exception).Message)")
    }
    finally {
        Remove-WorkCopy -ImagePath $copy -Attached $attached
    }
}

#---------- Repair ----------
function Set-RepairResult {
    param([object[]]$Targets, [string]$State, [string]$Message, [switch]$AsError)
    foreach ($t in $Targets) {
        if ($t.Repair -eq 'Repaired') { continue }
        $t.Repair = $State
        if ($Message) {
            if ($AsError) { $t.Errors.Add($Message) } else { $t.Notes.Add($Message) }
        }
    }
}

function Get-RepairBlocker {
    # Returns $null when the container may be replaced right now, otherwise the reason why not.
    param($Record, [int]$MinIdleMinutes, [bool]$IgnoreLockFile)
    if (-not (Test-Path -LiteralPath $Record.FullName)) { return 'the file no longer exists' }
    $fi = Get-Item -LiteralPath $Record.FullName -Force
    if ([math]::Abs(($fi.LastWriteTime - $Record.LastModified).TotalSeconds) -gt 2 -or $fi.Length -ne $Record.FileSizeBytes) {
        return 'the file changed since the scan (user logged on?)'
    }
    if (((Get-Date) - $fi.LastWriteTime).TotalMinutes -lt $MinIdleMinutes) {
        return "the file was modified less than $MinIdleMinutes minutes ago"
    }
    if (-not $IgnoreLockFile -and (Test-Path -LiteralPath ($Record.FullName + '.lock'))) {
        return 'a Cloud Cache lock file (.lock) exists - a session may be active (use -IgnoreLockFile only if you are sure the user is logged off)'
    }
    $use = Test-FileInUse -LiteralPath $Record.FullName
    if ($use -ne 'No') { return "the file is in use / not accessible ($use)" }
    return $null
}

function Set-RepairedContainer {
    # Replaces one container with the repaired work copy. Original is kept as backup; rollback on failure.
    param($Target, [string]$RepairedImage, [string]$Stamp, [string]$Detail, $SourceRecord, $DataResult)

    $orig = $Target.FullName
    $tmp = "$orig.repair-tmp"
    $backup = "$orig.$Stamp.bak"
    $before = 'size {0} GB, last modified {1}' -f (Format-GB $Target.FileSizeBytes), $Target.LastModified.ToString('yyyy-MM-dd HH:mm:ss')
    try {
        # 1. upload the repaired copy next to the original under a temporary name (original untouched)
        Copy-Item -LiteralPath $RepairedImage -Destination $tmp -Force -ErrorAction Stop

        # 2. swap: original -> backup, repaired -> original name (keeps ACL / owner / creation time)
        try {
            [System.IO.File]::Replace($tmp, $orig, $backup, $true)
        }
        catch {
            $acl = Get-Acl -LiteralPath $orig
            Rename-Item -LiteralPath $orig -NewName ([System.IO.Path]::GetFileName($backup)) -ErrorAction Stop
            Rename-Item -LiteralPath $tmp -NewName ([System.IO.Path]::GetFileName($orig)) -ErrorAction Stop
            try { Set-Acl -LiteralPath $orig -AclObject $acl -ErrorAction Stop }
            catch { $Target.Warnings.Add("Repaired file: the original permissions could not be re-applied ($((Get-InnermostException $_.Exception).Message)) - check ACL / owner, otherwise FSLogix cannot open it.") }
        }

        # 3. verify the replaced file
        $verify = [FslCheck.VhdInspector]::Inspect($orig)
        if ($verify.Errors.Count -gt 0) { throw ('the replaced file failed the structural check: ' + ($verify.Errors -join '; ')) }

        $fi = Get-Item -LiteralPath $orig -Force
        # the whole file was replaced by a verified copy -> findings of the old file are history now
        $oldFindings = @($Target.Errors) + @($Target.Warnings)
        $Target.Errors.Clear()
        $Target.Warnings.Clear()
        if ($oldFindings.Count -gt 0) { $Target.Notes.Add('Findings before repair: ' + ($oldFindings -join ' | ')) }
        $Target.Repair = 'Repaired'
        $Target.BackupFile = $backup
        $Target.DeepScan = 'Passed (after repair)'
        $Target.Attach = 'Yes'
        if ($DataResult) {
            $Target.DataReadable = $DataResult.Readable
            $Target.DataCheck = 'after repair: ' + $DataResult.Detail
            if ($DataResult.Readable -eq 'Partial') { $Target.Warnings.Add("After repair some files are still not readable (lost during the corruption) - $($DataResult.Detail).") }
        }
        $Target.Notes.Add(("File system repaired {0} ({1}); repaired from {2}. Before repair: {3}. Original kept as backup: {4} - delete it after the user logged on successfully." -f (Get-Date).ToString('yyyy-MM-dd HH:mm'), $Detail, $SourceRecord.FullName, $before, $backup))
        $Target.LastModified = $fi.LastWriteTime
        $Target.FileSizeBytes = $fi.Length
        $Target.DaysSinceModified = 0
        $Target.LogReplayPending = $false
    }
    catch {
        $msg = (Get-InnermostException $_.Exception).Message
        $restored = $true
        if (Test-Path -LiteralPath $backup) {
            try {
                if (Test-Path -LiteralPath $orig) { Remove-Item -LiteralPath $orig -Force -ErrorAction Stop }
                Rename-Item -LiteralPath $backup -NewName ([System.IO.Path]::GetFileName($orig)) -ErrorAction Stop
            }
            catch { $restored = $false }
        }
        $Target.Repair = 'Failed'
        if ($restored) {
            $Target.Errors.Add("Repair failed while replacing the file ($msg) - the original container is unchanged / restored.")
        }
        else {
            $Target.Errors.Add("Repair failed ($msg) and the ORIGINAL COULD NOT BE RESTORED automatically - rename $backup back to $([System.IO.Path]::GetFileName($orig)) immediately!")
        }
    }
    finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-ContainerRepair {
    # Repairs the file system of $Source on a local work copy and replaces every record in $Targets
    # (one container, or all Cloud Cache replicas of it) with the verified repaired copy.
    param($Source, [object[]]$Targets, [string]$WorkFolder, [string]$Stamp, [int]$MinIdleMinutes, [bool]$IgnoreLockFile)

    foreach ($t in $Targets) {
        $why = Get-RepairBlocker -Record $t -MinIdleMinutes $MinIdleMinutes -IgnoreLockFile $IgnoreLockFile
        if ($why) {
            Set-RepairResult -Targets $Targets -State 'Skipped' -Message "Repair skipped - $($t.FullName): $why. Nothing was changed."
            return
        }
    }

    $work = Join-Path -Path $WorkFolder -ChildPath ('repair_{0}_{1}' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)), $Source.FileName)
    $attached = $false
    try {
        if (-not (Test-WorkSpace -WorkFolder $WorkFolder -Bytes $Source.FileSizeBytes)) {
            Set-RepairResult -Targets $Targets -State 'Skipped' -Message 'Repair skipped - not enough free space in the work folder. Nothing was changed.'
            return
        }

        # 1. fresh local copy of the source container
        Copy-Item -LiteralPath $Source.FullName -Destination $work -ErrorAction Stop

        # 2. attach the copy read-write and repair its volume(s)
        Mount-DiskImage -ImagePath $work -ErrorAction Stop | Out-Null
        $attached = $true
        $img = Get-ImageVolumes -ImagePath $work
        if ($img.Volumes.Count -eq 0) {
            Set-RepairResult -Targets $Targets -State 'Failed' -Message 'Repair failed - no volume found in the work copy. Original unchanged.' -AsError
            return
        }
        $log = New-Object 'System.Collections.Generic.List[string]'
        foreach ($vol in $img.Volumes) {
            $pre = Test-VolumeFileSystem -Volume $vol
            if ($pre.Ran -and $pre.Clean) { continue }
            $log.Add((Repair-VolumeFileSystem -Volume $vol))

            # 3. verify the repaired volume
            $vol2 = $null
            if ($vol.UniqueId) { $vol2 = Get-Volume -UniqueId $vol.UniqueId -ErrorAction SilentlyContinue }
            if (-not $vol2) { $vol2 = $vol }
            $post = Test-VolumeFileSystem -Volume $vol2
            if (-not ($post.Ran -and $post.Clean)) {
                Set-RepairResult -Targets $Targets -State 'Failed' -Message "Repair failed - the file system could not be repaired ($($post.Detail)). Original unchanged - restore from a replica or backup." -AsError
                return
            }
        }
        if ($log.Count -eq 0) { $log.Add('no errors found on a fresh copy - re-scanned clean') }

        # data check on the repaired copy - never replace the original with an unreadable container
        $postData = $null
        foreach ($vol in $img.Volumes) {
            $v = $null
            if ($vol.UniqueId) { $v = Get-Volume -UniqueId $vol.UniqueId -ErrorAction SilentlyContinue }
            if (-not $v) { $v = $vol }
            $root = $null
            if ($v.DriveLetter -and $v.DriveLetter -ne [char]0) { $root = "$($v.DriveLetter):\" } elseif ($v.Path) { $root = $v.Path }
            if ($root) { $postData = Test-ContainerData -VolumeRoot $root -ContainerType $Source.ContainerType; break }
        }
        if ($postData -and $postData.Readable -eq 'No') {
            Set-RepairResult -Targets $Targets -State 'Failed' -Message "Repair failed - the data in the repaired copy are still not readable ($($postData.Detail)). Original unchanged - restore from a replica or backup." -AsError
            return
        }

        Dismount-DiskImage -ImagePath $work -ErrorAction Stop | Out-Null
        $attached = $false

        # 4. structural check of the repaired copy
        $chk = [FslCheck.VhdInspector]::Inspect($work)
        if ($chk.Errors.Count -gt 0) {
            Set-RepairResult -Targets $Targets -State 'Failed' -Message ('Repair failed - the repaired copy failed the structural check: ' + ($chk.Errors -join '; ') + ' Original unchanged.') -AsError
            return
        }

        # 5. replace every target (re-check right before touching it)
        foreach ($t in $Targets) {
            $why = Get-RepairBlocker -Record $t -MinIdleMinutes $MinIdleMinutes -IgnoreLockFile $IgnoreLockFile
            if ($why) {
                $t.Repair = 'Skipped'
                $t.Notes.Add("Repair skipped right before replacement - $why. This file was not changed.")
                continue
            }
            Set-RepairedContainer -Target $t -RepairedImage $work -Stamp $Stamp -Detail ($log -join '; ') -SourceRecord $Source -DataResult $postData
        }
    }
    catch {
        Set-RepairResult -Targets $Targets -State 'Failed' -Message "Repair failed - $((Get-InnermostException $_.Exception).Message). Original unchanged." -AsError
    }
    finally {
        Remove-WorkCopy -ImagePath $work -Attached $attached
    }
}
#endregion

#region ---------- Preparation ----------
$startTime = Get-Date
$stamp = $startTime.ToString('yyyyMMdd_HHmmss')

# -WhatIf / -Confirm apply ONLY to the repair step. Internal helper cmdlets (copies, report files,
# mounting work copies) must keep working, so the preference variables are reset after reading them.
$repairWhatIf = [bool]$WhatIfPreference
$noConfirm = [bool]$Force -or ($PSBoundParameters.ContainsKey('Confirm') -and -not [bool]$PSBoundParameters['Confirm'])
$WhatIfPreference = $false
$ConfirmPreference = 'None'

if ($Repair) {
    $DeepScan = [switch]$true
    if ($repairWhatIf) { Write-Host 'REPAIR MODE (WhatIf) - nothing will be changed, the report shows what would be repaired.' -ForegroundColor Yellow }
    else { Write-Host 'REPAIR MODE - containers with repairable file-system errors will be repaired and replaced (backup kept).' -ForegroundColor Yellow }
}

if (-not $ReportFolder) {
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD.ProviderPath }
    $ReportFolder = Join-Path -Path $base -ChildPath 'FSLogixReports'
}
if (-not (Test-Path -LiteralPath $ReportFolder)) {
    New-Item -ItemType Directory -Path $ReportFolder -Force | Out-Null
}

if ($DeepScan) {
    if (-not (Test-IsAdmin)) { throw '-DeepScan requires an elevated PowerShell (local administrator).' }
    if (-not (Get-Command -Name Mount-DiskImage -ErrorAction SilentlyContinue)) { throw '-DeepScan requires the Storage module (Mount-DiskImage).' }
    if (-not (Test-Path -LiteralPath $WorkFolder)) { New-Item -ItemType Directory -Path $WorkFolder -Force | Out-Null }
    $WorkFolder = (Get-Item -LiteralPath $WorkFolder).FullName
    if ($WorkFolder.StartsWith('\\')) { throw '-WorkFolder must be a local folder.' }
}

$scanIssues = New-Object 'System.Collections.Generic.List[string]'
$roots = New-Object 'System.Collections.Generic.List[string]'
foreach ($p in $Path) {
    if (Test-Path -LiteralPath $p -PathType Container) {
        $roots.Add((Get-Item -LiteralPath $p -Force).FullName.TrimEnd('\'))
    }
    else {
        $scanIssues.Add("Location not reachable or not a folder: $p")
        Write-Warning "Location not reachable or not a folder: $p"
    }
}
if ($roots.Count -eq 0) { throw 'None of the given locations is reachable.' }
if ($CloudCache -and $Path.Count -lt 2) {
    $scanIssues.Add('Cloud Cache mode with a single location - replica comparison is not possible. Pass all CCD locations.')
}
if ($CloudCache -and $roots.Count -lt $Path.Count) {
    $scanIssues.Add('At least one Cloud Cache location is unreachable - its replicas are reported as missing.')
}
#endregion

#region ---------- Enumeration ----------
$records = New-Object 'System.Collections.Generic.List[object]'
$companionsByFolder = @{}
$todo = New-Object 'System.Collections.Generic.List[object]'

foreach ($root in $roots) {
    Write-Host "Enumerating $root ..." -ForegroundColor Cyan
    $gciErrors = $null
    $gciParams = @{ LiteralPath = $root; File = $true; Force = $true; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'gciErrors' }
    if (-not $NoRecurse) { $gciParams['Recurse'] = $true }
    $allFiles = @(Get-ChildItem @gciParams)
    foreach ($e in @($gciErrors)) {
        if ($e) { $scanIssues.Add("Enumeration error in ${root}: $($e.Exception.Message)") }
    }
    foreach ($f in $allFiles) {
        $key = $f.DirectoryName.ToLowerInvariant()
        if (-not $companionsByFolder.ContainsKey($key)) { $companionsByFolder[$key] = New-Object 'System.Collections.Generic.List[object]' }
        $companionsByFolder[$key].Add($f)
        if ($f.Extension -in '.vhd', '.vhdx') {
            $todo.Add([pscustomobject]@{ File = $f; Root = $root })
        }
    }
}
Write-Host ("Found {0} container file(s) in {1} location(s)." -f $todo.Count, $roots.Count) -ForegroundColor Cyan
if (-not $CloudCache) {
    $metaCount = @($companionsByFolder.Values | ForEach-Object { $_ } | Where-Object { $_.Name -match '\.vhdx?\.(meta|lock)$' }).Count
    if ($metaCount -gt 0) {
        $scanIssues.Add("Cloud Cache files (.meta / .lock) were found next to the containers, but -CloudCache was not used. If these containers are Cloud Cache replicas, run again with all CCD locations and -CloudCache so replicas are compared and repaired consistently.")
    }
}
#endregion

#region ---------- Per file checks ----------
$i = 0
foreach ($item in $todo) {
    $i++
    $f = $item.File
    Write-Progress -Activity 'Checking FSLogix containers' -Status ("{0}/{1}  {2}" -f $i, $todo.Count, $f.FullName) -PercentComplete ([int](($i / [math]::Max($todo.Count, 1)) * 100))

    $rec = New-ContainerRecord -File $f -Root $item.Root

    # companion files (e.g. Cloud Cache .lock / .meta files next to the container)
    $siblings = $companionsByFolder[$f.DirectoryName.ToLowerInvariant()]
    if ($siblings) {
        $comp = @($siblings | Where-Object { $_.Name -ne $f.Name -and $_.Name.StartsWith($f.Name + '.', [System.StringComparison]::OrdinalIgnoreCase) } |
                  ForEach-Object { '{0} ({1:yyyy-MM-dd HH:mm})' -f $_.Name, $_.LastWriteTime })
        $rec.CompanionFiles = $comp -join ', '
    }

    Invoke-StructureCheck -Record $rec

    if (Test-Path -LiteralPath ($f.FullName + '.lock')) {
        $rec.HasLockFile = $true
        $rec.Notes.Add('Cloud Cache lock file (.lock) present - a session may be active.')
    }

    if ($DeepScan) {
        Write-Progress -Activity 'Checking FSLogix containers' -Status ("{0}/{1}  deep scan {2}" -f $i, $todo.Count, $f.Name) -PercentComplete ([int](($i / [math]::Max($todo.Count, 1)) * 100))
        Invoke-DeepScan -Record $rec -WorkFolder $WorkFolder -MinFreeSpacePercent $MinFreeSpacePercent
    }

    if ($StaleDays -gt 0 -and $rec.DaysSinceModified -ge $StaleDays) {
        $rec.Notes.Add("Not modified for $($rec.DaysSinceModified) days - candidate for cleanup.")
    }
    $records.Add($rec)
}
Write-Progress -Activity 'Checking FSLogix containers' -Completed
#endregion

#region ---------- Cross-file checks ----------
# More containers of the same type in one folder (old .vhd next to .vhdx, renamed user, copies)
$records | Where-Object { $_.ContainerType -ne 'Unknown' } |
    Group-Object { '{0}|{1}' -f [System.IO.Path]::GetDirectoryName($_.FullName).ToLowerInvariant(), $_.ContainerType } |
    Where-Object { $_.Count -gt 1 } |
    ForEach-Object {
        $names = ($_.Group | ForEach-Object { $_.FileName }) -join ', '
        foreach ($r in $_.Group) { $r.Warnings.Add("More $($r.ContainerType) containers in the same folder ($names) - FSLogix uses only one, the others are leftovers or a sign of a renamed account.") }
    }

# Cloud Cache replica comparison
if ($CloudCache -and $Path.Count -gt 1) {
    $allLocations = @($roots) + @($Path | Where-Object { $_.TrimEnd('\') -notin $roots })
    $groups = $records | Group-Object { $_.RelativePath.ToLowerInvariant() }
    foreach ($g in $groups) {
        $present = @($g.Group | ForEach-Object { $_.Root })
        $missing = @($allLocations | Where-Object { $present -notcontains $_ })
        $newest = $g.Group | Sort-Object LastModified -Descending | Select-Object -First 1
        $healthy = @($g.Group | Where-Object { $_.Errors.Count -eq 0 })

        foreach ($r in $g.Group) {
            $r.ReplicaCount = '{0}/{1}' -f $g.Count, $allLocations.Count
            if ($missing.Count -gt 0) {
                $r.Warnings.Add('Cloud Cache replica missing in: ' + ($missing -join ', ') + ' - the container is not highly available.')
            }
            $lag = ($newest.LastModified - $r.LastModified).TotalMinutes
            if ($lag -gt $ReplicaToleranceMinutes) {
                $r.Warnings.Add(("Cloud Cache replica out of sync - {0:N0} min older than the newest copy in {1}." -f $lag, $newest.Root))
            }
            if ($r.Errors.Count -gt 0 -and $healthy.Count -gt 0) {
                $r.Notes.Add('Healthy replica available for recovery: ' + (($healthy | ForEach-Object { $_.FullName }) -join ', '))
            }
        }
    }
}

#endregion

#region ---------- Repair ----------
if ($Repair) {
    foreach ($r in $records) {
        if ($r.Errors.Count -gt 0 -and -not $r.FsRepairable) {
            $r.Repair = 'NotRepairable'
            $r.Notes.Add('Not repairable automatically (structural damage, attach failure, RAW file system or access problem) - restore from a healthy replica or backup.')
        }
    }

    $candidates = @($records | Where-Object { $_.FsRepairable })
    $jobs = New-Object 'System.Collections.Generic.List[object]'
    if ($CloudCache -and $Path.Count -gt 1) {
        # Cloud Cache: never repair one replica alone. If a healthy replica exists -> no repair (restore from it).
        # Otherwise repair the newest damaged replica once and write the result to ALL replicas.
        foreach ($g in ($candidates | Group-Object { $_.RelativePath.ToLowerInvariant() })) {
            $all = @($records | Where-Object { $_.RelativePath.ToLowerInvariant() -eq $g.Name })
            $healthy = @($all | Where-Object { $_.Errors.Count -eq 0 -and $_.DeepScan -eq 'Passed' })
            if ($healthy.Count -gt 0) {
                Set-RepairResult -Targets $g.Group -State 'Skipped' -Message ('Automatic repair skipped - a healthy replica exists (' + (($healthy | ForEach-Object { $_.FullName }) -join ', ') + '). Restore by copying the healthy replica over the damaged one while the user is logged off.')
                continue
            }
            $source = $g.Group | Sort-Object LastModified -Descending | Select-Object -First 1
            $jobs.Add([pscustomobject]@{ Source = $source; Targets = $all })
        }
    }
    else {
        foreach ($c in $candidates) { $jobs.Add([pscustomobject]@{ Source = $c; Targets = @($c) }) }
    }

    $yesToAll = $false
    $noToAll = $false
    $j = 0
    foreach ($job in $jobs) {
        $j++
        $targetsText = ($job.Targets | ForEach-Object { $_.FullName }) -join "`n  "
        if ($repairWhatIf) {
            Write-Host "What if: repair file system of $($job.Source.FullName) and replace:`n  $targetsText" -ForegroundColor Yellow
            Set-RepairResult -Targets $job.Targets -State 'WhatIf' -Message "WhatIf: would repair the file system (source $($job.Source.FullName)) and replace this file; backup *.$stamp.bak would be kept."
            continue
        }
        if (-not $noConfirm) {
            $answer = $false
            try {
                $answer = $PSCmdlet.ShouldContinue("Repair the file system and replace these container file(s)?`n  $targetsText`nThe original is kept as <file>.$stamp.bak next to it.", 'FSLogix container repair', [ref]$yesToAll, [ref]$noToAll)
            }
            catch {
                Set-RepairResult -Targets $job.Targets -State 'Skipped' -Message 'Repair skipped - confirmation not possible in a non-interactive session (use -Force).'
                continue
            }
            if (-not $answer) {
                Set-RepairResult -Targets $job.Targets -State 'Declined' -Message 'Repair declined by the operator. Nothing was changed.'
                continue
            }
        }
        Write-Progress -Activity 'Repairing FSLogix containers' -Status ("{0}/{1}  {2}" -f $j, $jobs.Count, $job.Source.FileName) -PercentComplete ([int](($j / [math]::Max($jobs.Count, 1)) * 100))
        Invoke-ContainerRepair -Source $job.Source -Targets $job.Targets -WorkFolder $WorkFolder -Stamp $stamp -MinIdleMinutes $RepairMinIdleMinutes -IgnoreLockFile ([bool]$IgnoreLockFile)
    }
    Write-Progress -Activity 'Repairing FSLogix containers' -Completed
}

# Final status
foreach ($r in $records) {
    if ($r.Errors.Count -gt 0) { $r.Status = 'Error' }
    elseif ($r.Repair -eq 'Repaired') { $r.Status = 'Repaired' }
    elseif ($r.Warnings.Count -gt 0) { $r.Status = 'Warning' }
    else { $r.Status = 'OK' }
}
#endregion

#region ---------- Reports ----------
$statusOrder = @{ 'Error' = 0; 'Repaired' = 1; 'Warning' = 2; 'OK' = 3 }
$sorted = @($records | Sort-Object @{ Expression = { $statusOrder[$_.Status] } }, RelativePath, Root)

$report = foreach ($r in $sorted) {
    [pscustomobject][ordered]@{
        Status            = $r.Status
        Problems          = (@($r.Errors) + @($r.Warnings)) -join ' | '
        Notes             = @($r.Notes) -join ' | '
        UserName          = $r.UserName
        SID               = $r.SID
        ContainerType     = $r.ContainerType
        Location          = $r.Root
        RelativePath      = $r.RelativePath
        FullPath          = $r.FullName
        Created           = $r.Created.ToString('yyyy-MM-dd HH:mm:ss')
        LastModified      = $r.LastModified.ToString('yyyy-MM-dd HH:mm:ss')
        DaysSinceModified = $r.DaysSinceModified
        Format            = $r.Format
        DiskType          = $r.DiskType
        FileSizeGB        = Format-GB $r.FileSizeBytes
        MaxSizeGB         = Format-GB $r.VirtualSizeBytes
        AllocatedGB       = Format-GB $r.AllocatedBytes
        InUse             = $r.InUse
        LogReplayPending  = $r.LogReplayPending
        ReplicaCount      = $r.ReplicaCount
        Attach            = $r.Attach
        DataReadable      = $r.DataReadable
        DataCheck         = $r.DataCheck
        DeepScan          = $r.DeepScan
        FileSystem        = $r.FileSystem
        FreeSpacePercent  = $r.FreeSpacePercent
        Repair            = $r.Repair
        BackupFile        = $r.BackupFile
        LockFile          = $r.HasLockFile
        CompanionFiles    = $r.CompanionFiles
        ErrorCount        = $r.Errors.Count
        WarningCount      = $r.Warnings.Count
    }
}
$report = @($report)

$csvPath = Join-Path -Path $ReportFolder -ChildPath "FSLogix_HealthReport_$stamp.csv"
$htmlPath = Join-Path -Path $ReportFolder -ChildPath "FSLogix_HealthReport_$stamp.html"

$report | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Delimiter $CsvDelimiter -Encoding UTF8

$cntOK = @($records | Where-Object Status -eq 'OK').Count
$cntWarn = @($records | Where-Object Status -eq 'Warning').Count
$cntErr = @($records | Where-Object Status -eq 'Error').Count
$cntRep = @($records | Where-Object Status -eq 'Repaired').Count
$cntNoAttach = @($records | Where-Object { $_.Attach -eq 'No' -or $_.Attach -like 'Yes (*' }).Count
$cntUnreadable = @($records | Where-Object { $_.DataReadable -in 'No', 'Partial' }).Count
$cntInUse = @($records | Where-Object InUse -eq 'Yes').Count
$totalBytes = ($records | Measure-Object -Property FileSizeBytes -Sum).Sum
if (-not $totalBytes) { $totalBytes = 0 }
$duration = (Get-Date) - $startTime

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine(@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>FSLogix container health report $stamp</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px;color:#1f2328;background:#f6f8fa}
 h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:28px 0 8px}
 .meta{color:#57606a;margin-bottom:16px}
 .cards{display:flex;gap:12px;flex-wrap:wrap}
 .card{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:12px 18px;min-width:120px}
 .card .v{font-size:24px;font-weight:600} .card .l{color:#57606a}
 .rep .v{color:#0969da} .ok .v{color:#1a7f37} .warn .v{color:#9a6700} .err .v{color:#cf222e}
 table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #d0d7de}
 th,td{padding:6px 8px;border-bottom:1px solid #eaeef2;text-align:left;vertical-align:top}
 th{background:#f6f8fa;position:sticky;top:0;cursor:pointer;white-space:nowrap}
 tr.Repaired td:first-child{border-left:4px solid #0969da} tr.Error td:first-child{border-left:4px solid #cf222e} tr.Warning td:first-child{border-left:4px solid #bf8700} tr.OK td:first-child{border-left:4px solid #1a7f37}
 .badge{display:inline-block;padding:1px 8px;border-radius:10px;font-weight:600;font-size:12px}
 .b-Error{background:#ffebe9;color:#cf222e}.b-Warning{background:#fff8c5;color:#9a6700}.b-OK{background:#dafbe1;color:#1a7f37}.b-Repaired{background:#ddf4ff;color:#0969da}
 .dok{color:#1a7f37;font-weight:600} .dbad{color:#cf222e;font-weight:600} .small{color:#57606a;font-size:12px} .path{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
 ul.p{margin:0;padding-left:16px} ul.p li{margin:2px 0}
 .toolbar{margin:8px 0;display:flex;gap:8px;align-items:center}
 .toolbar input{padding:5px 8px;border:1px solid #d0d7de;border-radius:6px;width:320px}
 .toolbar button{padding:5px 10px;border:1px solid #d0d7de;border-radius:6px;background:#fff;cursor:pointer}
</style></head><body>
<h1>FSLogix container health report</h1>
<div class="meta">Generated $(ConvertTo-HtmlText $startTime.ToString('yyyy-MM-dd HH:mm:ss')) on $(ConvertTo-HtmlText $env:COMPUTERNAME) by $(ConvertTo-HtmlText "$env:USERDOMAIN\$env:USERNAME") &middot; duration $(ConvertTo-HtmlText ('{0:hh\:mm\:ss}' -f $duration)) &middot; Cloud Cache mode: $(if ($CloudCache) {'yes'} else {'no'}) &middot; Deep scan: $(if ($DeepScan) {'yes'} else {'no'}) &middot; Repair: $(if ($Repair -and $repairWhatIf) {'WhatIf'} elseif ($Repair) {'yes'} else {'no'})</div>
<div class="cards">
 <div class="card"><div class="v">$($records.Count)</div><div class="l">Containers</div></div>
 <div class="card ok"><div class="v">$cntOK</div><div class="l">OK</div></div>
 <div class="card warn"><div class="v">$cntWarn</div><div class="l">Warning</div></div>
 <div class="card err"><div class="v">$cntErr</div><div class="l">Error</div></div>
 <div class="card rep"><div class="v">$cntRep</div><div class="l">Repaired</div></div>
 <div class="card err"><div class="v">$(if ($DeepScan) { $cntNoAttach } else { '-' })</div><div class="l">Not attachable / no usable volume</div></div>
 <div class="card err"><div class="v">$(if ($DeepScan) { $cntUnreadable } else { '-' })</div><div class="l">Data not / partially readable</div></div>
 <div class="card"><div class="v">$cntInUse</div><div class="l">In use</div></div>
 <div class="card"><div class="v">$(Format-GB $totalBytes)</div><div class="l">Total size (GB)</div></div>
</div>
"@)

# Locations
[void]$sb.AppendLine('<h2>Locations</h2><table><tr><th>Location</th><th>Containers</th><th>OK</th><th>Warning</th><th>Error</th><th>Repaired</th><th>Size (GB)</th></tr>')
foreach ($root in $roots) {
    $lr = @($records | Where-Object Root -eq $root)
    $sz = ($lr | Measure-Object -Property FileSizeBytes -Sum).Sum
    [void]$sb.AppendLine(("<tr><td class='path'>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td></tr>" -f (ConvertTo-HtmlText $root), $lr.Count,
        @($lr | Where-Object Status -eq 'OK').Count, @($lr | Where-Object Status -eq 'Warning').Count, @($lr | Where-Object Status -eq 'Error').Count, @($lr | Where-Object Status -eq 'Repaired').Count, (Format-GB ([double]$sz))))
}
[void]$sb.AppendLine('</table>')

if ($scanIssues.Count -gt 0) {
    [void]$sb.AppendLine('<h2>Scan issues</h2><ul>')
    foreach ($s in $scanIssues) { [void]$sb.AppendLine("<li>$(ConvertTo-HtmlText $s)</li>") }
    [void]$sb.AppendLine('</ul>')
}

# Details
[void]$sb.AppendLine(@'
<h2>Containers</h2>
<div class="toolbar"><input id="flt" placeholder="Filter (user, path, problem ...)" oninput="applyFilter()">
<button onclick="setStatus('')">All</button><button onclick="setStatus('Error')">Errors</button><button onclick="setStatus('Warning')">Warnings</button><button onclick="setStatus('Repaired')">Repaired</button><button onclick="setStatus('OK')">OK</button></div>
<table id="tbl"><thead><tr>
<th>Status</th><th>User / SID</th><th>Type</th><th>Container</th><th>Created</th><th>Last modified</th><th>Size GB<br><span class="small">file / max / alloc.</span></th><th>Format</th><th>In use</th><th>Replicas</th><th>Attach / data</th><th>Deep scan</th><th>Repair</th><th>Problems</th><th>Notes</th>
</tr></thead><tbody>
'@)
foreach ($r in $sorted) {
    $problems = ''
    if ($r.Errors.Count -gt 0 -or $r.Warnings.Count -gt 0) {
        $problems = '<ul class="p">' + ((@($r.Errors | ForEach-Object { "<li><b>Error:</b> $(ConvertTo-HtmlText $_)</li>" }) + @($r.Warnings | ForEach-Object { "<li>Warning: $(ConvertTo-HtmlText $_)</li>" })) -join '') + '</ul>'
    }
    $notes = ''
    if ($r.Notes.Count -gt 0) { $notes = '<ul class="p small">' + ((@($r.Notes) | ForEach-Object { "<li>$(ConvertTo-HtmlText $_)</li>" }) -join '') + '</ul>' }
    if ($r.CompanionFiles) { $notes += "<div class='small'>Companion files: $(ConvertTo-HtmlText $r.CompanionFiles)</div>" }
    $deep = ConvertTo-HtmlText $r.DeepScan
    $rep = ConvertTo-HtmlText $r.Repair
    $dataCls = switch ($r.DataReadable) { 'Yes' { 'dok' } 'No' { 'dbad' } 'Partial' { 'dbad' } default { 'small' } }
    $attCls = if ($r.Attach -eq 'Yes') { 'dok' } elseif ($r.Attach -eq 'No' -or $r.Attach -like 'Yes (*') { 'dbad' } else { 'small' }
    $att = "<span class='$attCls'>Attach: $(ConvertTo-HtmlText $r.Attach)</span><br><span class='$dataCls'>Data: $(ConvertTo-HtmlText $r.DataReadable)</span>"
    if ($r.DataCheck) { $att += "<br><span class='small'>$(ConvertTo-HtmlText $r.DataCheck)</span>" }
    if ($r.BackupFile) { $rep += "<br><span class='small path'>backup: $(ConvertTo-HtmlText ([System.IO.Path]::GetFileName($r.BackupFile)))</span>" }
    if ($r.FileSystem) { $deep += "<br><span class='small'>$(ConvertTo-HtmlText $r.FileSystem)" ; if ($null -ne $r.FreeSpacePercent) { $deep += ", $($r.FreeSpacePercent) % free" }; $deep += '</span>' }

    [void]$sb.AppendLine(("<tr class='{0}' data-status='{0}'><td><span class='badge b-{0}'>{0}</span></td><td>{1}<br><span class='small'>{2}</span></td><td>{3}</td><td class='path'>{4}</td><td>{5}</td><td>{6}<br><span class='small'>{7} days ago</span></td><td>{8} / {9} / {10}</td><td>{11} {12}</td><td>{13}</td><td>{14}</td><td>{15}</td><td>{16}</td><td>{17}</td><td>{18}</td><td>{19}</td></tr>" -f
        $r.Status,
        (ConvertTo-HtmlText $r.UserName), (ConvertTo-HtmlText $r.SID), (ConvertTo-HtmlText $r.ContainerType),
        (ConvertTo-HtmlText $r.FullName),
        $r.Created.ToString('yyyy-MM-dd HH:mm'), $r.LastModified.ToString('yyyy-MM-dd HH:mm'), $r.DaysSinceModified,
        (Format-GB $r.FileSizeBytes), (Format-GB $r.VirtualSizeBytes), (Format-GB $r.AllocatedBytes),
        (ConvertTo-HtmlText $r.Format), (ConvertTo-HtmlText $r.DiskType), (ConvertTo-HtmlText $r.InUse), (ConvertTo-HtmlText $r.ReplicaCount),
        $att, $deep, $rep, $problems, $notes))
}
[void]$sb.AppendLine(@'
</tbody></table>
<script>
var curStatus='';
function setStatus(s){curStatus=s;applyFilter();}
function applyFilter(){var q=document.getElementById('flt').value.toLowerCase();
 document.querySelectorAll('#tbl tbody tr').forEach(function(tr){
  var ok=(!curStatus||tr.dataset.status===curStatus)&&(!q||tr.textContent.toLowerCase().indexOf(q)>=0);
  tr.style.display=ok?'':'none';});}
document.querySelectorAll('#tbl th').forEach(function(th,idx){th.addEventListener('click',function(){
 var tb=document.querySelector('#tbl tbody');var rows=Array.prototype.slice.call(tb.rows);var asc=th.dataset.asc!=='1';th.dataset.asc=asc?'1':'0';
 rows.sort(function(a,b){var x=a.cells[idx].textContent,y=b.cells[idx].textContent;return asc?x.localeCompare(y,undefined,{numeric:true}):y.localeCompare(x,undefined,{numeric:true});});
 rows.forEach(function(r){tb.appendChild(r);});});});
</script>
<p class="small">Legend: <b>Error</b> = container is damaged / cannot be used reliably. <b>Repaired</b> = file system was repaired by this run, original kept as *.bak - verify the user logon, then delete the backup. <b>Warning</b> = container works but needs attention (redundancy lost, unclean detach, replica out of sync, low free space, duplicates).
Structural checks read the file only (headers, checksums, region tables, metadata, block allocation table). Attach, data readability (NTUSER.DAT signature + sample of files read) and file system checks require -DeepScan and are performed on a local copy.</p>
</body></html>
'@)
[System.IO.File]::WriteAllText($htmlPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
#endregion

#region ---------- Summary ----------
Write-Host ''
Write-Host '===== FSLogix container health check =====' -ForegroundColor Cyan
Write-Host ("Containers : {0}" -f $records.Count)
Write-Host ("OK         : {0}" -f $cntOK) -ForegroundColor Green
Write-Host ("Warning    : {0}" -f $cntWarn) -ForegroundColor Yellow
Write-Host ("Error      : {0}" -f $cntErr) -ForegroundColor Red
if ($Repair) { Write-Host ("Repaired   : {0}" -f $cntRep) -ForegroundColor Cyan }
Write-Host ("In use     : {0}" -f $cntInUse)
Write-Host ("Duration   : {0:hh\:mm\:ss}" -f $duration)
Write-Host "HTML report: $htmlPath"
Write-Host "CSV report : $csvPath"
foreach ($s in $scanIssues) { Write-Warning $s }

if ($PassThru) { $report }

if ($cntErr -gt 0) { exit 2 }
elseif ($cntWarn -gt 0 -or $cntRep -gt 0) { exit 1 }
else { exit 0 }
#endregion
