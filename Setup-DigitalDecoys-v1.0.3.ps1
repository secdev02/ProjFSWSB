#Requires -RunAsAdministrator
<#
.SYNOPSIS
    DigitalDecoys v1.2.0 - ProjFS virtual honeypot file system.
.DESCRIPTION
    Deploys up to 10 virtual decoy file trees using the Windows Projected File
    System (ProjFS). Settings, providers and file definitions are read from a
    JSON config file so they can be changed without touching this script.

    Access to any decoy is logged to the Windows Event Log
    (source and log: DigitalDecoys). Share/SMB access also resolves the
    connecting user and source IP via NetFileEnum and NetSessionEnum.

    Runs as SYSTEM via a Boot-triggered scheduled task.

    Config file schema
    ------------------
    {
        "Version":    "1.0",
        "TaskName":   "DigitalDecoys",
        "DebugMode":  false,
        "Providers": [
            { "RootPath": "C:\\Decoys", "Enabled": true }
        ],
        "Files": [
            "\\Network,true,0,1765925346",
            "\\Network\\Network Diagram.pdf,false,12134,1762933746"
        ]
    }

    Files entries: \VirtualPath,IsDirectory,FileSizeBytes,UnixTimestamp

.PARAMETER ConfigPath
    Path to the JSON config file.
    Default: C:\ProgramData\DigitalDecoys\DigitalDecoys.json
    A default config is written on first deployment if the file does not exist.
.PARAMETER ScriptPath
    Worker script deployment path.
    Default: C:\ProgramData\DigitalDecoys\Start-Decoys.ps1
.PARAMETER RootPath
    Decoy root used only when creating the default config on first deployment.
    Default: C:\Decoys
.PARAMETER DebugMode
    Print alert detail to the console (useful for interactive testing).
.PARAMETER Remove
    Stop the task, delete files, config, and all decoy folders.
.EXAMPLE
    .\Setup-DigitalDecoys.ps1
.EXAMPLE
    .\Setup-DigitalDecoys.ps1 -ConfigPath "D:\Config\decoys.json"
.EXAMPLE
    .\Setup-DigitalDecoys.ps1 -Remove
#>
param(
    [string]$ConfigPath = "$env:ProgramData\DigitalDecoys\DigitalDecoys.json",
    [string]$ScriptPath = "$env:ProgramData\DigitalDecoys\Start-Decoys.ps1",
    [string]$RootPath   = "C:\Decoys",
    [bool]$DebugMode    = $false,
    [switch]$Remove
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptVersion = "1.2.0"
$TaskName      = "DigitalDecoys"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Test-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Step {
    param([string]$Message, [switch]$Warn)
    if ($Warn) { Write-Host ("!! " + $Message) -ForegroundColor Yellow }
    else       { Write-Host ("++ " + $Message) -ForegroundColor Green  }
}

function Test-ProjFSSupport {
    return ([System.Environment]::OSVersion.Version.Build -ge 17763)
}

function Test-ProjFSEnabled {
    return ((Get-WindowsOptionalFeature -Online -FeatureName "Client-ProjFS").State -eq "Enabled")
}

function Install-ProjFS {
    if (-not (Test-ProjFSSupport)) {
        Write-Error "ProjFS requires Windows 10 1809 (build 17763) or later."
        exit 1
    }
    if (-not (Test-ProjFSEnabled)) {
        Write-Host "Enabling Projected File System..." -ForegroundColor Yellow
        Enable-WindowsOptionalFeature -Online -FeatureName "Client-ProjFS" -NoRestart | Out-Null
        Write-Step "Projected File System enabled."
    } else {
        Write-Step "Projected File System already enabled."
    }
}

function Register-DecoyEventSource {
    $src = "DigitalDecoys"
    $log = "DigitalDecoys"
    if ([System.Diagnostics.EventLog]::SourceExists($src)) {
        $bound = [System.Diagnostics.EventLog]::LogNameFromSourceName($src, ".")
        if ($bound -ne $log) { [System.Diagnostics.EventLog]::DeleteEventSource($src) }
    }
    if (-not [System.Diagnostics.EventLog]::SourceExists($src)) {
        New-EventLog -LogName $log -Source $src
        Write-Step ("Event source registered: " + $src + " -> " + $log + " log.")
    } else {
        Write-Step "Event source already registered."
    }
}

# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

function Write-DefaultConfig {
    param([string]$Path, [string]$FirstRootPath)

    # ConvertTo-Json handles backslash escaping in strings automatically.
    # Single-quoted PS strings have literal backslashes which ConvertTo-Json
    # correctly encodes as \\ in the JSON output.
    $files = @(
        '\Network,true,0,1765925346',
        '\Network\Network Diagram.pdf,false,12134,1762933746',
        '\Network\Router Configuration.xml,false,40978,1751158146',
        '\Network\Switch Configuration.doc,false,20449,1747842546',
        '\Server,true,0,1760953746',
        '\Server\Server Inventory.xlsx,false,16835,1768438146',
        '\Server\Server Configurations.doc,false,32945,1743655746',
        '\Server\Server Manual.pdf,false,28613,1772110146',
        '\Server\Server Room Access Log.pdf,false,45627,1767476946',
        '\Firewall,true,0,1772034546',
        '\Firewall\Firewall Configuration.doc,false,39664,1755650946',
        '\Firewall\Firewall Rules.pdf,false,10285,1748278146',
        '\Firewall\Firewall Logs.xlsx,false,32452,1767455346',
        '\VPN,true,0,1766148546',
        '\VPN\VPN Configuration.doc,false,50905,1758142146',
        '\VPN\VPN Access Logs.pdf,false,30738,1776127746',
        '\VPN\VPN User List.xlsx,false,47542,1768081746',
        '\Wireless Network,true,0,1765302546',
        '\Wireless Network\Wireless Network Configuration.doc,false,31567,1763228946',
        '\Wireless Network\Wireless Network Access Log.pdf,false,50783,1773881346',
        '\Wireless Network\Wireless Network Security.pdf,false,24216,1744357746',
        '\CCTV,true,0,1761814146',
        '\CCTV\CCTV Configuration.doc,false,6698,1755377346',
        '\CCTV\CCTV Footage Backup.xlsx,false,29039,1770688146',
        '\CCTV\CCTV Incident Report.pdf,false,50866,1743421746',
        '\Access Control,true,0,1755024546',
        '\Access Control\Access Control Configuration.doc,false,16441,1747954146',
        '\Access Control\Access Control Audit Log.xlsx,false,37123,1776149346',
        '\Access Control\Access Control Policy.pdf,false,14273,1771458546',
        '\Incident Response,true,0,1775548146',
        '\Incident Response\Incident Response Plan.doc,false,11374,1757418546',
        '\Incident Response\Incident Report Form.doc,false,6529,1765597746',
        '\Incident Response\Incident Investigation Report.pdf,false,34802,1748468946',
        '\Incident Response\Incident Response Team Contact List.xlsx,false,20803,1765489746',
        '\Antivirus,true,0,1775681346',
        '\Antivirus\Antivirus Configuration.doc,false,31618,1751654946',
        '\Antivirus\Antivirus Reports.pdf,false,41196,1760496546',
        '\Antivirus\Antivirus User Manual.doc,false,5017,1750603746',
        '\Security Policies,true,0,1765820946',
        '\Security Policies\IT Security Policy.pdf,false,48406,1766170146',
        '\Security Policies\Password Policy.doc,false,5466,1758145746',
        '\Security Policies\Information Security Awareness Training.pptx,false,13728,1754876946',
        '\Disaster Recovery,true,0,1747349346',
        '\Disaster Recovery\Disaster Recovery Plan.doc,false,7061,1761410946',
        '\Disaster Recovery\Disaster Recovery Test Results.xlsx,false,25947,1772549346',
        '\Disaster Recovery\Backup Details.doc,false,20495,1765961346',
        '\Disaster Recovery\Recovery Procedures.pdf,false,29071,1747705746',
        '\IT Infrastructure,true,0,1766332146',
        '\IT Infrastructure\IT Infrastructure Diagram.pdf,false,2911,1765421346',
        '\IT Infrastructure\IT Asset Register.xlsx,false,25578,1775321346',
        '\IT Infrastructure\IT Maintenance Schedule.xlsx,false,25496,1757573346',
        '\User Management,true,0,1760107746',
        '\User Management\User Access Management.doc,false,45809,1747147746',
        '\User Management\User Account Request Form.doc,false,36953,1771678146',
        '\User Management\User Account Suspension Notification.pdf,false,43877,1764132546',
        '\User Management\User Account Termination Notification.pdf,false,16957,1765723746',
        '\Vulnerability Management,true,0,1752724146',
        '\Vulnerability Management\Vulnerability Assessment Report.doc,false,41064,1777884546',
        '\Vulnerability Management\Vulnerability Scan Results.xlsx,false,8477,1778485746',
        '\Vulnerability Management\Vulnerability Remediation Procedure.pdf,false,17934,1747082946',
        '\Training and Education,true,0,1768034946',
        '\Training and Education\IT Security Training Schedule.xlsx,false,8042,1772322546',
        '\Training and Education\IT Security Training Material.pdf,false,38000,1755103746',
        '\Training and Education\IT Security Quiz.doc,false,20936,1745718546'
    )

    $cfg = [ordered]@{
        Version   = "1.0"
        TaskName  = $TaskName
        DebugMode = $false
        Providers = @(
            [ordered]@{ RootPath = $FirstRootPath; Enabled = $true }
        )
        Files = $files
    }

    $cfg | ConvertTo-Json -Depth 4 | Out-File -FilePath $Path -Encoding UTF8 -Force
    Write-Step ("Default config written: " + $Path)
}

function Read-Config {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        Write-Error ("Config file not found: " + $Path)
        exit 1
    }

    $cfg = (Get-Content -Path $Path -Raw) | ConvertFrom-Json

    if ($null -eq $cfg.Providers -or $cfg.Providers.Count -eq 0) {
        Write-Error "Config must define at least one provider."
        exit 1
    }

    $enabled = @($cfg.Providers | Where-Object { $_.Enabled -eq $true })
    if ($enabled.Count -eq 0) {
        Write-Error "Config has no enabled providers."
        exit 1
    }

    if ($enabled.Count -gt 10) {
        Write-Step ("Config has " + $enabled.Count + " enabled providers; maximum is 10. First 10 used.") -Warn
        $enabled = $enabled[0..9]
    }

    if ($null -eq $cfg.Files -or $cfg.Files.Count -eq 0) {
        Write-Step "Config has no Files entries. Decoy directories will appear empty." -Warn
    }

    return [PSCustomObject]@{
        Providers = $enabled
        Files     = $cfg.Files
        DebugMode = if ($null -ne $cfg.DebugMode) { $cfg.DebugMode } else { $false }
    }
}

function Set-DecoyRootACL {
    param([string]$Path)
    try {
        $acl    = Get-Acl -Path $Path
        $iflags = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
        $pflags = [System.Security.AccessControl.PropagationFlags]::None
        $allow  = [System.Security.AccessControl.AccessControlType]::Allow
        $rule   = New-Object System.Security.AccessControl.FileSystemAccessRule(
                      "NT AUTHORITY\Authenticated Users",
                      "ReadAndExecute", $iflags, $pflags, $allow)
        $acl.AddAccessRule($rule)
        Set-Acl -Path $Path -AclObject $acl
    } catch {
        Write-Step ("Could not set ACL on " + $Path + ": " + $_) -Warn
    }
}

# ---------------------------------------------------------------------------
# New-DecoyTask
# ---------------------------------------------------------------------------

function New-DecoyTask {

    $decoyDir = Split-Path -Parent $ScriptPath
    if (-not (Test-Path $decoyDir)) {
        New-Item -ItemType Directory -Path $decoyDir -Force | Out-Null
    }

    # Write default config only if it does not already exist.
    if (-not (Test-Path $ConfigPath)) {
        $cfgDir = Split-Path -Parent $ConfigPath
        if (-not (Test-Path $cfgDir)) {
            New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
        }
        Write-DefaultConfig -Path $ConfigPath -FirstRootPath $RootPath
    } else {
        Write-Step ("Using existing config: " + $ConfigPath)
    }

    # Read and validate the config.
    $cfg = Read-Config -Path $ConfigPath

    # Prepare each enabled provider directory.
    foreach ($p in $cfg.Providers) {
        $rp = $p.RootPath
        if ((Test-Path $rp)) {
            $items = Get-ChildItem -Path $rp -Force -ErrorAction SilentlyContinue
            if ($items) {
                Write-Error ("Provider folder '" + $rp + "' is not empty. Stop or remove the existing deployment first.")
                exit 1
            }
        } else {
            New-Item -ItemType Directory -Path $rp -Force | Out-Null
        }
        Set-DecoyRootACL -Path $rp
        Write-Step ("Provider ready: " + $rp)
    }

    # ------------------------------------------------------------------
    # Worker script - single-quoted here-string, no outer substitution.
    # ConfigPath and DebugMode are supplied as task arguments at run time.
    #
    # Escaping note
    # -------------
    # In the worker's  $csharpCode = @"..."@  (double-quoted PS here-string):
    #   PowerShell does NOT treat  \  specially. C# escape sequences such as
    #   "\\" and '\\'  reach the compiler verbatim and are correct C#.
    #   Path.DirectorySeparatorChar is used in ResolveClientIp to sidestep
    #   any char-literal concerns in that specific method.
    # ------------------------------------------------------------------
    $workerContent = @'
param(
    [string]$ConfigPath,
    [string]$DebugMode = "False"
)
$ErrorActionPreference = "Stop"

# Fallback sink written before the event log is confirmed ready.
# Running as SYSTEM, $env:TEMP resolves to C:\Windows\Temp.
$errorLog = [IO.Path]::Combine($env:TEMP, "DigitalDecoys_error.txt")
function Write-ErrorFallback {
    param([string]$Msg)
    try { $Msg | Out-File -FilePath $errorLog -Append -Force -Encoding UTF8 } catch {}
    try { [System.Diagnostics.EventLog]::WriteEntry("DigitalDecoys", $Msg, 1, 1003) } catch {}
}

# Event source - non-fatal if it fails (WriteEvent in C# is protected).
try {
    $src = "DigitalDecoys"
    $log = "DigitalDecoys"
    if ([System.Diagnostics.EventLog]::SourceExists($src)) {
        $bound = [System.Diagnostics.EventLog]::LogNameFromSourceName($src, ".")
        if ($bound -ne $log) { [System.Diagnostics.EventLog]::DeleteEventSource($src) }
    }
    if (-not [System.Diagnostics.EventLog]::SourceExists($src)) {
        New-EventLog -LogName $log -Source $src
    }
} catch {
    Write-ErrorFallback ("Event source setup failed: " + $_.ToString())
}

# Read config file.
if (-not $ConfigPath -or -not (Test-Path $ConfigPath)) {
    Write-ErrorFallback ("Config file not found: " + $ConfigPath)
    exit 1
}

try {
    $cfg          = (Get-Content -Path $ConfigPath -Raw) | ConvertFrom-Json
    $enabled      = @($cfg.Providers | Where-Object { $_.Enabled -eq $true } | Select-Object -First 10)
    $rootPaths    = ($enabled | Select-Object -ExpandProperty RootPath) -join ";"
    $fileCSV      = ($cfg.Files) -join "`n"
    $cfgDebug     = if ($null -ne $cfg.DebugMode) { $cfg.DebugMode.ToString() } else { "False" }
    # Command-line -DebugMode overrides config when explicitly set to True.
    $resolvedDebug = if ($DebugMode -eq "True") { "True" } else { $cfgDebug }
} catch {
    Write-ErrorFallback ("Failed to read config: " + $_.ToString())
    exit 1
}

if (-not $rootPaths) {
    Write-ErrorFallback "No enabled providers found in config."
    exit 1
}

$csharpCode = @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DigitalDecoys
{
    // -----------------------------------------------------------------------
    // Entry point
    // -----------------------------------------------------------------------
    public class Program
    {
        private const string EvtSrc = "DigitalDecoys";

        // Static array keeps all providers (and their delegates) rooted for the
        // process lifetime, preventing GC collection during Thread.Sleep.
        private static DecoyProvider[] _providers;

        public static void Main(string[] args)
        {
            // args[0] = semicolon-delimited root paths  (e.g. "C:\A;C:\B")
            // args[1] = debug mode ("True"/"False")
            // args[2] = file CSV  (newline-separated CSV lines)
            if (args.Length < 3)
            {
                WriteEvent("Insufficient arguments. Expected: rootPaths debugMode fileCSV",
                    EventLogEntryType.Error, 1001);
                return;
            }

            string[] rootPaths = args[0].Split(
                new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            bool   debugMode   = string.Equals(args[1], "True",
                StringComparison.OrdinalIgnoreCase);
            string fileCSV     = args[2];

            if (rootPaths.Length == 0)
            {
                WriteEvent("No enabled providers in config.", EventLogEntryType.Error, 1001);
                return;
            }
            if (rootPaths.Length > 10)
            {
                WriteEvent("More than 10 providers specified; truncating to 10.",
                    EventLogEntryType.Warning, 1005);
                Array.Resize(ref rootPaths, 10);
            }

            AppDomain.CurrentDomain.ProcessExit += delegate(object s, EventArgs e)
            {
                if (_providers != null)
                    foreach (DecoyProvider p in _providers)
                        if (p != null) p.StopVirtualizing();
                WriteEvent("DigitalDecoys stopping.", EventLogEntryType.Information, 1001);
            };

            List<DecoyProvider> started = new List<DecoyProvider>();

            foreach (string raw in rootPaths)
            {
                string rootPath = raw.Trim();
                if (!Path.IsPathRooted(rootPath) || rootPath.StartsWith(@"\\"))
                {
                    WriteEvent("Invalid root path skipped: " + rootPath,
                        EventLogEntryType.Warning, 1004);
                    continue;
                }

                Guid guid = Guid.NewGuid();
                try
                {
                    if (!Directory.Exists(rootPath))
                        Directory.CreateDirectory(rootPath);

                    // 0x800700B7 = ERROR_ALREADY_EXISTS (restart after clean stop)
                    // 0x8007112B = ERROR_REPARSE_POINT_ENCOUNTERED (ProjFS tag still
                    //              present from a previous run; proceed to StartVirtualizing)
                    int mark = ProjFSNative.PrjMarkDirectoryAsPlaceholder(
                        rootPath, null, IntPtr.Zero, ref guid);

                    if (mark != 0
                        && mark != unchecked((int)0x800700B7)
                        && mark != unchecked((int)0x8007112B))
                    {
                        WriteEvent("PrjMarkDirectoryAsPlaceholder failed for " + rootPath
                            + ". HRESULT: 0x" + mark.ToString("X8"),
                            EventLogEntryType.Error, 1002);
                        continue;
                    }

                    DecoyProvider provider = new DecoyProvider(rootPath, fileCSV, debugMode);
                    provider.StartVirtualizing();
                    started.Add(provider);
                    WriteEvent("Provider started: " + rootPath,
                        EventLogEntryType.Information, 1000);
                }
                catch (Exception ex)
                {
                    WriteEvent("Failed to start provider for " + rootPath
                        + ": " + ex.ToString(), EventLogEntryType.Error, 1003);
                }
            }

            if (started.Count == 0)
            {
                WriteEvent("No providers started. Exiting.", EventLogEntryType.Error, 1003);
                return;
            }

            _providers = started.ToArray();
            WriteEvent("DigitalDecoys running. Providers: " + _providers.Length.ToString(),
                EventLogEntryType.Information, 1000);

            Thread.Sleep(Timeout.Infinite);
        }

        public static void WriteEvent(string message, EventLogEntryType type, int eventId)
        {
            try { EventLog.WriteEntry(EvtSrc, message, type, (short)eventId); }
            catch { }
        }
    }

    // -----------------------------------------------------------------------
    // ProjFS virtual filesystem provider
    // -----------------------------------------------------------------------
    class DecoyProvider
    {
        private readonly string rootPath;
        private readonly bool   debugMode;
        private IntPtr          instanceHandle = IntPtr.Zero;

        // _cbs stored as a field: delegates remain rooted for the provider lifetime.
        // A local variable in StartVirtualizing() would allow the GC to collect
        // them the moment that method returns, silently breaking all ProjFS callbacks.
        private ProjFSNative.PrjCallbacks _cbs;

        private readonly Dictionary<string, List<FileEntry>> fileSystem =
            new Dictionary<string, List<FileEntry>>(StringComparer.OrdinalIgnoreCase);

        private readonly Dictionary<Guid, int> enumerationIndices =
            new Dictionary<Guid, int>();

        // Guards the read-check-write on FileEntry.Opened / LastAlert.
        private readonly object alertLock = new object();

        public DecoyProvider(string rootPath, string fileCSV, bool debugMode)
        {
            this.rootPath  = rootPath;
            this.debugMode = debugMode;
            LoadFileSystem(fileCSV);
        }

        private static long ToUnixSeconds()
        {
            return (long)(DateTime.UtcNow
                - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        private void LoadFileSystem(string csv)
        {
            foreach (string line in csv.Split(
                new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                string[] parts = line.Split(',');
                if (parts.Length != 4) continue;

                string rawPath = parts[0].TrimStart('\\');
                string name    = Path.GetFileName(rawPath);
                string parent  = Path.GetDirectoryName(rawPath);
                if (string.IsNullOrEmpty(parent)) parent = "\\";

                bool     isDir = bool.Parse(parts[1]);
                long     size  = long.Parse(parts[2]);
                long     unix  = long.Parse(parts[3]);
                DateTime ts    = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)
                                     .AddSeconds(unix);

                if (!fileSystem.ContainsKey(parent))
                    fileSystem[parent] = new List<FileEntry>();

                fileSystem[parent].Add(new FileEntry
                {
                    Name          = name,
                    IsDirectory   = isDir,
                    FileSize      = size,
                    LastWriteTime = ts
                });
            }

            // Sort once at load; PrjFileNameCompare gives Windows collation order.
            foreach (var kvp in fileSystem)
                kvp.Value.Sort(delegate(FileEntry a, FileEntry b)
                    { return ProjFSNative.PrjFileNameCompare(a.Name, b.Name); });
        }

        public void StartVirtualizing()
        {
            _cbs = new ProjFSNative.PrjCallbacks
            {
                StartDirectoryEnumerationCallback = StartDirectoryEnumeration,
                EndDirectoryEnumerationCallback   = EndDirectoryEnumeration,
                GetDirectoryEnumerationCallback   = GetDirectoryEnumeration,
                GetPlaceholderInfoCallback        = GetPlaceholderInfo,
                GetFileDataCallback               = GetFileData
            };

            int hr = ProjFSNative.PrjStartVirtualizing(
                rootPath, ref _cbs, IntPtr.Zero, IntPtr.Zero, ref instanceHandle);

            if (hr != 0)
            {
                Program.WriteEvent("PrjStartVirtualizing failed for " + rootPath
                    + ". HRESULT: 0x" + hr.ToString("X8"),
                    EventLogEntryType.Error, 1002);
                throw new System.ComponentModel.Win32Exception(hr);
            }
        }

        public void StopVirtualizing()
        {
            if (instanceHandle == IntPtr.Zero) return;
            ProjFSNative.PrjStopVirtualizing(instanceHandle);
            instanceHandle = IntPtr.Zero;
            try
            {
                DirectoryInfo di = new DirectoryInfo(rootPath);
                foreach (FileInfo f in di.GetFiles("*", SearchOption.AllDirectories))
                    f.Delete();
                foreach (DirectoryInfo d in di.GetDirectories())
                    d.Delete(true);
            }
            catch { }
        }

        // ---- Alert ---------------------------------------------------------

        private void AlertOnFileAccess(string filePath, string processImage, uint processId)
        {
            string procName = string.IsNullOrEmpty(processImage)
                ? ("PID:" + processId.ToString())
                : Path.GetFileName(processImage);

            string msg = "Decoy accessed"
                + " | File: "    + filePath
                + " | Root: "    + rootPath
                + " | Process: " + procName
                + " | PID: "     + processId.ToString();

            // SMB I/O is dispatched through the System process (PID 4).
            bool isShare = (processId == 4) ||
                string.Equals(procName, "System", StringComparison.OrdinalIgnoreCase);

            int eventId = isShare ? 2002 : 2001;

            if (isShare)
            {
                string access = NetNative.FindShareAccess(rootPath);
                msg = msg + (access != null ? (" | " + access)
                    : " | Share: [user and IP not resolved - inspect active sessions]");
            }

            Program.WriteEvent(msg, EventLogEntryType.Warning, eventId);
            if (debugMode) Console.WriteLine(msg);
        }

        // ---- ProjFS callbacks ----------------------------------------------

        private int StartDirectoryEnumeration(
            ProjFSNative.PrjCallbackData cbd, ref Guid id)
        {
            return ProjFSNative.S_OK;
        }

        private int EndDirectoryEnumeration(
            ProjFSNative.PrjCallbackData cbd, ref Guid id)
        {
            enumerationIndices.Remove(id);
            return ProjFSNative.S_OK;
        }

        private int GetDirectoryEnumeration(
            ProjFSNative.PrjCallbackData cbd, ref Guid id,
            string searchExpression, IntPtr dirEntryBufferHandle)
        {
            string dir = string.IsNullOrEmpty(cbd.FilePathName) ? "\\" : cbd.FilePathName;

            List<FileEntry> entries;
            if (!fileSystem.TryGetValue(dir, out entries))
                return ProjFSNative.ERROR_FILE_NOT_FOUND;

            int idx;
            if (!enumerationIndices.TryGetValue(id, out idx)) idx = 0;

            if ((cbd.Flags & ProjFSNative.PrjCallbackDataFlags.RestartScan) != 0)
                idx = 0;

            bool single = (cbd.Flags & ProjFSNative.PrjCallbackDataFlags.ReturnSingleEntry) != 0;

            for (; idx < entries.Count; idx++)
            {
                FileEntry entry = entries[idx];
                if (!ProjFSNative.PrjFileNameMatch(entry.Name, searchExpression))
                {
                    enumerationIndices[id] = idx + 1;
                    continue;
                }

                ProjFSNative.PrjFileBasicInfo fi = MakeFileInfo(entry);
                int result = ProjFSNative.PrjFillDirEntryBuffer(
                    entry.Name, ref fi, dirEntryBufferHandle);

                if (result != ProjFSNative.S_OK)
                {
                    // Buffer full: keep index so the caller retries this entry.
                    enumerationIndices[id] = idx;
                    return ProjFSNative.S_OK;
                }

                enumerationIndices[id] = idx + 1;
                if (single) return ProjFSNative.S_OK;
            }

            enumerationIndices[id] = idx;
            return ProjFSNative.S_OK;
        }

        private int GetPlaceholderInfo(ProjFSNative.PrjCallbackData cbd)
        {
            string filePath = cbd.FilePathName ?? "";
            if (string.IsNullOrEmpty(filePath)) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            FileEntry entry = FindEntry(filePath);
            if (entry == null) return ProjFSNative.ERROR_FILE_NOT_FOUND;

            ProjFSNative.PrjPlaceholderInfo pi = new ProjFSNative.PrjPlaceholderInfo
            {
                FileBasicInfo = MakeFileInfo(entry)
            };

            return ProjFSNative.PrjWritePlaceholderInfo(
                cbd.NamespaceVirtualizationContext, filePath,
                ref pi, (uint)Marshal.SizeOf(pi));
        }

        private int GetFileData(
            ProjFSNative.PrjCallbackData cbd, ulong byteOffset, uint length)
        {
            if (string.IsNullOrEmpty(cbd.FilePathName))
                return ProjFSNative.ERROR_FILE_NOT_FOUND;

            FileEntry entry = FindEntry(cbd.FilePathName);
            if (entry == null || entry.IsDirectory)
                return ProjFSNative.ERROR_FILE_NOT_FOUND;

            long now         = ToUnixSeconds();
            bool shouldAlert = false;
            lock (alertLock)
            {
                if (!entry.Opened || (now - entry.LastAlert) > 30)
                {
                    entry.Opened    = true;
                    entry.LastAlert = now;
                    shouldAlert     = true;
                }
            }
            if (shouldAlert)
                AlertOnFileAccess(
                    cbd.FilePathName,
                    cbd.TriggeringProcessImageFileName,
                    cbd.TriggeringProcessId);

            if (byteOffset >= (ulong)entry.FileSize) return ProjFSNative.S_OK;

            long remaining = entry.FileSize - (long)byteOffset;
            uint toWrite   = (uint)Math.Min((long)length, remaining);

            byte[] content = GenerateContent(
                Path.GetFileName(cbd.FilePathName), entry.FileSize);
            IntPtr buf = ProjFSNative.PrjAllocateAlignedBuffer(instanceHandle, toWrite);
            try
            {
                Marshal.Copy(content, (int)byteOffset, buf, (int)toWrite);
                return ProjFSNative.PrjWriteFileData(
                    instanceHandle, ref cbd.DataStreamId, buf, byteOffset, toWrite);
            }
            finally
            {
                ProjFSNative.PrjFreeAlignedBuffer(buf);
            }
        }

        // ---- Helpers -------------------------------------------------------

        private FileEntry FindEntry(string filePath)
        {
            string parent = Path.GetDirectoryName(filePath);
            if (string.IsNullOrEmpty(parent)) parent = "\\";
            string name = Path.GetFileName(filePath);

            List<FileEntry> entries;
            if (!fileSystem.TryGetValue(parent, out entries)) return null;

            foreach (FileEntry e in entries)
                if (string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase))
                    return e;
            return null;
        }

        private static ProjFSNative.PrjFileBasicInfo MakeFileInfo(FileEntry entry)
        {
            return new ProjFSNative.PrjFileBasicInfo
            {
                IsDirectory    = entry.IsDirectory,
                FileSize       = entry.FileSize,
                CreationTime   = entry.LastWriteTime.ToFileTime(),
                LastAccessTime = entry.LastWriteTime.ToFileTime(),
                LastWriteTime  = entry.LastWriteTime.ToFileTime(),
                ChangeTime     = entry.LastWriteTime.ToFileTime(),
                FileAttributes = entry.IsDirectory
                    ? System.IO.FileAttributes.Directory
                    : System.IO.FileAttributes.Normal
            };
        }

        private static byte[] GenerateContent(string fileName, long size)
        {
            byte[] content = new byte[size];
            byte[] header  = Encoding.UTF8.GetBytes("DECOY:" + fileName + "\r\n");
            Array.Copy(header, content, Math.Min(header.Length, content.Length));
            return content;
        }
    }

    // -----------------------------------------------------------------------
    // File entry data model
    // -----------------------------------------------------------------------
    class FileEntry
    {
        public string   Name          { get; set; }
        public bool     IsDirectory   { get; set; }
        public long     FileSize      { get; set; }
        public DateTime LastWriteTime { get; set; }
        public bool     Opened        { get; set; }
        public long     LastAlert     { get; set; }
    }

    // -----------------------------------------------------------------------
    // Share access: user via NetFileEnum, source IP via NetSessionEnum
    // -----------------------------------------------------------------------
    static class NetNative
    {
        private const int NERR_Success = 0;
        private const int MAX_PREF_LEN = -1;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FILE_INFO_3
        {
            public int fi3_id;
            public int fi3_permissions;
            public int fi3_num_locks;
            [MarshalAs(UnmanagedType.LPWStr)] public string fi3_pathname;
            [MarshalAs(UnmanagedType.LPWStr)] public string fi3_username;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SESSION_INFO_10
        {
            [MarshalAs(UnmanagedType.LPWStr)] public string sesi10_cname;
            [MarshalAs(UnmanagedType.LPWStr)] public string sesi10_username;
            public uint sesi10_time;
            public uint sesi10_idle_time;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetFileEnum(
            string servername, string basepath, string username,
            int level, ref IntPtr bufptr, int prefmaxlen,
            ref int entriesread, ref int totalentries, ref IntPtr resume_handle);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetSessionEnum(
            string servername, string UncClientName, string username,
            int level, ref IntPtr bufptr, int prefmaxlen,
            ref int entriesread, ref int totalentries, ref IntPtr resume_handle);

        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        public static string FindShareAccess(string basePath)
        {
            string user = ResolveFileUser(basePath);
            string ip   = ResolveClientIp(user);
            if (user == null && ip == null) return null;
            string result = "";
            if (user != null) result = "User: " + user;
            if (ip   != null)
                result = (result.Length > 0 ? result + " | " : "") + "SourceIP: " + ip;
            return result;
        }

        private static string ResolveFileUser(string basePath)
        {
            IntPtr buf = IntPtr.Zero;
            IntPtr rh  = IntPtr.Zero;
            int    read = 0, total = 0;
            try
            {
                int rc = NetFileEnum(null, basePath, null, 3,
                    ref buf, MAX_PREF_LEN, ref read, ref total, ref rh);
                if (rc != NERR_Success || buf == IntPtr.Zero || read == 0) return null;
                int sz = Marshal.SizeOf(typeof(FILE_INFO_3));
                for (int i = 0; i < read; i++)
                {
                    FILE_INFO_3 fi = (FILE_INFO_3)Marshal.PtrToStructure(
                        new IntPtr(buf.ToInt64() + i * sz), typeof(FILE_INFO_3));
                    if (!string.IsNullOrEmpty(fi.fi3_username)) return fi.fi3_username;
                }
                return null;
            }
            catch { return null; }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
        }

        private static string ResolveClientIp(string username)
        {
            IntPtr buf = IntPtr.Zero;
            IntPtr rh  = IntPtr.Zero;
            int    read = 0, total = 0;
            try
            {
                int rc = NetSessionEnum(null, null, null, 10,
                    ref buf, MAX_PREF_LEN, ref read, ref total, ref rh);
                if (rc != NERR_Success || buf == IntPtr.Zero || read == 0) return null;

                // Path.DirectorySeparatorChar avoids backslash char literals here.
                int    sepIdx    = string.IsNullOrEmpty(username) ? -1
                    : username.LastIndexOf(Path.DirectorySeparatorChar);
                string plainUser = (sepIdx >= 0)
                    ? username.Substring(sepIdx + 1) : username;

                int sz = Marshal.SizeOf(typeof(SESSION_INFO_10));
                for (int i = 0; i < read; i++)
                {
                    SESSION_INFO_10 si = (SESSION_INFO_10)Marshal.PtrToStructure(
                        new IntPtr(buf.ToInt64() + i * sz), typeof(SESSION_INFO_10));

                    bool match = string.IsNullOrEmpty(username)
                        || string.Equals(si.sesi10_username, username,
                               StringComparison.OrdinalIgnoreCase)
                        || string.Equals(si.sesi10_username, plainUser,
                               StringComparison.OrdinalIgnoreCase);

                    if (match && !string.IsNullOrEmpty(si.sesi10_cname))
                        return si.sesi10_cname.TrimStart(Path.DirectorySeparatorChar);
                }
                return null;
            }
            catch { return null; }
            finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
        }
    }

    // -----------------------------------------------------------------------
    // ProjFS P/Invoke
    // -----------------------------------------------------------------------
    static class ProjFSNative
    {
        public const int S_OK                      = 0;
        public const int ERROR_FILE_NOT_FOUND      = 2;
        public const int ERROR_INSUFFICIENT_BUFFER = 122;

        [DllImport("ProjectedFSLib.dll")]
        public static extern IntPtr PrjAllocateAlignedBuffer(
            IntPtr namespaceVirtualizationContext, uint size);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjFileNameCompare(string a, string b);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern bool PrjFileNameMatch(string fileNameToCheck, string pattern);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjFillDirEntryBuffer(
            string fileName, ref PrjFileBasicInfo fileBasicInfo,
            IntPtr dirEntryBufferHandle);

        [DllImport("ProjectedFSLib.dll")]
        public static extern void PrjFreeAlignedBuffer(IntPtr buffer);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjMarkDirectoryAsPlaceholder(
            string rootPathName, string targetPathName,
            IntPtr versionInfo, ref Guid virtualizationInstanceID);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjStartVirtualizing(
            string virtualizationRootPath, ref PrjCallbacks callbacks,
            IntPtr instanceContext, IntPtr options,
            ref IntPtr namespaceVirtualizationContext);

        [DllImport("ProjectedFSLib.dll")]
        public static extern void PrjStopVirtualizing(
            IntPtr namespaceVirtualizationContext);

        [DllImport("ProjectedFSLib.dll")]
        public static extern int PrjWriteFileData(
            IntPtr namespaceVirtualizationContext, ref Guid dataStreamId,
            IntPtr buffer, ulong byteOffset, uint length);

        [DllImport("ProjectedFSLib.dll", CharSet = CharSet.Unicode)]
        public static extern int PrjWritePlaceholderInfo(
            IntPtr namespaceVirtualizationContext,
            string destinationFileName,
            ref PrjPlaceholderInfo placeholderInfo,
            uint placeholderInfoSize);

        public delegate int PrjStartDirectoryEnumerationCb(
            PrjCallbackData cbd, ref Guid enumerationId);
        public delegate int PrjEndDirectoryEnumerationCb(
            PrjCallbackData cbd, ref Guid enumerationId);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int PrjGetDirectoryEnumerationCb(
            PrjCallbackData cbd, ref Guid enumerationId,
            string searchExpression, IntPtr dirEntryBufferHandle);
        public delegate int PrjGetPlaceholderInfoCb(PrjCallbackData cbd);
        public delegate int PrjGetFileDataCb(
            PrjCallbackData cbd, ulong byteOffset, uint length);
        public delegate int PrjQueryFileNameCb(IntPtr callbackData);
        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int PrjNotificationCb(
            PrjCallbackData cbd, bool isDirectory,
            PrjNotification notification, string destinationFileName,
            ref PrjNotificationParameters operationParameters);
        public delegate int PrjCancelCommandCb(IntPtr callbackData);

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjCallbacks
        {
            public PrjStartDirectoryEnumerationCb StartDirectoryEnumerationCallback;
            public PrjEndDirectoryEnumerationCb   EndDirectoryEnumerationCallback;
            public PrjGetDirectoryEnumerationCb   GetDirectoryEnumerationCallback;
            public PrjGetPlaceholderInfoCb        GetPlaceholderInfoCallback;
            public PrjGetFileDataCb               GetFileDataCallback;
            public PrjQueryFileNameCb             QueryFileNameCallback;
            public PrjNotificationCb              NotificationCallback;
            public PrjCancelCommandCb             CancelCommandCallback;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct PrjCallbackData
        {
            public uint   Size;
            public PrjCallbackDataFlags Flags;
            public IntPtr NamespaceVirtualizationContext;
            public int    CommandId;
            public Guid   FileId;
            public Guid   DataStreamId;
            public string FilePathName;
            public IntPtr VersionInfo;
            public uint   TriggeringProcessId;
            public string TriggeringProcessImageFileName;
            public IntPtr InstanceContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjFileBasicInfo
        {
            public bool IsDirectory;
            public long FileSize;
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public System.IO.FileAttributes FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjNotificationParameters
        {
            public uint PostCreateNotificationMask;
            public uint FileRenamedNotificationMask;
            public bool FileDeletedOnHandleCloseIsFileModified;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjPlaceholderInfo
        {
            public PrjFileBasicInfo          FileBasicInfo;
            public uint                      EaBufferSize;
            public uint                      OffsetToFirstEa;
            public uint                      SecurityBufferSize;
            public uint                      OffsetToSecurityDescriptor;
            public uint                      StreamsInfoBufferSize;
            public uint                      OffsetToFirstStreamInfo;
            public PrjPlaceholderVersionInfo VersionInfo;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 1)]
            public byte[] VariableData;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PrjPlaceholderVersionInfo
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 128)]
            public byte[] ProviderID;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 128)]
            public byte[] ContentID;
        }

        [Flags]
        public enum PrjCallbackDataFlags : uint
        {
            RestartScan       = 1,
            ReturnSingleEntry = 2
        }

        public enum PrjNotification : uint
        {
            FileOpened                     = 0x2,
            NewFileCreated                 = 0x4,
            FileOverwritten                = 0x8,
            PreDelete                      = 0x10,
            PreRename                      = 0x20,
            PreSetHardlink                 = 0x40,
            FileRename                     = 0x80,
            HardlinkCreated                = 0x100,
            FileHandleClosedNoModification = 0x200,
            FileHandleClosedFileModified   = 0x400,
            FileHandleClosedFileDeleted    = 0x800,
            FilePreConvertToFull           = 0x1000
        }
    }
}
"@

try {
    if (-not ([System.Management.Automation.PSTypeName]'DigitalDecoys.Program').Type) {
        Add-Type -TypeDefinition $csharpCode -Language CSharp
    }
} catch {
    Write-ErrorFallback ("Add-Type failed: " + $_.ToString())
    exit 1
}

try {
    [DigitalDecoys.Program]::Main(@($rootPaths, $resolvedDebug, $fileCSV))
} catch {
    Write-ErrorFallback ("Main failed: " + $_.ToString())
    exit 1
}
'@

    $workerContent | Out-File -FilePath $ScriptPath -Encoding UTF8 -Force
    Write-Step ("Worker script written: " + $ScriptPath)

    # ------------------------------------------------------------------
    # Scheduled task XML - SYSTEM, BootTrigger, hidden, no time limit.
    # ConfigPath and DebugMode are passed as task arguments.
    # ------------------------------------------------------------------
    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>DigitalDecoys v$ScriptVersion virtual honeypot file system.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT30S</Delay>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>6</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-WindowStyle Hidden -NonInteractive -NoProfile -ExecutionPolicy RemoteSigned -File "$ScriptPath" -ConfigPath "$ConfigPath" -DebugMode $DebugMode</Arguments>
    </Exec>
  </Actions>
</Task>
"@

    $xmlPath = [IO.Path]::Combine($env:TEMP, "DigitalDecoys_task.xml")
    $taskXml | Out-File -FilePath $xmlPath -Encoding Unicode -Force

    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }

    $prev = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        schtasks /create /tn $TaskName /xml $xmlPath /f | Out-Null
        $rc = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($rc -ne 0) {
            Write-Error ("schtasks /create failed with exit code: " + $rc.ToString())
            exit 1
        }
        Write-Step ("Scheduled task registered: " + $TaskName)
    } finally {
        $ErrorActionPreference = $prev
        if (Test-Path $xmlPath) { Remove-Item $xmlPath -Force }
    }
}

# ---------------------------------------------------------------------------
# Remove-DecoyTask
# ---------------------------------------------------------------------------

function Remove-DecoyTask {

    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask       -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Step ("Scheduled task removed: " + $TaskName)
    } else {
        Write-Step ("Task not found: " + $TaskName) -Warn
    }

    # Remove all provider folders listed in the config.
    if (Test-Path $ConfigPath) {
        try {
            $cfg     = (Get-Content -Path $ConfigPath -Raw) | ConvertFrom-Json
            $allProv = @($cfg.Providers)
            foreach ($p in $allProv) {
                $rp = $p.RootPath
                if (Test-Path $rp) {
                    Start-Sleep -Milliseconds 500
                    $prev = $ErrorActionPreference
                    $ErrorActionPreference = "Continue"
                    cmd /c ("rmdir /s /q " + '"' + $rp + '"') | Out-Null
                    $ErrorActionPreference = $prev
                    if (-not (Test-Path $rp)) {
                        Write-Step ("Decoy folder removed: " + $rp)
                    } else {
                        Write-Step ("Could not remove: " + $rp + " - remove manually.") -Warn
                    }
                }
            }
        } catch {
            Write-Step ("Could not read config to clean up folders: " + $_) -Warn
        }
        Remove-Item $ConfigPath -Force -ErrorAction SilentlyContinue
        Write-Step "Config file removed."
    }

    if (Test-Path $ScriptPath) {
        Remove-Item $ScriptPath -Force
        Write-Step "Worker script removed."
    }
    $decoyDir = Split-Path -Parent $ScriptPath
    if ((Test-Path $decoyDir) -and -not (Get-ChildItem $decoyDir -Force -ErrorAction SilentlyContinue)) {
        Remove-Item $decoyDir -Force
        Write-Step "Script directory removed."
    }

    Write-Host ""
    Write-Host "DigitalDecoys removed." -ForegroundColor Green
    Write-Host "Note: Client-ProjFS feature and event log source were left in place." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if (-not (Test-Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

if ($Remove) {
    if ((Read-Host "Remove DigitalDecoys? (Y/N)") -notmatch '^[Yy]$') { exit 0 }
    Remove-DecoyTask
    exit 0
}

if ((Read-Host ("Deploy DigitalDecoys " + $ScriptVersion + "? (Y/N)")) -notmatch '^[Yy]$') { exit 0 }

Install-ProjFS
Register-DecoyEventSource
New-DecoyTask
Start-ScheduledTask -TaskName $TaskName

Write-Host ""
Write-Step ("DigitalDecoys " + $ScriptVersion + " deployed and started.")
Write-Host ""
Write-Host "Config     : $ConfigPath"             -ForegroundColor Cyan
Write-Host "Event log  : eventvwr -> Applications and Services Logs -> DigitalDecoys" -ForegroundColor Cyan
Write-Host "Task       : $TaskName"               -ForegroundColor Cyan
Write-Host ""
Write-Host "To add providers or modify decoy files: edit the config and re-run setup." -ForegroundColor Cyan
Write-Host ""
Write-Host "Event IDs:" -ForegroundColor Cyan
Write-Host "  1000  Provider started"                               -ForegroundColor Cyan
Write-Host "  1001  Stopping"                                       -ForegroundColor Cyan
Write-Host "  1002  ProjFS error"                                   -ForegroundColor Cyan
Write-Host "  1003  Fatal / compilation error"                      -ForegroundColor Cyan
Write-Host "  1004  Invalid or skipped root path"                   -ForegroundColor Cyan
Write-Host "  1005  Provider count capped at 10"                    -ForegroundColor Cyan
Write-Host "  2001  Decoy file accessed (local process)"            -ForegroundColor Cyan
Write-Host "  2002  Decoy file accessed via share (User + SourceIP)" -ForegroundColor Cyan