#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-shot setup for a Windows Sandbox that has the Projected File System
    (ProjFS) driver and library installed, ready for testing ProjFS providers
    such as DigitalDecoys.

.DESCRIPTION
    Windows Sandbox is a pristine copy of the HOST's Windows build. It does not
    include the Client-ProjFS optional feature, so PrjFlt.sys (the minifilter
    driver) and ProjectedFSLib.dll (the user mode library) are missing inside
    it. This script solves that in two halves.

    HOST SIDE (this script, runs once per host, safe to re-run)
      1. Preflight       Check OS edition, build, bitness, running sandbox.
      2. Windows Sandbox Enable the Containers-DisposableClientVM feature.
      3. Client-ProjFS   Enable it temporarily so System32 holds real PE files.
      4. Validate        Confirm PrjFlt.sys and ProjectedFSLib.dll are real
                         PE files (MZ header) taken from System32.
      5. Stage           Copy them to <SandboxRoot>\Read and verify SHA-256.
                         Disable Client-ProjFS again if THIS script enabled it.
      6. Generate+launch Write sandbox-bootstrap.ps1 and projfs.wsb, start
                         Windows Sandbox.

    SANDBOX SIDE (sandbox-bootstrap.ps1, generated and run automatically by the
    .wsb LogonCommand)
      1. Copy the driver to System32\drivers and the DLL to System32.
      2. Register the PrjFlt kernel service with sc.exe.
      3. Write the minifilter Instances registry keys (altitude 189800).
      4. Load the driver with fltmc.exe.
      5. Verify PrjFlt appears in the filter stack.
      6. Check that ProjectedFSLib.dll loads.

    HARD RULES (carried over from the original scripts)
      - Binaries are NEVER sourced from WinSxS. Only System32 and
        System32\drivers on a machine where Client-ProjFS is enabled.
      - Every machine stages its OWN build-matched binaries. Never copy the
        staged files from one machine to another, and never reuse them after
        the host's Windows build changes (re-run this script instead).
      - The sandbox must run the same build as the host (it always does).

    REBOOTS
      Enabling Windows Sandbox or Client-ProjFS can need a reboot. When it does
      the script stops with exit code 3010. Reboot, then run it again. It
      remembers (via a marker file in <SandboxRoot>) that it was the one that
      enabled Client-ProjFS, so it still turns the feature off at the end.

.PARAMETER SandboxRoot
    Working folder on the host. Contains Read\, Write\ and projfs.wsb.
    Default: C:\Sandbox

.PARAMETER Networking
    Windows Sandbox networking mode: Default (networking on) or Disable.
    Default: Default
    ('Default' is the documented equivalent of the 'Enable' value used by the
    earlier hand-written .wsb files.)

.PARAMETER MemoryInMB
    Optional sandbox memory. 0 (default) leaves the Windows Sandbox default.

.PARAMETER IncludeFile
    Optional extra files copied into <SandboxRoot>\Read so they appear inside
    the sandbox at C:\Users\WDAGUtilityAccount\Desktop\Read. Useful for
    Setup-DigitalDecoys.ps1 or a custom provider.

.PARAMETER KeepProjFS
    Leave Client-ProjFS enabled on the host even if this script enabled it.

.PARAMETER NoLaunch
    Do everything except start Windows Sandbox. Launch later with:
    WindowsSandbox.exe C:\Sandbox\projfs.wsb

.EXAMPLE
    .\Start-ProjFSSandbox.ps1
    Full setup and launch with defaults.

.EXAMPLE
    .\Start-ProjFSSandbox.ps1 -IncludeFile .\Setup-DigitalDecoys.ps1 -Networking Disable
    Stage the files, also drop the DigitalDecoys installer into the sandbox
    Read folder, and start the sandbox with no network.

.EXAMPLE
    .\Start-ProjFSSandbox.ps1 -NoLaunch -KeepProjFS
    Stage and generate files only, and keep Client-ProjFS enabled on the host.

.NOTES
    Exit codes
        0     Success (sandbox launched, or staged when -NoLaunch).
        1     Preflight or feature problem (unsupported OS, feature missing,
              sandbox already running, bad -IncludeFile path).
        2     Enabling a Windows feature failed.
        3     Required file missing or not a real PE in System32.
        4     Staged copy failed verification.
        3010  Reboot required. Reboot and re-run this script.

    Requires Windows 10/11 Pro, Enterprise or Education (build 18305+) with
    hardware virtualization enabled, and an elevated 64-bit PowerShell.
#>
[CmdletBinding()]
param(
    [string]   $SandboxRoot = 'C:\Sandbox',
    [ValidateSet('Default', 'Disable')]
    [string]   $Networking  = 'Default',
    [ValidateRange(0, 1048576)]
    [int]      $MemoryInMB  = 0,
    [string[]] $IncludeFile = @(),
    [switch]   $KeepProjFS,
    [switch]   $NoLaunch
)

$ErrorActionPreference = 'Stop'

# =============================================================================
# Constants and paths
# =============================================================================

$ScriptVersion   = '2.0.0'
$TotalPhases     = 6
$MinSandboxBuild = 18305

$SandboxFeature  = 'Containers-DisposableClientVM'
$ProjFsFeature   = 'Client-ProjFS'

# Host side
$ReadDir    = Join-Path $SandboxRoot 'Read'    # mapped read-only into the sandbox
$WriteDir   = Join-Path $SandboxRoot 'Write'   # mapped read-write (logs, results)
$WsbPath    = Join-Path $SandboxRoot 'projfs.wsb'
$MarkerPath = Join-Path $SandboxRoot '.projfs-enabled-by-script'

# Real PE files live here once Client-ProjFS is enabled. Never WinSxS.
$Sys32      = Join-Path $env:windir 'System32'
$DrvsDir    = Join-Path $Sys32 'drivers'

$Binaries = @(
    [pscustomobject]@{ Name = 'PrjFlt.sys';         Source = (Join-Path $DrvsDir 'PrjFlt.sys') },
    [pscustomobject]@{ Name = 'ProjectedFSLib.dll'; Source = (Join-Path $Sys32   'ProjectedFSLib.dll') }
)

# Sandbox side (fixed by Windows Sandbox: the logon user is WDAGUtilityAccount)
$SbRead  = 'C:\Users\WDAGUtilityAccount\Desktop\Read'
$SbWrite = 'C:\Users\WDAGUtilityAccount\Desktop\Write'

# =============================================================================
# Helpers
# =============================================================================

function Write-Phase {
    param([int]$Number, [string]$Title)
    Write-Host ''
    Write-Host ('[' + $Number + '/' + $TotalPhases + '] ' + $Title) -ForegroundColor Cyan
}
function Show-Info { param([string]$Text) Write-Host ('      ' + $Text) }
function Show-Ok   { param([string]$Text) Write-Host ('      ' + $Text) -ForegroundColor Green }
function Show-Warn { param([string]$Text) Write-Host ('      ' + $Text) -ForegroundColor Yellow }
function Show-Fail { param([string]$Text) Write-Host ('      ' + $Text) -ForegroundColor Red }

function Stop-WithError {
    param([string]$Message, [int]$Code = 1)
    Show-Fail $Message
    exit $Code
}

function Stop-ForReboot {
    param([string]$Message)
    Write-Host ''
    Show-Warn $Message
    Show-Warn 'REBOOT REQUIRED. After rebooting, run this script again.'
    exit 3010
}

# Returns the optional feature state as a string, or 'NotFound' if the feature
# does not exist on this edition / build.
function Get-FeatureState {
    param([string]$Name)
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop
        return [string]$feature.State
    } catch {
        return 'NotFound'
    }
}

# True when the first two bytes are 'MZ' (0x4D 0x5A), i.e. a real PE file and
# not a placeholder or a manifest stub.
function Test-IsPE {
    param([string]$Path)
    $stream = $null
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        $bytes  = New-Object byte[] 2
        $read   = $stream.Read($bytes, 0, 2)
        return ($read -eq 2 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A)
    } catch {
        return $false
    } finally {
        if ($null -ne $stream) { $stream.Close() }
    }
}

# Advisory only. Many machines show a pending file rename for unrelated
# reasons, so this warns rather than blocks. Feature specific reboots are
# handled by the feature state checks (EnablePending).
function Test-PendingReboot {
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    $wu  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
    foreach ($key in @(
            (Join-Path $cbs 'RebootPending'),
            (Join-Path $cbs 'RebootInProgress'),
            (Join-Path $cbs 'PackagesPending'),
            (Join-Path $wu  'RebootRequired'))) {
        if (Test-Path -LiteralPath $key) { return $true }
    }
    $pfro = (Get-ItemProperty `
        -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
        -Name 'PendingFileRenameOperations' `
        -ErrorAction SilentlyContinue).PendingFileRenameOperations
    return [bool]$pfro
}

function Get-HostBuildString {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    return ([string]$cv.CurrentBuild + '.' + [string]$cv.UBR)
}

# Build the .wsb XML. Values that come from paths or commands are XML escaped.
function New-WsbXml {
    $esc = { param([string]$s) [System.Security.SecurityElement]::Escape($s) }

    # The console log is separate from bootstrap.log so the shell redirect and
    # the script's own Add-Content never fight over one file handle.
    $logonCmd = 'cmd.exe /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' +
                $SbRead + '\sandbox-bootstrap.ps1 > ' +
                $SbWrite + '\bootstrap.console.log 2>&1"'

    $x = New-Object System.Collections.Generic.List[string]
    $x.Add('<Configuration>')
    $x.Add('  <Networking>' + $Networking + '</Networking>')
    if ($MemoryInMB -gt 0) {
        $x.Add('  <MemoryInMB>' + $MemoryInMB + '</MemoryInMB>')
    }
    $x.Add('  <MappedFolders>')
    $x.Add('    <MappedFolder>')
    $x.Add('      <HostFolder>'    + (& $esc $ReadDir)  + '</HostFolder>')
    $x.Add('      <SandboxFolder>' + (& $esc $SbRead)   + '</SandboxFolder>')
    $x.Add('      <ReadOnly>true</ReadOnly>')
    $x.Add('    </MappedFolder>')
    $x.Add('    <MappedFolder>')
    $x.Add('      <HostFolder>'    + (& $esc $WriteDir) + '</HostFolder>')
    $x.Add('      <SandboxFolder>' + (& $esc $SbWrite)  + '</SandboxFolder>')
    $x.Add('      <ReadOnly>false</ReadOnly>')
    $x.Add('    </MappedFolder>')
    $x.Add('  </MappedFolders>')
    $x.Add('  <LogonCommand>')
    $x.Add('    <Command>' + (& $esc $logonCmd) + '</Command>')
    $x.Add('  </LogonCommand>')
    $x.Add('</Configuration>')
    return ($x -join "`r`n")
}

# =============================================================================
# Sandbox-side bootstrap script.
#
# Single-quoted here-string: nothing in it is expanded on the host. It is
# written to <SandboxRoot>\Read\sandbox-bootstrap.ps1 and executed inside the
# sandbox by the .wsb LogonCommand. It must stay ASCII only.
# =============================================================================

$BootstrapContent = @'
# sandbox-bootstrap.ps1
# Generated by Start-ProjFSSandbox.ps1. Runs INSIDE Windows Sandbox at logon.
# Installs and loads the ProjFS minifilter from the read-only Read folder.
#
# Logs   : Desktop\Write\bootstrap.log   (this script)
#          Desktop\Write\bootstrap.console.log (raw console output)
# Result : Desktop\Write\bootstrap.status (SUCCESS or FAILED <code>: <reason>)

$ErrorActionPreference = 'Stop'

$ReadDir     = 'C:\Users\WDAGUtilityAccount\Desktop\Read'
$WriteDir    = 'C:\Users\WDAGUtilityAccount\Desktop\Write'
$LogFile     = Join-Path $WriteDir 'bootstrap.log'
$StatusFile  = Join-Path $WriteDir 'bootstrap.status'
$Sys32       = 'C:\Windows\System32'
$DrvsDir     = Join-Path $Sys32 'drivers'
$ServiceName = 'PrjFlt'
$Altitude    = '189800'      # registered altitude of the FSFilter HSM load group
$InstName    = 'PrjFlt Instance'

function Write-Log {
    param([string]$Msg, [string]$Color = 'White')
    $line = '[' + (Get-Date -Format 'HH:mm:ss') + '] ' + $Msg
    Write-Host $line -ForegroundColor $Color
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}

function Complete-Bootstrap {
    param([int]$Code, [string]$Text)
    if ($Code -eq 0) { $status = 'SUCCESS' }
    else             { $status = 'FAILED ' + $Code + ': ' + $Text }
    Set-Content -Path $StatusFile -Value $status -Encoding ASCII
    exit $Code
}

# Run a native command without PowerShell turning stderr into a terminating
# error, and return its exit code and combined output.
function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& $Exe @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $code  = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    return [pscustomobject]@{
        ExitCode = $code
        Output   = (($lines -join ' ').Trim())
    }
}

New-Item -ItemType File -Path $LogFile -Force | Out-Null

try {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $sandboxBuild = [string]$cv.CurrentBuild + '.' + [string]$cv.UBR
    Write-Log ('=== sandbox-bootstrap.ps1 started, sandbox build ' + $sandboxBuild + ' ===') 'Cyan'

    # -------------------------------------------------------------------------
    # 0. Must be elevated (WDAGUtilityAccount normally is)
    # -------------------------------------------------------------------------
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Log 'Not running elevated.' 'Red'
        Complete-Bootstrap 5 'not elevated'
    }

    # -------------------------------------------------------------------------
    # 1. Copy binaries and verify them byte for byte
    # -------------------------------------------------------------------------
    Write-Log 'Step 1: Copying driver and DLL from the Read folder...'

    $copies = @(
        @{ Name = 'PrjFlt.sys';         Dest = $DrvsDir },
        @{ Name = 'ProjectedFSLib.dll'; Dest = $Sys32   }
    )
    foreach ($c in $copies) {
        $src = Join-Path $ReadDir $c.Name
        $dst = Join-Path $c.Dest  $c.Name
        Copy-Item -Path $src -Destination $dst -Force

        $srcHash = (Get-FileHash -Path $src -Algorithm SHA256).Hash
        $dstHash = (Get-FileHash -Path $dst -Algorithm SHA256).Hash
        if ($srcHash -ne $dstHash) {
            Write-Log ('  ERROR: hash mismatch after copying ' + $c.Name) 'Red'
            Complete-Bootstrap 1 ('hash mismatch for ' + $c.Name)
        }
        $ver = (Get-Item $dst).VersionInfo.FileVersion
        Write-Log ('  ' + $c.Name + '  v' + $ver + '  sha256 ' + $dstHash.Substring(0, 12) + '...') 'Green'
    }

    $drvVer = (Get-Item (Join-Path $DrvsDir 'PrjFlt.sys')).VersionInfo.FileVersion
    Write-Log ('  Driver version : ' + $drvVer)       'Cyan'
    Write-Log ('  Sandbox build  : ' + $sandboxBuild) 'Cyan'

    # -------------------------------------------------------------------------
    # 2. Register the kernel service (full DOS path, not \SystemRoot)
    # -------------------------------------------------------------------------
    Write-Log 'Step 2: Registering the PrjFlt service...'

    # Remove any stale entry. Failure here (service absent) is expected.
    $null = Invoke-Native 'sc.exe' @('delete', $ServiceName)

    $scArgs = @(
        'create', $ServiceName,
        'type=',        'filesys',
        'start=',       'demand',
        'error=',       'normal',
        'binPath=',     'C:\Windows\System32\drivers\PrjFlt.sys',
        'group=',       'FSFilter HSM',
        'depend=',      'FltMgr',
        'DisplayName=', 'Windows Projected File System Filter'
    )
    $sc = Invoke-Native 'sc.exe' $scArgs
    if ($sc.ExitCode -ne 0) {
        Write-Log ('  sc.exe create failed (exit ' + $sc.ExitCode + '): ' + $sc.Output) 'Red'
        Complete-Bootstrap 2 'sc.exe create failed'
    }

    $imgPath = (Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $ServiceName) `
                -Name 'ImagePath').ImagePath
    Write-Log ('  ImagePath: ' + $imgPath) 'Green'

    # -------------------------------------------------------------------------
    # 3. Minifilter Instances registry keys
    #    A minifilter will not attach without a default instance and altitude.
    # -------------------------------------------------------------------------
    Write-Log 'Step 3: Writing minifilter Instances registry keys...'

    $paramBase = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $ServiceName + '\Parameters'
    $instBase  = $paramBase + '\Instances'
    $instKey   = $instBase  + '\' + $InstName

    New-Item -Path $paramBase -Force | Out-Null
    New-Item -Path $instBase  -Force | Out-Null
    Set-ItemProperty -Path $instBase -Name 'DefaultInstance' -Value $InstName -Type String
    New-Item -Path $instKey   -Force | Out-Null
    Set-ItemProperty -Path $instKey  -Name 'Altitude' -Value $Altitude -Type String
    Set-ItemProperty -Path $instKey  -Name 'Flags'    -Value 0         -Type DWord

    Write-Log ('  Altitude: ' + $Altitude + '  Flags: 0') 'Green'

    # -------------------------------------------------------------------------
    # 4. Load the filter
    # -------------------------------------------------------------------------
    Write-Log 'Step 4: Loading PrjFlt with fltmc...'

    $load = Invoke-Native 'fltmc.exe' @('load', $ServiceName)
    Write-Log ('  fltmc: ' + $load.Output)

    if ($load.ExitCode -ne 0) {
        Write-Log ('  FAILED (exit ' + $load.ExitCode + ')') 'Red'
        Write-Log '  Last 5 System errors:' 'Yellow'
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 2 } -MaxEvents 5 |
                ForEach-Object {
                    $first = ([string]$_.Message).Split([char]10)[0]
                    Write-Log ('  [' + $_.Id + '] ' + $_.ProviderName + ': ' + $first) 'Yellow'
                }
        } catch {
            Write-Log '  (could not read the System event log)' 'Yellow'
        }
        Complete-Bootstrap 3 'fltmc load failed'
    }
    Write-Log '  fltmc load succeeded.' 'Green'

    # -------------------------------------------------------------------------
    # 5. Verify the filter is in the stack (poll up to 20 seconds)
    # -------------------------------------------------------------------------
    Write-Log 'Step 5: Verifying the filter stack...'

    $attached = $false
    for ($i = 0; $i -lt 40; $i++) {
        $filters = Invoke-Native 'fltmc.exe' @('filters')
        if ($filters.Output -match $ServiceName) { $attached = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $attached) {
        Write-Log '  PrjFlt not present in the filter stack after load.' 'Red'
        Complete-Bootstrap 4 'PrjFlt not in filter stack'
    }

    # -------------------------------------------------------------------------
    # 6. Informational: confirm the user mode library loads (non fatal)
    # -------------------------------------------------------------------------
    Write-Log 'Step 6: Checking that ProjectedFSLib.dll loads...'
    try {
        # One line string: a nested here-string would end the outer one early.
        $sig = '[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)] public static extern System.IntPtr LoadLibrary(string fileName);'
        Add-Type -Namespace ProjFsCheck -Name Native -MemberDefinition $sig
        $h =[ProjFsCheck.Native]::LoadLibrary('ProjectedFSLib.dll')
        if ($h -eq [System.IntPtr]::Zero) {
            Write-Log '  WARNING: LoadLibrary returned null for ProjectedFSLib.dll.' 'Yellow'
        } else {
            Write-Log '  ProjectedFSLib.dll loaded.' 'Green'
        }
    } catch {
        Write-Log ('  WARNING: library check skipped: ' + $_.Exception.Message) 'Yellow'
    }

    Write-Log '==========================================' 'Cyan'
    Write-Log ' ProjFS is active.'                          'Cyan'
    Write-Log ' DLL  : C:\Windows\System32\ProjectedFSLib.dll' 'Cyan'
    Write-Log ' Write: C:\Users\WDAGUtilityAccount\Desktop\Write' 'Cyan'
    Write-Log '==========================================' 'Cyan'
    Complete-Bootstrap 0 'ok'

} catch {
    Write-Log ('Unhandled error: ' + $_.Exception.Message) 'Red'
    Complete-Bootstrap 99 ('unhandled error: ' + $_.Exception.Message)
}
'@

# =============================================================================
# Main
# =============================================================================

Write-Host ''
Write-Host ('ProjFS Windows Sandbox setup v' + $ScriptVersion) -ForegroundColor Cyan

# -----------------------------------------------------------------------------
# 1. Preflight
# -----------------------------------------------------------------------------
Write-Phase 1 'Preflight checks'

$cv      = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build   = [int]$cv.CurrentBuild
$edition = [string]$cv.EditionID
Show-Info ('Host build  : ' + (Get-HostBuildString) + '  (' + $edition + ')')

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Stop-WithError ('This is 32-bit PowerShell on 64-bit Windows. Its System32 is redirected ' +
                    'and would stage the wrong files. Use 64-bit PowerShell.') 1
}
if ($build -lt $MinSandboxBuild) {
    Stop-WithError ('Windows Sandbox needs build ' + $MinSandboxBuild + ' or later.') 1
}
if ($edition -like 'Core*') {
    Stop-WithError ('Windows Sandbox is not available on Home editions (' + $edition + ').') 1
}
if (-not $NoLaunch) {
    $running = @(Get-Process -Name 'WindowsSandbox', 'WindowsSandboxClient', 'vmmemWindowsSandbox' `
                    -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        Stop-WithError ('A Windows Sandbox is already running. Only one can run at a time. ' +
                        'Close it and re-run, or use -NoLaunch.') 1
    }
}
foreach ($extra in $IncludeFile) {
    if (-not (Test-Path -LiteralPath $extra -PathType Leaf)) {
        Stop-WithError ('-IncludeFile not found: ' + $extra) 1
    }
}
if (-not (Test-Path -LiteralPath $SandboxRoot)) {
    New-Item -ItemType Directory -Path $SandboxRoot -Force | Out-Null
    Show-Info ('Created: ' + $SandboxRoot)
}
Show-Ok 'Preflight passed.'

# -----------------------------------------------------------------------------
# 2. Windows Sandbox feature
# -----------------------------------------------------------------------------
Write-Phase 2 'Checking the Windows Sandbox feature'

$sandboxState = Get-FeatureState $SandboxFeature
switch ($sandboxState) {
    'Enabled' {
        Show-Ok 'Windows Sandbox is enabled.'
        if (Test-PendingReboot) {
            Show-Warn 'The system reports a pending reboot. Continuing, but reboot if the sandbox fails to start.'
        }
    }
    'EnablePending' {
        Stop-ForReboot 'Windows Sandbox is enabled but waiting for a reboot.'
    }
    'DisablePending' {
        Stop-ForReboot 'Windows Sandbox is being disabled and is waiting for a reboot.'
    }
    'NotFound' {
        Stop-WithError ('Feature ' + $SandboxFeature + ' was not found. ' +
                        'Check edition and that virtualization is enabled in firmware.') 1
    }
    default {
        Show-Warn 'Enabling Windows Sandbox...'
        $result = Enable-WindowsOptionalFeature -Online -FeatureName $SandboxFeature -All -NoRestart
        if ($result.RestartNeeded -or (Get-FeatureState $SandboxFeature) -ne 'Enabled') {
            Stop-ForReboot 'Windows Sandbox has been enabled.'
        }
        Show-Ok 'Windows Sandbox enabled (no reboot needed).'
    }
}

# -----------------------------------------------------------------------------
# 3. Client-ProjFS feature (temporary source of real PE files)
# -----------------------------------------------------------------------------
Write-Phase 3 'Checking the Client-ProjFS feature (source of real PE files)'

$enabledByScript = $false
$projFsState     = Get-FeatureState $ProjFsFeature

switch ($projFsState) {
    'Enabled' {
        if (Test-Path -LiteralPath $MarkerPath) {
            # A previous run enabled it and asked for a reboot. We still own it.
            $enabledByScript = $true
            Show-Ok 'Client-ProjFS was enabled by an earlier run of this script. It will be disabled again at the end.'
        } else {
            Show-Ok 'Client-ProjFS was already enabled. It will be left enabled.'
        }
    }
    'EnablePending' {
        Stop-ForReboot 'Client-ProjFS is enabled but waiting for a reboot so the real files can be written.'
    }
    'DisablePending' {
        Stop-ForReboot 'Client-ProjFS is being disabled and is waiting for a reboot.'
    }
    'NotFound' {
        Stop-WithError ('Feature ' + $ProjFsFeature + ' was not found on this build.') 1
    }
    default {
        Show-Warn 'Client-ProjFS is not enabled. Enabling it temporarily...'
        Enable-WindowsOptionalFeature -Online -FeatureName $ProjFsFeature -NoRestart | Out-Null

        # Remember that we did this, so a re-run after a reboot still cleans up.
        Set-Content -LiteralPath $MarkerPath -Encoding ASCII `
            -Value ('Client-ProjFS enabled by Start-ProjFSSandbox.ps1 on ' + (Get-Date -Format 's'))
        $enabledByScript = $true

        $after = Get-FeatureState $ProjFsFeature
        if ($after -eq 'EnablePending') {
            Stop-ForReboot ('Client-ProjFS has been enabled. A reboot is needed to extract the driver files. ' +
                            'The script will then stage them and disable the feature again.')
        }
        if ($after -ne 'Enabled') {
            Stop-WithError ('Failed to enable Client-ProjFS. State: ' + $after) 2
        }
        Show-Ok 'Client-ProjFS enabled (no reboot needed).'
    }
}

# -----------------------------------------------------------------------------
# 4. Validate real PE files in System32
# -----------------------------------------------------------------------------
Write-Phase 4 'Validating PE files in System32'

foreach ($bin in $Binaries) {
    if (-not (Test-Path -LiteralPath $bin.Source)) {
        Show-Fail ('NOT FOUND: ' + $bin.Source)
        Stop-WithError ('Client-ProjFS is enabled but the file is missing. Reboot and re-run. ' +
                        'If it persists, repair with: DISM /Online /Cleanup-Image /RestoreHealth') 3
    }
    if (-not (Test-IsPE $bin.Source)) {
        Show-Fail ('NOT A VALID PE: ' + $bin.Source)
        Stop-WithError ('The file exists but is not a real executable, so file extraction has not ' +
                        'completed. Reboot and re-run. If it persists, run: sfc /scannow') 3
    }
    $item = Get-Item -LiteralPath $bin.Source
    Show-Ok ('OK  ' + $bin.Name + '  ' + $item.Length + ' bytes  v' + $item.VersionInfo.FileVersion)
}

# -----------------------------------------------------------------------------
# 5. Stage files into Read\ and Write\
# -----------------------------------------------------------------------------
Write-Phase 5 'Staging files'

foreach ($dir in @($ReadDir, $WriteDir)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Show-Info ('Created: ' + $dir)
    }
}

foreach ($bin in $Binaries) {
    $dest = Join-Path $ReadDir $bin.Name
    Copy-Item -LiteralPath $bin.Source -Destination $dest -Force

    $srcHash = (Get-FileHash -LiteralPath $bin.Source -Algorithm SHA256).Hash
    $dstHash = (Get-FileHash -LiteralPath $dest       -Algorithm SHA256).Hash
    if (($srcHash -ne $dstHash) -or -not (Test-IsPE $dest)) {
        Stop-WithError ('Staged file failed verification: ' + $dest) 4
    }
    $item = Get-Item -LiteralPath $dest
    Show-Ok ('Staged: ' + $bin.Name + '  ' + $item.Length + ' bytes  v' +
             $item.VersionInfo.FileVersion + '  sha256 ' + $dstHash.Substring(0, 12) + '...')
}

foreach ($extra in $IncludeFile) {
    Copy-Item -LiteralPath $extra -Destination $ReadDir -Force
    Show-Ok ('Included: ' + (Split-Path $extra -Leaf))
}

# Turn Client-ProjFS back off if, and only if, this script turned it on.
if ($enabledByScript) {
    if ($KeepProjFS) {
        Show-Info 'Leaving Client-ProjFS enabled (-KeepProjFS).'
    } else {
        Show-Warn 'Disabling Client-ProjFS (this script enabled it)...'
        Disable-WindowsOptionalFeature -Online -FeatureName $ProjFsFeature -NoRestart | Out-Null
        Show-Ok 'Client-ProjFS disabled. Removal fully completes at the next host reboot.'
    }
    Remove-Item -LiteralPath $MarkerPath -Force -ErrorAction SilentlyContinue
}

# -----------------------------------------------------------------------------
# 6. Generate bootstrap script and .wsb, then launch
# -----------------------------------------------------------------------------
Write-Phase 6 'Writing bootstrap script and .wsb'

$utf8Bom   = New-Object System.Text.UTF8Encoding($true)    # safe for Windows PowerShell 5.1
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$bootstrapPath = Join-Path $ReadDir 'sandbox-bootstrap.ps1'
$bootstrapText = $BootstrapContent -replace "`r?`n", "`r`n"
[System.IO.File]::WriteAllText($bootstrapPath, $bootstrapText, $utf8Bom)
Show-Ok ('Bootstrap written: ' + $bootstrapPath)

[System.IO.File]::WriteAllText($WsbPath, (New-WsbXml), $utf8NoBom)
Show-Ok ('WSB written: ' + $WsbPath)

# Clear results from any previous run so stale output is not mistaken for new.
foreach ($stale in @('bootstrap.log', 'bootstrap.console.log', 'bootstrap.status')) {
    Remove-Item -LiteralPath (Join-Path $WriteDir $stale) -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host '==========================================' -ForegroundColor Cyan
if ($NoLaunch) {
    Write-Host ' Staged. Sandbox NOT launched (-NoLaunch).' -ForegroundColor Cyan
    Write-Host (' Launch with: WindowsSandbox.exe "' + $WsbPath + '"') -ForegroundColor Cyan
} else {
    Start-Process -FilePath 'WindowsSandbox.exe' -ArgumentList ('"' + $WsbPath + '"')
    Write-Host ' Done. Sandbox is starting.' -ForegroundColor Cyan
}
Write-Host (' Result : ' + (Join-Path $WriteDir 'bootstrap.status')) -ForegroundColor Cyan
Write-Host (' Log    : ' + (Join-Path $WriteDir 'bootstrap.log'))    -ForegroundColor Cyan
Write-Host '==========================================' -ForegroundColor Cyan
