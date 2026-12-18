#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Host-side setup for ProjFS Windows Sandbox.

    Rules:
      - NEVER source binaries from WinSxS. Only use real PE files from
        System32 / System32\drivers on a machine where Client-ProjFS is
        already enabled, or enable it temporarily to extract them.
      - Each machine must stage its OWN build-matched binaries.
        Never copy files from one machine to another.
      - Enabling Windows Sandbox requires a reboot if not already active.
      - Enabling Client-ProjFS requires a reboot if not already active.

    Order of operations:
      1. Ensure Windows Sandbox is enabled (reboot if needed).
      2. Ensure Client-ProjFS is enabled so System32 has real PE files.
         If it was not already enabled, enable it, reboot, re-run.
         Client-ProjFS is disabled again at the end ONLY if this script
         enabled it. If it was already on, it is left on.
      3. Validate the files in System32 are real PEs (MZ header check).
      4. Create C:\Sandbox\Read and C:\Sandbox\Write.
      5. Copy verified real PEs to C:\Sandbox\Read.
      6. Disable Client-ProjFS if this script enabled it.
      7. Write sandbox-bootstrap.ps1 into C:\Sandbox\Read.
      8. Write C:\Sandbox\projfs.wsb.
      9. Launch WindowsSandbox.exe.
#>

$ErrorActionPreference = 'Stop'

# -------------------------------------------------------
# Paths
# -------------------------------------------------------
$SandboxRead  = 'C:\Sandbox\Read'
$SandboxWrite = 'C:\Sandbox\Write'
$WsbPath      = 'C:\Sandbox\projfs.wsb'
$Sys32        = [System.Environment]::GetFolderPath('System')
$DrvsDir      = Join-Path $Sys32 'drivers'
$HostDriver   = Join-Path $DrvsDir 'PrjFlt.sys'
$HostDll      = Join-Path $Sys32  'ProjectedFSLib.dll'

# -------------------------------------------------------
# Helper: get optional feature state
# -------------------------------------------------------
function Get-FeatureState {
    param([string]$Name)
    return (Get-WindowsOptionalFeature -Online -FeatureName $Name).State
}

# -------------------------------------------------------
# Helper: confirm a file is a real PE by checking MZ header.
# Returns $true if the first two bytes are 0x4D 0x5A ('MZ').
# -------------------------------------------------------
function Test-IsPE {
    param([string]$Path)
    try {
        $fs    = [System.IO.File]::OpenRead($Path)
        $bytes = New-Object byte[] 2
        $read  = $fs.Read($bytes, 0, 2)
        $fs.Close()
        return ($read -eq 2 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A)
    } catch {
        return $false
    }
}

# -------------------------------------------------------
# Helper: check for any pending reboot
# -------------------------------------------------------
function Test-PendingReboot {
    $pending = $false
    $cbsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    if (Test-Path (Join-Path $cbsKey 'RebootPending'))    { $pending = $true }
    if (Test-Path (Join-Path $cbsKey 'RebootInProgress')) { $pending = $true }
    if (Test-Path (Join-Path $cbsKey 'PackagesPending'))  { $pending = $true }
    $wuKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
    if (Test-Path (Join-Path $wuKey 'RebootRequired'))    { $pending = $true }
    $pfro = (Get-ItemProperty `
        -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
        -Name 'PendingFileRenameOperations' `
        -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if ($pfro) { $pending = $true }
    return $pending
}

# -------------------------------------------------------
# Helper: print the host OS build for diagnostics
# -------------------------------------------------------
function Write-HostBuild {
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Write-Host ('      Host build: ' + $os.CurrentBuild + '.' + $os.UBR) -ForegroundColor Cyan
}

# -------------------------------------------------------
# 1. Ensure Windows Sandbox is enabled
# -------------------------------------------------------
Write-Host '[1/5] Checking Windows Sandbox...'
Write-HostBuild

$sandboxFeature = 'Containers-DisposableClientVM'
$sandboxState   = Get-FeatureState $sandboxFeature

if ($sandboxState -eq 'Enabled') {
    if (Test-PendingReboot) {
        Write-Host '      Pending reboot detected. Please reboot and re-run.' -ForegroundColor Yellow
        exit 0
    }
    Write-Host '      Windows Sandbox is enabled.' -ForegroundColor Green

} elseif ($sandboxState -eq 'EnablePending') {
    Write-Host '      Windows Sandbox enable is pending a reboot.' -ForegroundColor Yellow
    Write-Host '      Please reboot and re-run this script.'       -ForegroundColor Yellow
    exit 0

} else {
    Write-Host '      Enabling Windows Sandbox...' -ForegroundColor Yellow
    Enable-WindowsOptionalFeature -Online -FeatureName $sandboxFeature -All -NoRestart | Out-Null

    Write-Host ''
    Write-Host '  Windows Sandbox has been enabled.'                     -ForegroundColor Cyan
    Write-Host '  A REBOOT IS REQUIRED before it can run.'               -ForegroundColor Yellow
    Write-Host '  After rebooting, re-run this script.'                  -ForegroundColor Yellow
    exit 0
}

# -------------------------------------------------------
# 2. Ensure Client-ProjFS is enabled so System32 has real PEs.
#    WinSxS is NEVER used. Only System32 / System32\drivers.
#    Record whether we enabled it so we can disable it later.
# -------------------------------------------------------
Write-Host '[2/5] Checking Client-ProjFS...'

$projFsFeature    = 'Client-ProjFS'
$projFsWasEnabled = (Get-FeatureState $projFsFeature) -eq 'Enabled'

if (-not $projFsWasEnabled) {
    $projFsState = Get-FeatureState $projFsFeature

    if ($projFsState -eq 'EnablePending') {
        Write-Host '      Client-ProjFS enable is pending a reboot.' -ForegroundColor Yellow
        Write-Host '      Please reboot and re-run this script.'     -ForegroundColor Yellow
        exit 0
    }

    Write-Host '      Client-ProjFS is not enabled. Enabling now...' -ForegroundColor Yellow
    Enable-WindowsOptionalFeature -Online -FeatureName $projFsFeature -NoRestart | Out-Null

    $projFsState = Get-FeatureState $projFsFeature

    if ($projFsState -eq 'EnablePending') {
        Write-Host ''
        Write-Host '  Client-ProjFS has been enabled.'                          -ForegroundColor Cyan
        Write-Host '  A REBOOT IS REQUIRED to extract the driver files.'        -ForegroundColor Yellow
        Write-Host '  After rebooting, re-run this script.'                     -ForegroundColor Yellow
        Write-Host '  The script will copy the files then disable Client-ProjFS.' -ForegroundColor Yellow
        exit 0
    }

    if ($projFsState -ne 'Enabled') {
        Write-Error ('Failed to enable Client-ProjFS. State: ' + $projFsState)
        exit 2
    }

    Write-Host '      Client-ProjFS enabled (no reboot needed).' -ForegroundColor Green
} else {
    Write-Host '      Client-ProjFS is already enabled.' -ForegroundColor Green
}

# -------------------------------------------------------
# 3. Validate the System32 files are real PEs.
#    If the MZ header check fails, the feature is technically
#    enabled but the reboot has not yet written the real files.
# -------------------------------------------------------
Write-Host '[3/5] Validating PE files in System32...'

foreach ($file in @($HostDriver, $HostDll)) {
    if (-not (Test-Path $file)) {
        Write-Host ('      NOT FOUND: ' + $file) -ForegroundColor Red
        Write-Host '      Client-ProjFS is enabled but files are missing.'  -ForegroundColor Red
        Write-Host '      A reboot may still be required. Please reboot and re-run.' -ForegroundColor Yellow
        exit 3
    }

    if (-not (Test-IsPE $file)) {
        Write-Host ('      NOT A VALID PE: ' + $file) -ForegroundColor Red
        Write-Host '      The file exists but is not a real executable.'    -ForegroundColor Red
        Write-Host '      A reboot is required to complete file extraction.' -ForegroundColor Yellow
        Write-Host '      Please reboot and re-run this script.'            -ForegroundColor Yellow
        exit 3
    }

    $size    = (Get-Item $file).Length
    $version = (Get-Item $file).VersionInfo.FileVersion
    Write-Host ('      OK  ' + (Split-Path $file -Leaf) + '  ' + $size + ' bytes  v' + $version) -ForegroundColor Green
}

# -------------------------------------------------------
# 4. Create staging directories and copy verified PEs
# -------------------------------------------------------
Write-Host '[4/5] Staging files...'

foreach ($dir in @($SandboxRead, $SandboxWrite)) {
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Write-Host ('      Created: ' + $dir)
    }
}

Copy-Item $HostDriver (Join-Path $SandboxRead 'PrjFlt.sys')         -Force
Copy-Item $HostDll    (Join-Path $SandboxRead 'ProjectedFSLib.dll') -Force

# Verify the staged copies are also valid PEs
foreach ($name in @('PrjFlt.sys', 'ProjectedFSLib.dll')) {
    $dest = Join-Path $SandboxRead $name
    if (-not (Test-IsPE $dest)) {
        Write-Error ('Staged file failed PE check: ' + $dest)
        exit 4
    }
    $size    = (Get-Item $dest).Length
    $version = (Get-Item $dest).VersionInfo.FileVersion
    Write-Host ('      Staged: ' + $name + '  ' + $size + ' bytes  v' + $version) -ForegroundColor Green
}

# -------------------------------------------------------
# Disable Client-ProjFS if this script was the one that
# enabled it. If it was already on before we started,
# leave it alone.
# -------------------------------------------------------
if (-not $projFsWasEnabled) {
    Write-Host '      Disabling Client-ProjFS (was not enabled before this run)...' -ForegroundColor Yellow
    Disable-WindowsOptionalFeature -Online -FeatureName $projFsFeature -NoRestart | Out-Null
    Write-Host '      Client-ProjFS disabled.' -ForegroundColor Green
} else {
    Write-Host '      Client-ProjFS left enabled (was already on).' -ForegroundColor Green
}

# -------------------------------------------------------
# 5. Write bootstrap script, WSB, and launch
# -------------------------------------------------------
Write-Host '[5/5] Writing scripts and launching sandbox...'

$bootstrapPath = Join-Path $SandboxRead 'sandbox-bootstrap.ps1'

$bootstrapContent = @'
#Requires -RunAsAdministrator

# Set execution policy before anything else
Set-ExecutionPolicy Bypass -Scope Process -Force

$ErrorActionPreference = 'Stop'

$LogFile = 'C:\Users\WDAGUtilityAccount\Desktop\Write\bootstrap.log'
$ReadDir = 'C:\Users\WDAGUtilityAccount\Desktop\Read'
$Sys32   = 'C:\Windows\System32'
$DrvsDir = 'C:\Windows\System32\drivers'

function Write-Log {
    param([string]$Msg, [string]$Color = 'White')
    $line = '[' + (Get-Date -Format 'HH:mm:ss') + '] ' + $Msg
    Write-Host $line -ForegroundColor $Color
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}

New-Item -ItemType File -Path $LogFile -Force | Out-Null

# Log sandbox build for diagnostics
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Log ('=== sandbox-bootstrap.ps1 started  build: ' + $os.CurrentBuild + '.' + $os.UBR + ' ===') 'Cyan'

# -------------------------------------------------------
# 1. Copy binaries
# -------------------------------------------------------
Write-Log 'Step 1: Copying driver and DLL...'

Copy-Item (Join-Path $ReadDir 'PrjFlt.sys')         (Join-Path $DrvsDir 'PrjFlt.sys')         -Force
Copy-Item (Join-Path $ReadDir 'ProjectedFSLib.dll') (Join-Path $Sys32   'ProjectedFSLib.dll') -Force

# Verify sizes match source
$srcSize  = (Get-Item (Join-Path $ReadDir  'PrjFlt.sys')).Length
$destSize = (Get-Item (Join-Path $DrvsDir  'PrjFlt.sys')).Length
Write-Log ('  PrjFlt.sys         source=' + $srcSize + '  dest=' + $destSize) 'Green'

if ($srcSize -ne $destSize) {
    Write-Log '  ERROR: Size mismatch after copy.' 'Red'
    exit 1
}

$srcVer  = (Get-Item (Join-Path $ReadDir 'PrjFlt.sys')).VersionInfo.FileVersion
$sandboxBuild = $os.CurrentBuild + '.' + $os.UBR
Write-Log ('  Driver version : ' + $srcVer) 'Cyan'
Write-Log ('  Sandbox build  : ' + $sandboxBuild) 'Cyan'

# -------------------------------------------------------
# 2. Register SCM service
# -------------------------------------------------------
Write-Log 'Step 2: Registering PrjFlt service...'

# Delete any stale entry from a previous run
& sc.exe delete PrjFlt 2>&1 | Out-Null

$scOut = & sc.exe create PrjFlt `
    type=        filesys `
    start=       demand `
    error=       normal `
    binPath=     'C:\Windows\System32\drivers\PrjFlt.sys' `
    group=       'FSFilter HSM' `
    depend=      FltMgr `
    DisplayName= 'Windows Projected File System Filter' 2>&1

if ($LASTEXITCODE -ne 0) {
    Write-Log ('  sc.exe create failed (exit ' + $LASTEXITCODE + '): ' + $scOut) 'Red'
    exit 2
}

$imgPath = (Get-ItemProperty `
    'HKLM:\SYSTEM\CurrentControlSet\Services\PrjFlt' `
    -Name 'ImagePath').ImagePath
Write-Log ('  ImagePath: ' + $imgPath) 'Green'

# -------------------------------------------------------
# 3. Write minifilter Instances registry keys
# -------------------------------------------------------
Write-Log 'Step 3: Writing Instances registry keys...'

$instName  = 'PrjFlt Instance'
$paramBase = 'HKLM:\SYSTEM\CurrentControlSet\Services\PrjFlt\Parameters'
$instBase  = $paramBase + '\Instances'
$instKey   = $instBase  + '\' + $instName

New-Item -Path $paramBase -Force | Out-Null
New-Item -Path $instBase  -Force | Out-Null
Set-ItemProperty -Path $instBase -Name 'DefaultInstance' -Value $instName -Type String
New-Item -Path $instKey   -Force | Out-Null
Set-ItemProperty -Path $instKey  -Name 'Altitude' -Value '189800' -Type String
Set-ItemProperty -Path $instKey  -Name 'Flags'    -Value 0        -Type DWord

Write-Log '  Altitude: 189800  Flags: 0' 'Green'

# -------------------------------------------------------
# 4. Load
# -------------------------------------------------------
Write-Log 'Step 4: Loading PrjFlt...'

$loadOut = & fltmc.exe load PrjFlt 2>&1
Write-Log ('  fltmc: ' + ($loadOut -join ' '))

if ($LASTEXITCODE -ne 0) {
    Write-Log ('  FAILED (exit ' + $LASTEXITCODE + ')') 'Red'

    # Capture event log for the failure
    Write-Log '  Last 5 System errors:' 'Yellow'
    Get-EventLog -LogName System -Newest 5 -EntryType Error -ErrorAction SilentlyContinue |
        ForEach-Object {
            Write-Log ('  [' + $_.EventID + '] ' + $_.Source + ': ' + $_.Message.Split([char]10)[0]) 'Yellow'
        }
    exit 3
}

Write-Log 'fltmc load succeeded.' 'Green'

# -------------------------------------------------------
# 5. Verify
# -------------------------------------------------------
Write-Log 'Step 5: Verifying filter stack...'

$attached = $false
for ($i = 0; $i -lt 40; $i++) {
    if ((& fltmc.exe filters 2>&1) -match 'PrjFlt') {
        $attached = $true
        break
    }
    Start-Sleep -Milliseconds 500
}

if (-not $attached) {
    Write-Log 'PrjFlt not in filter stack after load.' 'Red'
    exit 4
}

Write-Log '==========================================' 'Cyan'
Write-Log ' ProjFS is active.'                         'Cyan'
Write-Log ' DLL  : C:\Windows\System32\ProjectedFSLib.dll' 'Cyan'
Write-Log ' Write: C:\Users\WDAGUtilityAccount\Desktop\Write' 'Cyan'
Write-Log '==========================================' 'Cyan'
'@

Set-Content -Path $bootstrapPath -Value $bootstrapContent -Encoding UTF8
Write-Host ('      Bootstrap written: ' + $bootstrapPath)

# WSB
$wsbContent = @'
<Configuration>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>C:\Sandbox\Read</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Read</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>C:\Sandbox\Write</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Write</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\WDAGUtilityAccount\Desktop\Read\sandbox-bootstrap.ps1 >> C:\Users\WDAGUtilityAccount\Desktop\Write\bootstrap.log 2&gt;&amp;1"</Command>
  </LogonCommand>
</Configuration>
'@

Set-Content -Path $WsbPath -Value $wsbContent -Encoding UTF8
Write-Host ('      WSB written: ' + $WsbPath)

Start-Process -FilePath 'WindowsSandbox.exe' -ArgumentList ('"' + $WsbPath + '"')

Write-Host ''
Write-Host '==========================================' -ForegroundColor Cyan
Write-Host ' Done. Sandbox is starting.'               -ForegroundColor Cyan
Write-Host ' Check C:\Sandbox\Write\bootstrap.log'    -ForegroundColor Cyan
Write-Host '==========================================' -ForegroundColor Cyan