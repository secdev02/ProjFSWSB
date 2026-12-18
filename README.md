# ProjFS Windows Sandbox Setup

`Start-ProjFSSandbox.ps1` builds and launches a Windows Sandbox that has the
Windows Projected File System (ProjFS) driver and library installed and loaded.
It is the test bed for ProjFS providers such as DigitalDecoys, where you want a
disposable machine in which a minifilter driver can be loaded and thrown away.

It replaces four earlier files:

| Earlier file                    | What it became                                              |
|---------------------------------|-------------------------------------------------------------|
| `SandBox-ProjFS-v1.0.2.ps1`     | The host side of the script (phases 1 to 6)                 |
| `Staging_Working_Surface.ps1`   | Steps 1 to 5 of the generated `sandbox-bootstrap.ps1`       |
| `TestingSandbox.wsb`            | Generated `projfs.wsb`                                      |
| `Setup-DigitalDecoys-v1.0.5.ps1`| Not merged. Optionally copied into the sandbox, see below   |

## The problem it solves

Windows Sandbox boots a clean copy of the host's Windows build. That copy does
not have the `Client-ProjFS` optional feature, so two files are missing:

- `C:\Windows\System32\drivers\PrjFlt.sys` (the minifilter driver)
- `C:\Windows\System32\ProjectedFSLib.dll` (the user mode API)

Without them a ProjFS provider cannot run inside the sandbox. The script gets
real copies of both files from the host, hands them to the sandbox through a
read-only folder, and the sandbox installs and loads them at logon.

## Requirements

- Windows 10 or 11 Pro, Enterprise or Education, build 18305 or later
- Hardware virtualization enabled in firmware
- An elevated, 64-bit PowerShell (Windows PowerShell 5.1 or PowerShell 7)
- Only one Windows Sandbox can run at a time

## Quick start

```powershell
# From an elevated PowerShell
.\Start-ProjFSSandbox.ps1
```

If the script exits with code **3010** it needs a reboot. Reboot, then run the
same command again. It may ask for a reboot twice on a fresh machine, once for
Windows Sandbox and once for Client-ProjFS.

When it finishes the sandbox opens. Check the result on the host:

```powershell
Get-Content C:\Sandbox\Write\bootstrap.status    # SUCCESS or FAILED <code>: <reason>
Get-Content C:\Sandbox\Write\bootstrap.log
```

Inside the sandbox you can confirm with `fltmc filters`; `PrjFlt` should be
listed.

## How it works

```
 HOST                                              SANDBOX
 ----                                              -------
 1 Preflight checks
 2 Enable Windows Sandbox   --(reboot?)--+
 3 Enable Client-ProjFS     --(reboot?)--+--> re-run the script
 4 Validate System32 files are real PEs
 5 Copy to C:\Sandbox\Read, verify SHA-256
   Disable Client-ProjFS again (if we enabled it)
 6 Write sandbox-bootstrap.ps1 + projfs.wsb
   Start WindowsSandbox.exe
        |
        |  C:\Sandbox\Read   (read-only)  ---->  Desktop\Read
        |  C:\Sandbox\Write  (read-write) <--->  Desktop\Write
        v
                                               LogonCommand runs sandbox-bootstrap.ps1
                                                 1 Copy .sys and .dll into System32, check hashes
                                                 2 sc.exe create PrjFlt (filesys, demand, FSFilter HSM)
                                                 3 Write Parameters\Instances (altitude 189800)
                                                 4 fltmc load PrjFlt
                                                 5 Poll fltmc filters until PrjFlt appears
                                                 6 Confirm ProjectedFSLib.dll loads
                                                 Write bootstrap.status
```

### Host phases

1. **Preflight.** Confirms 64-bit PowerShell (a 32-bit shell would see a
   redirected System32), a supported build, a non-Home edition, no sandbox
   already running, and that any `-IncludeFile` paths exist.
2. **Windows Sandbox feature.** Enables `Containers-DisposableClientVM` if
   needed. A reboot is required after enabling it.
3. **Client-ProjFS feature.** The real driver files only exist in System32
   while this feature is enabled, so it is enabled temporarily. If the script
   was the one to enable it, it writes a marker file
   (`C:\Sandbox\.projfs-enabled-by-script`) so that a re-run after the required
   reboot still knows to turn it off at the end. If the feature was already on
   before you started, it is never touched.
4. **Validate.** Both files must exist in System32 and start with the `MZ`
   header. A placeholder or stub fails here with instructions.
5. **Stage.** Files are copied to `C:\Sandbox\Read` and compared by SHA-256
   against the originals. Then Client-ProjFS is disabled again if the script
   enabled it (unless `-KeepProjFS`).
6. **Generate and launch.** Writes `sandbox-bootstrap.ps1` into `Read`, writes
   `projfs.wsb`, clears old logs, and starts `WindowsSandbox.exe`.

### Sandbox bootstrap

The `.wsb` file maps two folders and runs the bootstrap at logon:

| Host folder        | Sandbox path                                   | Access     | Purpose                    |
|--------------------|------------------------------------------------|------------|----------------------------|
| `C:\Sandbox\Read`  | `C:\Users\WDAGUtilityAccount\Desktop\Read`     | read-only  | Binaries, bootstrap script |
| `C:\Sandbox\Write` | `C:\Users\WDAGUtilityAccount\Desktop\Write`    | read-write | Logs and results           |

Registering the service by hand is necessary because the sandbox has no
Client-ProjFS feature to do it. The registration mirrors a normal install: a
`filesys` kernel service in the `FSFilter HSM` group that depends on `FltMgr`,
with a default minifilter instance at altitude `189800`. The image path uses the
full DOS path `C:\Windows\System32\drivers\PrjFlt.sys`, not `\SystemRoot`.

## Parameters

| Parameter      | Default       | Description                                                                 |
|----------------|---------------|-----------------------------------------------------------------------------|
| `-SandboxRoot` | `C:\Sandbox`  | Host working folder (`Read\`, `Write\`, `projfs.wsb`)                       |
| `-Networking`  | `Default`     | `Default` (network on) or `Disable`                                         |
| `-MemoryInMB`  | `0`           | Sandbox memory. `0` keeps the Windows Sandbox default                       |
| `-IncludeFile` | none          | Extra files copied into `Read` so they appear in the sandbox                |
| `-KeepProjFS`  | off           | Leave Client-ProjFS enabled on the host even if the script enabled it       |
| `-NoLaunch`    | off           | Stage and generate everything but do not start the sandbox                  |

`Default` networking is the documented value and is what the earlier
`<Networking>Enable</Networking>` files were meant to give you.

Examples:

```powershell
# Test DigitalDecoys with no network access
.\Start-ProjFSSandbox.ps1 -IncludeFile .\Setup-DigitalDecoys.ps1 -Networking Disable

# Prepare only, launch later
.\Start-ProjFSSandbox.ps1 -NoLaunch
WindowsSandbox.exe C:\Sandbox\projfs.wsb
```

## Exit codes

| Code | Meaning                                                                 |
|------|-------------------------------------------------------------------------|
| 0    | Success                                                                 |
| 1    | Preflight or feature problem, sandbox already running, bad file path    |
| 2    | Enabling a Windows feature failed                                       |
| 3    | A required file is missing or is not a real PE                          |
| 4    | A staged copy failed verification                                       |
| 3010 | Reboot required. Reboot and run the script again                        |

The sandbox bootstrap writes its own result to `Write\bootstrap.status`:
`0` success, `1` copy or hash failure, `2` service registration failed,
`3` `fltmc load` failed, `4` filter not in the stack, `5` not elevated,
`99` unexpected error.

## Using it with DigitalDecoys

Pass the installer in with `-IncludeFile`. Inside the sandbox it appears at
`C:\Users\WDAGUtilityAccount\Desktop\Read\`. Copy it to a writable location and
run it from an elevated PowerShell.

Note that `Setup-DigitalDecoys.ps1` calls `Enable-WindowsOptionalFeature` for
`Client-ProjFS` in its `Install-ProjFS` step. The sandbox does not ship that
feature, so that step may fail or do nothing. Because the driver and DLL are
already loaded by the bootstrap, you may need to skip or comment out that call
for the sandbox run. This combination has not been tested here.

## Rules this script enforces

- **Never WinSxS.** Binaries come only from `System32` and `System32\drivers`.
  Files in WinSxS can be hard link or manifest stubs rather than usable PEs.
- **Build matched, per machine.** The sandbox always runs the host's build, so
  the staged files must come from the same host. Do not copy `C:\Sandbox\Read`
  to another machine, and re-run the script after the host takes a Windows
  update that changes the build.
- **Real PE check.** The `MZ` header test catches placeholders before they reach
  the sandbox.

## Troubleshooting

| Symptom                                           | Likely cause and fix                                                                 |
|---------------------------------------------------|---------------------------------------------------------------------------------------|
| Exit 3010                                         | Reboot, then re-run                                                                  |
| Exit 3, "not a valid PE" after a reboot           | Run `sfc /scannow` or `DISM /Online /Cleanup-Image /RestoreHealth`, then re-run      |
| "Feature not found"                               | Home edition, old build, or virtualization disabled in firmware                      |
| Sandbox does not open                             | Another sandbox is running, or the system really needs a reboot                      |
| `bootstrap.status` missing                        | Sandbox has not finished logon yet, or check `bootstrap.console.log` for shell errors |
| `FAILED 3: fltmc load failed`                     | Read the event log lines in `bootstrap.log`. Usually a build mismatch: re-run the script on this host |
| `FAILED 2`                                        | A stale or protected `PrjFlt` service. Close the sandbox and start a fresh one       |

## Security notes

- `Write` is mapped read-write to the host. Anything running in the sandbox can
  write there, so treat its contents as untrusted and do not execute them on
  the host.
- `Read` is read-only, so the sandbox cannot alter the staged driver.
- Use `-Networking Disable` when testing anything you do not want reaching a
  network.
- The sandbox is thrown away when closed. The loaded driver and service
  registration do not persist; the next launch runs the bootstrap again.

## Cleaning up

Close the sandbox, then delete `C:\Sandbox` if you no longer need it. If a run
was interrupted after Client-ProjFS was enabled by the script and you want it
off:

```powershell
Disable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart
Remove-Item C:\Sandbox\.projfs-enabled-by-script -ErrorAction SilentlyContinue
```

## Changes from the original scripts

- One file instead of four, with the bootstrap and `.wsb` generated for you.
- Fixes a bug where, after the reboot Client-ProjFS needs, the script thought
  the feature had always been on and never disabled it. A marker file now
  records ownership across the reboot.
- A generic pending-reboot flag no longer blocks the run. Only a feature stuck
  in `EnablePending` or `DisablePending` does.
- The shell redirect and the script write to separate log files, avoiding two
  writers on one file.
- Native commands run through a wrapper so PowerShell 5.1 does not turn their
  stderr into a terminating error.
- SHA-256 verification for both files on both sides, not just a size check for
  the driver.
- A `bootstrap.status` file so you can see the outcome without opening the log.
- New `-Networking`, `-MemoryInMB`, `-IncludeFile`, `-KeepProjFS`, `-NoLaunch`.
