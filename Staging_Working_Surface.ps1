# 1. Copy binaries
Copy-Item C:\Users\WDAGUtilityAccount\Desktop\Read\PrjFlt.sys         C:\Windows\System32\drivers\PrjFlt.sys -Force
Copy-Item C:\Users\WDAGUtilityAccount\Desktop\Read\ProjectedFSLib.dll C:\Windows\System32\ProjectedFSLib.dll -Force

# 2. Create service with full DOS path (not \SystemRoot)
sc.exe create PrjFlt type= filesys start= demand error= normal binPath= "C:\Windows\System32\drivers\PrjFlt.sys" group= "FSFilter HSM" depend= FltMgr DisplayName= "Windows Projected File System Filter"

# 3. Write Parameters\Instances registry keys
$instName  = 'PrjFlt Instance'
$paramBase = 'HKLM:\SYSTEM\CurrentControlSet\Services\PrjFlt\Parameters'
$instBase  = $paramBase + '\Instances'
$instKey   = $instBase  + '\' + $instName
New-Item -Path $paramBase -Force | Out-Null
New-Item -Path $instBase  -Force | Out-Null
Set-ItemProperty -Path $instBase -Name 'DefaultInstance' -Value $instName -Type String
New-Item -Path $instKey -Force | Out-Null
Set-ItemProperty -Path $instKey -Name 'Altitude' -Value '189800' -Type String
Set-ItemProperty -Path $instKey -Name 'Flags'    -Value 0        -Type DWord

# 4. Verify everything looks right before loading
sc.exe qc PrjFlt
reg query "HKLM\SYSTEM\CurrentControlSet\Services\PrjFlt\Parameters\Instances\PrjFlt Instance"

# 5. Load
fltmc.exe load PrjFlt

# 6. Confirm
fltmc.exe filters