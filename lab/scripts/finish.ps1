$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Remove automatic logon and unattend XML copies containing the Administrator password.
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AutoAdminLogon '0'
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' DefaultPassword -ErrorAction SilentlyContinue
Get-ChildItem C:\Windows\Panther -Filter unattend*.xml -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force
"finish=ok"
