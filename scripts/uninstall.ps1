$ErrorActionPreference = "SilentlyContinue"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: Please run uninstall.ps1 in PowerShell as Administrator." -ForegroundColor Red
    exit 1
}

$guid = "{E4A8F1C2-7B39-4D5A-9C1E-8F2B6A4D3E10}"
Stop-Process -Name "NfcLocker" -Force

Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "NfcLocker" -Force
Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$guid" -Recurse -Force
Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$guid" -Recurse -Force

$dll = "C:\Windows\System32\NfcLogonProvider.dll"
if (Test-Path $dll) {
    try { Remove-Item $dll -Force -ErrorAction Stop }
    catch {
        Move-Item $dll "$dll.old.delete" -Force
        Write-Host "DLL is currently held by LogonUI; it was renamed and can be deleted after reboot." -ForegroundColor Yellow
    }
}

$ans = Read-Host "Also delete C:\ProgramData\NfcLogin (enrolled UIDs & encrypted credentials)? (y/N)"
if ($ans -match '^[yY]') {
    Remove-Item "C:\ProgramData\NfcLogin" -Recurse -Force
    Write-Host "Removed C:\ProgramData\NfcLogin." -ForegroundColor Green
}

Write-Host "WinNfcLogin has been uninstalled." -ForegroundColor Green
