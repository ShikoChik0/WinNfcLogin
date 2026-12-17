$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR: Please run install.ps1 in PowerShell as Administrator." -ForegroundColor Red
    exit 1
}

$binDir = $PSScriptRoot
if (-not (Test-Path "$binDir\NfcLogonProvider.dll")) {
    $parentDist = Join-Path (Split-Path -Parent $PSScriptRoot) "dist"
    if (Test-Path "$parentDist\NfcLogonProvider.dll") {
        $binDir = $parentDist
    } elseif (Test-Path "$PSScriptRoot\build.ps1") {
        Write-Host "Prebuilt binaries not found. Building from source..." -ForegroundColor Yellow
        & "$PSScriptRoot\build.ps1"
        $binDir = $parentDist
    } else {
        throw "NfcLogonProvider.dll not found. Download a Release ZIP or run scripts\build.ps1 first."
    }
}

$targetDir = "C:\ProgramData\NfcLogin"
$dllDst    = "C:\Windows\System32\NfcLogonProvider.dll"
New-Item -ItemType Directory -Path $targetDir -Force | Out-Null

Write-Host "[1/6] Enabling Windows Smart Card service (SCardSvr)..." -ForegroundColor Cyan
sc.exe config SCardSvr start= auto | Out-Null
Start-Service SCardSvr -ErrorAction SilentlyContinue

Write-Host "[2/6] Installing binaries..." -ForegroundColor Cyan
Stop-Process -Name "NfcLocker" -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

Copy-Item "$binDir\NfcLocker.exe" "$targetDir\NfcLocker.exe" -Force
Copy-Item "$binDir\NfcSetup.exe"  "$targetDir\NfcSetup.exe"  -Force
Copy-Item "$binDir\NfcEnroll.exe" "$targetDir\NfcEnroll.exe" -Force

if (-not (Test-Path "$targetDir\ui.ini") -and (Test-Path "$binDir\ui.ini.example")) {
    Copy-Item "$binDir\ui.ini.example" "$targetDir\ui.ini"
}
if (-not (Test-Path "$targetDir\uids.txt")) {
    if (Test-Path "$binDir\uids.txt.example") {
        Copy-Item "$binDir\uids.txt.example" "$targetDir\uids.txt"
    } else {
        "# One UID per line" | Set-Content "$targetDir\uids.txt" -Encoding ASCII
    }
}

try {
    Copy-Item "$binDir\NfcLogonProvider.dll" $dllDst -Force
} catch {
    $oldDll = "$dllDst.old.$(Get-Date -Format 'HHmmss')"
    Move-Item $dllDst $oldDll -Force
    Copy-Item "$binDir\NfcLogonProvider.dll" $dllDst -Force
}

Write-Host "[3/6] Registering Credential Provider & emergency uninstall script..." -ForegroundColor Cyan
$guid     = "{E4A8F1C2-7B39-4D5A-9C1E-8F2B6A4D3E10}"
$cpKey    = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$guid"
$clsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$guid"

New-Item -Path $cpKey -Force | Out-Null
Set-ItemProperty -Path $cpKey -Name "(Default)" -Value "NfcLogonProvider"
New-Item -Path "$clsidKey\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path $clsidKey -Name "(Default)" -Value "NfcLogonProvider"
Set-ItemProperty -Path "$clsidKey\InprocServer32" -Name "(Default)" -Value $dllDst
Set-ItemProperty -Path "$clsidKey\InprocServer32" -Name "ThreadingModel" -Value "Apartment"

$batLines = @(
    '@echo off',
    "reg delete `"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$guid`" /f",
    "reg delete `"HKLM\SOFTWARE\Classes\CLSID\$guid`" /f",
    'echo NfcLogonProvider disabled from Windows sign-in screen.',
    'pause'
)
$batLines | Set-Content -Path "$targetDir\uninstall_logon.bat" -Encoding ASCII

Write-Host "[4/6] Configuring account credentials (NfcSetup.exe)..." -ForegroundColor Cyan
& "$targetDir\NfcSetup.exe"

Write-Host "[5/6] Enrolling NFC card(s) (NfcEnroll.exe)..." -ForegroundColor Cyan
& "$targetDir\NfcEnroll.exe"

Write-Host "[6/6] Locking file permissions & enabling NfcLocker autostart..." -ForegroundColor Cyan
icacls "$targetDir\uids.txt" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-11:R" | Out-Null
icacls "$targetDir\ui.ini"   /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-11:R" | Out-Null

Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "NfcLocker" -Value "`"$targetDir\NfcLocker.exe`""
Start-Process "$targetDir\NfcLocker.exe"

Write-Host "`nInstallation complete! Press Win + L to test NFC sign-in." -ForegroundColor Green
Write-Host "Tip: For Microsoft accounts, make sure 'Only allow Windows Hello sign-in' is OFF in Settings > Accounts > Sign-in options." -ForegroundColor Yellow
