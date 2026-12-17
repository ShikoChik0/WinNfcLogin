$ErrorActionPreference = "Stop"

$root    = Split-Path -Parent $PSScriptRoot
$srcDir  = Join-Path $root "src"
$distDir = Join-Path $root "dist"
$tmpDir  = Join-Path $root "build_tmp"

New-Item -ItemType Directory -Path $distDir -Force | Out-Null
New-Item -ItemType Directory -Path $tmpDir  -Force | Out-Null

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "Visual Studio / Build Tools not found. Install 'Desktop development with C++' first."
}

$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) {
    throw "MSVC x64 C++ build tools not found. Install the 'Desktop development with C++' workload."
}
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"

Write-Host "[1/4] Building NfcLogonProvider.dll (x64)..." -ForegroundColor Cyan
$clCmd = "`"$vcvars`" && cd /d `"$tmpDir`" && cl /nologo /LD /O2 /EHsc /MT `"$srcDir\NfcLogonProvider.cpp`" `"$srcDir\NfcLogonProvider.def`" /Fe:`"$distDir\NfcLogonProvider.dll`" winscard.lib crypt32.lib credui.lib secur32.lib ole32.lib oleaut32.lib shlwapi.lib advapi32.lib user32.lib gdi32.lib uuid.lib"
cmd.exe /c $clCmd
if ($LASTEXITCODE -ne 0 -or -not (Test-Path "$distDir\NfcLogonProvider.dll")) {
    throw "C++ compilation failed."
}

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { throw ".NET Framework 4 csc.exe not found." }

Write-Host "[2/4] Building NfcLocker.exe..." -ForegroundColor Cyan
& $csc /nologo /target:winexe /optimize+ /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /out:"$distDir\NfcLocker.exe" "$srcDir\NfcLocker.cs"
if ($LASTEXITCODE -ne 0) { throw "NfcLocker.cs compilation failed." }

Write-Host "[3/4] Building NfcSetup.exe..." -ForegroundColor Cyan
& $csc /nologo /optimize+ /reference:System.Security.dll /out:"$distDir\NfcSetup.exe" "$srcDir\NfcSetup.cs"
if ($LASTEXITCODE -ne 0) { throw "NfcSetup.cs compilation failed." }

Write-Host "[4/4] Building NfcEnroll.exe..." -ForegroundColor Cyan
& $csc /nologo /optimize+ /out:"$distDir\NfcEnroll.exe" "$srcDir\NfcEnroll.cs"
if ($LASTEXITCODE -ne 0) { throw "NfcEnroll.cs compilation failed." }

Copy-Item "$root\scripts\install.ps1"    "$distDir\install.ps1" -Force
Copy-Item "$root\scripts\uninstall.ps1"  "$distDir\uninstall.ps1" -Force
Copy-Item "$root\config\ui.ini.example"  "$distDir\ui.ini.example" -Force
Copy-Item "$root\config\uids.txt.example" "$distDir\uids.txt.example" -Force
Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "`nBuild complete! Output in: $distDir" -ForegroundColor Green
