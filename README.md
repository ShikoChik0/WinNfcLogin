# WinNfcLogin

Tap an NFC card to **lock** and **sign in** to Windows 10/11 (local or Microsoft accounts) using a built-in laptop NFC reader (e.g., HP EliteBook / NXP NPC300 `Microsoft IFD 0`) or PC/SC contactless USB reader.

## Features
- **Tap-to-Unlock (`NfcLogonProvider.dll`):** Custom Windows Credential Provider V2 with a 60 FPS transparent vector overlay that tracks the lock screen layout dynamically via UI Automation.
- **Tap-to-Lock (`NfcLocker.exe`):** Lightweight system tray background monitor with anti-re-lock cooldown and automatic sleep/resume recovery.
- **Encrypted Storage (`NfcSetup.exe`):** Credentials are protected locally using Windows DPAPI (`LocalMachine`) with strict NTFS ACLs (`SYSTEM` & `Administrators` only).
- **Zero-Recompile Card Management (`NfcEnroll.exe`):** Add or remove static-UID NFC cards (MIFARE Classic 1K, NTAG, e-money with static UID) anytime.

## Requirements
- Windows 10/11 (64-bit) with a PC/SC-compatible NFC reader (verify via `certutil -scinfo` with a card tapped).
- An NFC card with a **static UID** (cards/phones using random UIDs will not work).
- **Important for Microsoft Accounts:** Go to **Settings > Accounts > Sign-in options > Additional settings** and turn **OFF** *"For improved security, only allow Windows Hello sign-in for Microsoft accounts on this device"*.

## Safety Precautions (Read Before Installing)
> Because Credential Providers run inside `LogonUI.exe`, always prepare a fallback before installing:
1. Create a **System Restore Point**.
2. Verify that you can sign in with your **account password** (not PIN) via `Win + L > Sign-in options > Password`.
3. Keep at least one backup local Administrator account.

## Quick Install (Prebuilt Release)
1. Download `WinNfcLogin-x64.zip` from the **Releases** page and extract it.
2. Open **PowerShell as Administrator** inside the extracted folder.
3. Run:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1
```
4. Follow the prompts to enter your Windows/Microsoft account password and tap your NFC card(s).

## Build From Source
Requires **Visual Studio 2022+ (or Build Tools)** with the **Desktop development with C++** workload:
```powershell
.\scripts\build.ps1
.\scripts\install.ps1
```

## Customization (`C:\ProgramData\NfcLogin\ui.ini`)
Adjust `YOffsetPx`, `ScalePercent`, or `LogoBgHex` without recompiling the DLL. Changes take effect on the next `Win + L`.

## Security Notice
Standard MIFARE Classic / UID-based NFC cards can be cloned by specialized hardware. Use this tool for personal convenience on trusted devices, and keep your BitLocker recovery key and backup login methods enabled.

## Uninstall
Run `.\uninstall.ps1` in PowerShell as Administrator (or double-click `C:\ProgramData\NfcLogin\uninstall_logon.bat` as Administrator in an emergency).
