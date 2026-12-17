<div align="center">

# WinNfcLogin

**Tap any static-UID NFC card to lock and unlock Windows 10/11 — free, open-source, and native-looking.**

[![Build and Release](https://github.com/ShikoChik0/WinNfcLogin/actions/workflows/build.yml/badge.svg)](https://github.com/ShikoChik0/WinNfcLogin/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/ShikoChik0/WinNfcLogin?label=release&color=0078D4)](https://github.com/ShikoChik0/WinNfcLogin/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/ShikoChik0/WinNfcLogin/total?color=2EA043)](https://github.com/ShikoChik0/WinNfcLogin/releases)
[![Platform](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D4?logo=windows11&logoColor=white)](#requirements)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

*Built for laptops with internal PC/SC NFC readers (e.g., HP EliteBook / NXP NPC300 `Microsoft IFD 0`) and external USB PC/SC contactless readers.*

<br/>

<!-- Uncomment after adding your demo GIF/image to assets/demo.gif -->
<!-- <img src="assets/demo.gif" alt="WinNfcLogin Lock Screen Demo" width="680"/> -->

</div>

---

## Why WinNfcLogin?

Most Windows NFC login tools are either paid/trial-only or require enterprise Active Directory + PIV smart cards. **WinNfcLogin** gives personal Windows 10/11 users (both **Local** and **Microsoft Accounts**) a seamless, zero-cost tap-to-lock and tap-to-sign-in experience without breaking Windows Hello (PIN, Face, or Fingerprint).

## Key Features

- **60 FPS Native-Style Lock Screen Overlay** — Transparent per-pixel vector animation (card tap glide, pulsing contactless waves, checkmark on unlock, red shake on unknown card) with no black box artifacts.
- **Dynamic Layout Auto-Tracking** — Uses Windows UI Automation (`IUIAutomation`) to smoothly track the lock screen layout whether *Sign-in options* is collapsed or expanded.
- **Tap-to-Lock Tray Daemon (`NfcLocker.exe`)** — Lightweight background monitor with edge-triggered detection, 5-second anti-re-lock cooldown, automatic pause while locked, and seamless Sleep/Hibernate recovery.
- **Zero Runtime Dependencies** — `NfcLogonProvider.dll` is statically linked (`/MT`) pure C++ Win32 COM Credential Provider V2.
- **Encrypted Credential Storage (`NfcSetup.exe`)** — Protects your account password locally via Windows DPAPI (`LocalMachine`) with strict NTFS ACLs (`SYSTEM` & `Administrators` only).
- **Zero-Recompile Card & UI Management** — Tap new cards anytime with `NfcEnroll.exe` and fine-tune overlay position/scale via `ui.ini`.

---

## Architecture

| Component | Language | Role |
| :--- | :--- | :--- |
| `NfcLogonProvider.dll` | C++ (Win32 COM) | Windows Credential Provider V2 loaded by `LogonUI.exe` for tap-to-unlock & 60 FPS overlay |
| `NfcLocker.exe` | C# (.NET 4) | System tray background daemon for tap-to-lock when unlocked |
| `NfcSetup.exe` | C# (.NET 4) | Captures your User SID and encrypts account credentials via DPAPI |
| `NfcEnroll.exe` | C# (.NET 4) | Interactive tap-to-enroll tool to add static-UID NFC cards to `uids.txt` |

---

## Card & Hardware Compatibility

| Type | Supported? | Notes |
| :--- | :---: | :--- |
| **MIFARE Classic 1K / 4K** (13.56 MHz, ISO 14443A) | Yes | Static factory UID required |
| **NTAG213 / 215 / 216** | Yes | Static factory UID |
| **E-Money / Transit Cards** (e.g., Flazz, e-Money) | Yes* | Only cards with a **static UID**; read-only UID query (`FF CA 00 00 00`), never writes to card |
| **Smartphones / Bank EMV Contactless Cards** | No | Most use randomized UIDs on every tap |
| **SLE4442 / Contact Memory Cards** | No | Not contactless NFC and not PC/SC cryptographic smart cards |

### Verify Your NFC Reader First
Before installing, tap any NFC card on your laptop and run in Command Prompt:
```cmd
certutil -scinfo
```
If it lists a reader (e.g., `Microsoft IFD 0`) with `SCARD_STATE_PRESENT` and an ATR code, your hardware is compatible *(the `0x2 ERROR_FILE_NOT_FOUND` message at the bottom is normal for non-PIV cards)*.

---

## Requirements & Safety Checklist

- **OS:** Windows 10 or Windows 11 (64-bit)
- **Microsoft Account Users:** Go to **Settings -> Accounts -> Sign-in options -> Additional settings** and turn **OFF** *"For improved security, only allow Windows Hello sign-in for Microsoft accounts on this device"*.

> [!WARNING]
> **Read Before Installing:** Credential Providers run directly inside `LogonUI.exe`. Always prepare a fallback first:
> 1. Create a **System Restore Point**.
> 2. Verify you can sign in using your **Account Password** (not PIN) via `Win + L -> Sign-in options -> Password`.
> 3. Keep at least one backup local Administrator account.

---

## Installation

### Option 1: Prebuilt Release (Recommended)
1. Download `WinNfcLogin-x64.zip` from [**Releases**](https://github.com/ShikoChik0/WinNfcLogin/releases/latest) and extract it.
2. Open **PowerShell as Administrator** inside the extracted folder.
3. Run the installer:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install.ps1
```
4. Enter your Windows/Microsoft account **password** (not PIN) when prompted, then tap your NFC card(s) to enroll.

### Option 2: Build From Source
Requires **Visual Studio 2022+** (or **Build Tools for Visual Studio**) with the **Desktop development with C++** workload:
```powershell
git clone https://github.com/ShikoChik0/WinNfcLogin.git
cd WinNfcLogin
.\scripts\build.ps1
.\scripts\install.ps1
```

---

## Managing Cards & Customization

<details>
<summary><strong>Add or remove NFC cards (no recompile needed)</strong></summary>

- **Add cards:** Run `C:\ProgramData\NfcLogin\NfcEnroll.exe` as Administrator and tap your card(s).
- **Remove cards:** Open Notepad as Administrator, edit `C:\ProgramData\NfcLogin\uids.txt`, delete the unwanted UID line, and save.
- **Quick UID peek:** Tap any card while unlocked, right-click the **NfcLocker** shield icon in the System Tray, and click **Last UID** to copy it.

</details>

<details>
<summary><strong>Adjust overlay position, scale, or tile icon background (ui.ini)</strong></summary>

Edit `C:\ProgramData\NfcLogin\ui.ini` as Administrator (takes effect immediately on the next `Win + L`):
```ini
[Overlay]
YPercent=51
YOffsetPx=0
ScalePercent=100
LogoBgHex=2E2E32
```

</details>

<details>
<summary><strong>Troubleshooting</strong></summary>

- **Card doesn't unlock on lock screen:** Inspect `C:\ProgramData\NfcLogin\logon.log` for exact diagnostics.
- **Changed your Microsoft account password?** Re-run `C:\ProgramData\NfcLogin\NfcSetup.exe` as Administrator.
- **NFC stops responding after Sleep:** Open *Device Manager*, check your NFC/USB controller's **Power Management** tab, and uncheck *"Allow the computer to turn off this device to save power"*.
- **Emergency disable:** Run `C:\ProgramData\NfcLogin\uninstall_logon.bat` as Administrator (or from Safe Mode).

</details>

---

## Security Notice

UID-based NFC cards (such as MIFARE Classic 1K) can be cloned with specialized hardware. **WinNfcLogin** is designed for personal convenience on trusted devices—keep your primary Windows Hello / Password login enabled, avoid leaving enrolled cards unattended, and back up your BitLocker recovery key if drive encryption is active.

## Uninstall

Run `.\uninstall.ps1` in PowerShell as Administrator to cleanly unregister the Credential Provider, remove `NfcLocker` autostart, and optionally delete `C:\ProgramData\NfcLogin`.

---

## 🤝 Feedback, Bug Reports & Contributions

Found an edge case, reader compatibility quirk, or have an idea for a new lock screen animation?

- 🐛 [Report a Bug](https://github.com/shikochik0/WinNfcLogin/issues/new?template=bug_report.md)
- 💡 [Feature Requests & Discussions](https://github.com/shikochik0/WinNfcLogin/issues)
- 🌍 **Contributions Welcome:** Pull requests are warmly appreciated — including NFC reader fixes, new overlay animations inside `src/NfcLogonProvider.cpp`, or installer improvements.

---

## 🛠️ Tech Stack, Developer & Support

- **Built With:** C++ (Win32 COM) · C# (.NET 4) · WinSCard (PC/SC) · UI Automation · Windows DPAPI · PowerShell
- **Developer:** [nekos dev](https://nekos.my.id) — built by [Shiko](https://github.com/shikochik0)
- **Support the Project:** If WinNfcLogin makes unlocking your laptop effortless, consider giving the repo a ⭐ on GitHub or buying me a coffee!

[![Buy Me A Coffee](https://img.shields.io/badge/BUY%20ME%20A%20COFFEE-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/shikochikom)

## 📄 License

Released under the **MIT License**. See [`LICENSE`](LICENSE) for details.
