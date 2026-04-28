# PortGuard (English)

[中文说明](./README.zh-CN.md)

PortGuard is a lightweight Windows 10/11 port and process-network control utility built with Python + PySide6, focused on **single-file deployment, admin-controlled operations, and safe rollback**.

## Key Features

- Port management: live TCP/UDP list with local address/port, PID, process name/path, state, filtering and sorting
- Port release: free occupied ports by selected row or typed port number
- Critical-process safeguard: warns before dangerous kill actions
- High-risk port protection: one-click block/restore for common risky ports
- Custom firewall rules: block/allow by ports, protocol, and direction
- Local risk scan: identifies externally exposed listening ports with risk hints
- Process network control: one-click network block without killing the process
- Process blocklist: persistent blocklist applied on startup
- Network repair & hardening: sharing toggle, network stack reset, anti-scan profile
- Utilities: host network info, full rollback, operation log export
- UI language switch: Chinese/English mode with persisted preference

## Stack and Design Constraints

- Python 3.10+
- GUI: PySide6
- Native networking table APIs: `iphlpapi.dll`
- Process operations: Win32 `kernel32` APIs
- Firewall/system control: built-in `netsh`, `sc`, `ipconfig`
- No third-party firewall SDK, no background service, portable usage

## Files and Runtime Data

- Main script: `portguard.py`
- Blocklist data: `portguard_blacklist.json`
- Locale config: `portguard_locale.json`
- Exported logs: `portguard_log_*.txt`

These files are saved next to the script/executable.

## Privilege Requirement

PortGuard must run as Administrator because it:

- creates/removes Windows Firewall rules
- may terminate port-owning processes
- resets Winsock/TCP-IP stack
- starts/stops system services (e.g., LanmanServer)

The app checks privileges at launch and requests UAC elevation when needed.

## Quick Start (Run from Source)

```powershell
pip install PySide6
python portguard.py
```

## Build Single-File EXE

```powershell
pip install pyinstaller
pyinstaller --onefile --noconsole --uac-admin --name PortGuard ^
  --hidden-import PySide6.QtCore ^
  --hidden-import PySide6.QtGui ^
  --hidden-import PySide6.QtWidgets ^
  portguard.py
```

Output binary: `dist/PortGuard.exe`

## Safety and Rollback

- Risky actions are guarded with confirmation dialogs
- Tool-created firewall rules are prefixed with `PortGuard_`
- “Restore All” removes tool rules and reverts modified service/network settings
- On exit, users can choose to keep or clean PortGuard rules

## Recommended Usage

- Start with **Ports** and **Processes & Network** tabs
- Export logs before/after major operations for auditability
- Prefer firewall blocking over terminating critical processes

## Disclaimer

Use this tool only on systems you are authorized to manage.  
Operational impact caused by misconfiguration (e.g., blocking required traffic or terminating critical processes) is the user's responsibility.
