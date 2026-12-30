<p align="center"><a href="https://mahdinosrati.github.io/NetManager-Pro/"><img width="720" src="docs/assets/social.png" alt="NetManager Pro 4.0 Enterprise"></a></p>

<p align="center"><a href="README.md">فارسی</a> · <a href="README.en.md">English</a> · <a href="https://mahdinosrati.github.io/NetManager-Pro/">Website</a> · <a href="https://github.com/mahdinosrati/NetManager-Pro/discussions">Discussions</a></p>

<p align="center"><img src="https://img.shields.io/github/v/release/mahdinosrati/NetManager-Pro" alt="Release"> <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-blue" alt="Windows x64"> <img src="https://img.shields.io/badge/UI-Persian-teal" alt="Persian"> <img src="https://img.shields.io/badge/Python-3.13-blue" alt="Python"> <img src="https://img.shields.io/github/downloads/mahdinosrati/NetManager-Pro/total?label=asset%20downloads" alt="Asset downloads"> <img src="https://img.shields.io/github/stars/mahdinosrati/NetManager-Pro" alt="Stars"> <img src="https://img.shields.io/github/forks/mahdinosrati/NetManager-Pro" alt="Forks"> <img src="https://img.shields.io/github/last-commit/mahdinosrati/NetManager-Pro" alt="Last commit"> <img src="https://img.shields.io/badge/Setup%204.0.0-30%20MiB-00766e" alt="Installer size"> <a href="https://github.com/mahdinosrati/NetManager-Pro/actions/workflows/windows.yml"><img src="https://github.com/mahdinosrati/NetManager-Pro/actions/workflows/windows.yml/badge.svg" alt="Windows CI"></a></p>

<p align="center"><a href="https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.exe"><img src="docs/assets/download.svg" width="300" alt="Download Setup.exe"></a><br><a href="https://github.com/mahdinosrati/NetManager-Pro/releases/latest/download/Setup.sha256">SHA256</a> · <a href="https://github.com/mahdinosrati/NetManager-Pro/releases/latest">Release notes</a></p>

# NetManager Pro 4.0 Enterprise

[Integration guide (Persian)](https://github.com/mahdinosrati/NetManager-Pro/blob/v4.0.0/ENTERPRISE4.md)

4.0 adds read-only mobile mTLS monitoring, encrypted NAS and SFTP configuration archives, PostgreSQL health reporting, SSH evidence for local AI, graph-based outage simulation, schematic panels and change requests. Experimental C9300 INSTALL patch upgrades require pre-positioned images, a homogeneous stack or a single device, and a one-use local permit. Physical hardware has not been tested.

Introduced in 3.0 — endpoint lookup, schematic port panels, inferred topology paths, optional local Ollama chat, branch reports, Windows account linking, dual approval and manual encrypted exports. Scheduled staging is limited to supported standalone classic IOS switches. Reboot requires separate approval. No physical switch, domain, NAS or live model testing was performed.

A Persian-language desktop for Windows 10 and 11 x64. Inspect switch ports, generate Cisco commands with CLI modes and review changes before running them over SSH.

[Features](#features) · [Gallery](#gallery) · [Installation](INSTALLATION.md) · [Compatibility](#compatibility) · [English website](https://mahdinosrati.github.io/NetManager-Pro/?lang=en)

**The v4.0.0 installer is unsigned.** Check the SHA256 file and follow your organization's software approval process before installing.

![Offline lab tour](docs/assets/demo.gif)

## Features

Earlier releases introduced Network Doctor, a fleet dashboard, sample-based availability, manual SNMPv3 system reads, a local IOS catalog with model and version filters, and pre-change SSH backups. Optional Cisco rollback requires an active session and compatible flash. No vendor firmware is distributed or installed.

Version 2.1 adds a tray menu for verified GitHub downloads, a masked one-time setup code, new icons and 32 offline switch examples. Close the tray and install 4.0 manually to upgrade from 2.0. Future updates require manual installation after downloading.

| Workflow | Version 1 | Enterprise 2 |
|---|---|---|
| SSH | One session | Up to eight sessions |
| Scheduled backups | While open | Background Windows service |
| Accounts | No role separation | Admin, operator and read-only |

Configure VLANs and PoE, locate a MAC address, map CDP/LLDP neighbors and compare backups. Record rack inventory and export Word or Excel reports. Start with the offline lab.

## Gallery

| Light dashboard | Dark monitoring |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Monitoring](docs/screenshots/monitoring.png) |
| ![Port settings](docs/screenshots/vlan.png) | ![Commands](docs/screenshots/commands.png) |

## Compatibility

Windows CI builds and verifies the installer using software fixtures. Physical devices and end-user installation remain unverified. Cisco IOS and IOS XE are primary targets. RouterOS, AOS-CX and Comware support is preliminary.

## Resources

[INSTALLATION](INSTALLATION.md) · [FAQ](FAQ.md) · [CHANGELOG](CHANGELOG.md) · [ROADMAP](ROADMAP.md) · [ARCHITECTURE](ARCHITECTURE.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md) · [LICENSE](LICENSE)

[Build](BUILD.txt) · [Persian user guide](work/v2/Guide.txt) · [Report a bug or suggest a feature](https://github.com/mahdinosrati/NetManager-Pro/issues/new/choose) · [Dastkhat OFL](docs/assets/OFL.txt)
