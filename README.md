# HackCheck – portable Windows triage for suspected compromise

**English** · [Deutsch](#deutsch)

HackCheck is a portable, read-only Windows forensics and triage toolkit written in
Windows PowerShell 5.1. Copy the folder to a USB stick, double-click `START.bat`, and it
checks the running system across 17 modules (persistence, processes, network, browser,
accounts, security configuration, event logs, file system, remote access, credentials,
execution artifacts, system integrity, Office/Outlook, signature scan, installed software
and external tools). The result is an HTML report with findings, an explained risk
estimate, an event timeline and a SHA-256 manifest.

- No installation, no extra packages, runs offline
- Findings are separated into attack indicators and configuration risks, each with a reason
  and a manual check
- Optional integration of Sysinternals Autoruns, PersistenceSniper and Loki
  (not bundled, see [Tools/README.md](Tools/README.md))
- Regression tests: `HackCheck\Tests\Run-Tests.ps1` and `HackCheck\Tests\Test-Firewall.ps1`

> The result is an investigation aid, not proof. Use only on systems you are authorized
> to examine.

Full documentation (German): [HackCheck/README.md](HackCheck/README.md)

## Deutsch

HackCheck ist ein portables, lesendes Forensik- und Triage-Werkzeug für Windows
(PowerShell 5.1). Ordner auf einen USB-Stick kopieren, `START.bat` doppelklicken: Das
System wird in 17 Modulen geprüft, am Ende öffnet sich ein HTML-Bericht mit Befunden,
begründeter Risikoeinschätzung, Zeitleiste und SHA-256-Manifest. Ausführliche
Dokumentation: [HackCheck/README.md](HackCheck/README.md). Nur auf Systemen verwenden,
für die eine Berechtigung besteht.

## License

GPL-3.0, see [LICENSE](LICENSE). External tools keep their own licenses.
