# Externe Werkzeuge für HackCheck

Diese Werkzeuge nutzt HackCheck automatisch im Modul „Externe Werkzeuge“ (siehe
`HackCheck\Modules\17-ExterneTools.ps1`). Fehlt ein Werkzeug oder blockiert der Virenschutz
es, vermerkt der Bericht eine Untersuchungslücke; der Scan läuft weiter.

| Ordner | Werkzeug | Verwendung im Scan |
|---|---|---|
| `Sysinternals` | Microsoft Sysinternals Suite (autorunsc 14.11, sigcheck 2.90 u.a.) | `autorunsc64`: alle Autostarts aller Benutzerprofile mit Signaturprüfung und Hashes (max. 5 min). Weitere Programme (Autoruns64, Process Explorer, TCPView) für die manuelle Prüfung. |
| `PersistenceSniper` | PersistenceSniper 1.17.1 (PowerShell-Modul) | ca. 50 Persistenztechniken; nur mit Administratorrechten (max. 5 min). Keine VirusTotal-Abfrage. |
| `Loki` | Loki 0.51 + signature-base (Stand 25.11.2026, 755 YARA-Regeln, 1177 Hashes) | YARA-/Hash-/Dateinamen-Scan von `C:\Users` und, als Administrator, der laufenden Prozesse (Standard max. 20 min, `-LokiMinuten`). |
| `winpmem` | winpmem | Arbeitsspeicher-Abbild. **Nicht automatisch**, da das Abbild so groß wie der RAM ist. Manuell: `winpmem.exe <Ziel>.raw` als Administrator auf ein Laufwerk mit genug Platz. |

**Die Werkzeuge sind nicht im Repository enthalten** (Lizenzen der Hersteller). Selbst
herunterladen und in die genannten Unterordner entpacken:

- Sysinternals Suite: https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite → `Tools\Sysinternals`
- PersistenceSniper: https://github.com/last-byte/PersistenceSniper → `Tools\PersistenceSniper`
- Loki: https://github.com/Neo23x0/Loki/releases → `Tools\Loki`, Signaturen per
  `git clone https://github.com/Neo23x0/signature-base Tools\Loki\signature-base`
- winpmem: https://github.com/Velocidex/WinPmem/releases → `Tools\winpmem`

Die SHA-256 der ausgeführten Programme stehen in jedem Bericht unter „Abdeckung“.

Hinweise:
- Signaturen aktualisieren (mit Internet): Ordner `Loki\signature-base` löschen und neu klonen
  oder `Loki\loki-upgrader.exe --sigsonly` ausführen.
- `autorunsc -accepteula` setzt auf dem untersuchten PC `HKCU\Software\Sysinternals\Autoruns\EulaAccepted`.
- Loki läuft mit niedriger Priorität; große Profile werden im Zeitlimit eventuell nicht
  vollständig gescannt (im Bericht als „Begrenzt“ ausgewiesen).
- Lizenzen der jeweiligen Hersteller beachten (Sysinternals: Microsoft-Lizenz, Loki/
  signature-base: GPL bzw. Detection Rule License, PersistenceSniper: Apache-2.0).
