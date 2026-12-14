# HackCheck 2.3 – Windows-Triage bei Verdacht auf einen Cyberangriff

HackCheck untersucht ein laufendes Windows-System auf Angriffsspuren oder wertet
bereits exportierte Windows-Ereignisprotokolle aus. Es erzeugt einen HTML-Bericht,
strukturierte Befunde, eine Ereignis-Zeitleiste und ein SHA-256-Manifest.

**Das Ergebnis ist eine Untersuchungshilfe, kein Ja/Nein-Beweis für einen Einbruch.**
Fehlende Treffer schließen einen Angriff nicht aus. Konfigurationsrisiken werden
getrennt von Angriffsindikatoren gekennzeichnet. Schweregrade sind Prüfprioritäten.

## Starten

Voraussetzung: Windows mit **Windows PowerShell 5.1**, vorzugsweise 64 Bit. Keine
zusätzlichen Pakete oder Installation erforderlich. Nur auf autorisierten Systemen verwenden.

**Normalfall: `Start-HackCheck.bat` doppelklicken.** Sie startet die Live-Untersuchung
mit Administratorrechten (UAC-Abfrage bestätigen), das Fenster bleibt am Ende offen und
der Bericht öffnet sich im Browser. `Invoke-HackCheck.ps1` ist das eigentliche
Programm; direkt aufrufen nur für Parameter (Fall-ID, Zeitfenster, EVTX-Auswertung).
Beide Dateien müssen im selben Ordner bleiben. Im Hauptordner `ScanITRisk` startet
`START.bat` dasselbe und ist der empfohlene Einstieg vom USB-Stick.

Fortschritt: Jede Prüfung zeigt `[n/15]`, Prozent und Laufzeit; der Fenstertitel zeigt
den aktuellen Schritt. Systemabfragen über WMI/CIM (SMB, Routen, Aufgaben, Defender,
Konten, Netzwerk) haben ein Zeitlimit von 60 s; längeres Warten wird alle 5 s angezeigt,
danach wird die Abfrage abgebrochen, als Untersuchungslücke vermerkt und der Scan läuft
weiter. Der Markiermodus der Konsole wird abgeschaltet, damit ein Klick ins Fenster den
Scan nicht anhält. Ein vollständiger Lauf dauert typischerweise 2–4 Minuten.

In einer PowerShell, möglichst als Administrator:

```powershell
.\Invoke-HackCheck.ps1 -FallId 'IR-2026-001' -KeinAutoOpen
```

Für eine Untersuchung mit nativen EVTX-Kopien und Ausgabe auf ein vorbereitetes,
vertrauenswürdiges externes Laufwerk (Laufwerksbuchstaben anpassen):

```powershell
.\Invoke-HackCheck.ps1 -FallId 'IR-2026-001' `
  -ReportVerzeichnis 'E:\Beweise' -SichereEreignisprotokolle -KeinAutoOpen
```

Standardmäßig werden für die Ereignisanalyse die **letzten 30 Tage** betrachtet.
Die Obergrenze liegt beim Start: eigene Ereignisse des anschließenden Scans werden
dadurch weitgehend aus der Ereignisauswertung ausgeschlossen. Die übrigen Module
untersuchen den aktuellen Zustand und teils eigene, feste Altersfenster.

## Gesicherte EVTX-Dateien auswerten

Auf dem Analyserechner in einer PowerShell:

```powershell
.\Invoke-HackCheck.ps1 `
  -EreignisDateien @('E:\Fall\Security.evtx', 'E:\Fall\System.evtx') `
  -Seit '2026-10-01T00:00:00+02:00' -Bis '2026-10-03T12:00:00+02:00' `
  -MaxEreignisse 10000 -FallId 'IR-2026-001' -KeinAutoOpen
```

In diesem Modus läuft nur die Ereignisanalyse. Lokale Prozesse, Registry und
Dateien des Analyserechners werden nicht auf Angriffe untersucht. Computer und
Benutzer in den Erfassungsmetadaten bezeichnen den **Analyserechner**; die Herkunft
jedes Ereignisses steht separat in `Computer`, `Kanal`, `Quelle` und `RecordId`.
Eingabedateien werden vor und nach der Analyse gehasht, aber nicht kopiert.
Original-EVTX-Dateien zusammen mit `Eingaben.json` separat aufbewahren.

## Parameter

| Parameter | Bedeutung |
|---|---|
| `-ReportVerzeichnis <Pfad>` | Ausgabeziel, Standard `Reports` neben dem Skript |
| `-FallId <Text>` | Freie Fallkennung in Bericht und Erfassungsmetadaten |
| `-Seit <Datum>` / `-Bis <Datum>` | Ereignis-Zeitfenster; ISO-8601 mit Zeitzonenoffset empfohlen |
| `-MaxEreignisse <1–100000>` | Standard 2000, Limit **je Abfrage und Eingabedatei**, neueste Treffer zuerst |
| `-SichereEreignisprotokolle` | Zusätzlich native EVTX-Exporte der untersuchten Kanäle im Zeitfenster |
| `-EreignisDateien <Pfade>` | Nur vorhandene EVTX-Dateien analysieren |
| `-OhneEreignisprotokolle` | Ereignisanalyse überspringen; als Untersuchungslücke ausgewiesen |
| `-KeinAutoOpen` | Bericht nicht automatisch im Browser öffnen |

EVTX-Export ist unabhängig vom Abfragelimit und kann deutlich mehr Daten und
Speicherplatz benötigen. Er kopiert alle Ereignisse des jeweiligen Kanals im
Zeitfenster, auch IDs, die nicht automatisch ausgewertet werden. Er ist kein
vollständiges Backup außerhalb des gewählten Zeitraums. Nicht lesbare oder fehlende
Kanäle werden als Lücke protokolliert. Kein Kanal wird aktiviert oder geleert.

## Ausgaben und Nachvollziehbarkeit

Jeder Lauf bekommt einen eindeutigen Unterordner mit Zeitstempel und Untersuchungs-ID.

| Datei | Inhalt |
|---|---|
| `Bericht.html` | Bewertung, priorisierte Befunde, Detaildaten, Abdeckung und Dateilinks |
| `Befunde.json` | Befund-ID, Typ, Schwere, Erfassungszeit, Ereigniszeit und Belegreferenzen |
| `Ereignisse.jsonl` | Ein Datensatz je erfasstem Ereignis, einschließlich Original-XML |
| `Zeitleiste.json` / `.csv` | Erfasste Ereignisse in UTC; Referenzen zu `Ereignisse.jsonl` |
| `Abdeckung.json` | Quellen, Fehler, übersprungene Prüfungen und Erfassungslimits |
| `Untersuchung.json` | Fallkennung, Uhrzeit, Zeitzone, Parameter, Rechte und Laufzeitumgebung |
| `Werkzeug.json` | SHA-256 der Skripte und Signaturdateien beim Start |
| `Rohdaten/` | Frühe Prozess-, TCP-, UDP-, DNS-Cache- und Dienst-Momentaufnahmen; Datei-Hashes; optional EVTX |
| `Eingaben.json` | Im EVTX-Modus: Eingabepfade, Größe und SHA-256 vor/nach Auswertung |
| `Manifest.json` | Größe und SHA-256 aller erzeugten Dateien außer des Manifests selbst |

Die Konsole gibt abschließend den SHA-256 des Manifests aus. **Diesen separat auf
einem vertrauenswürdigen Medium oder im Fallprotokoll verwahren.** Beispiel zur
Prüfung (Hash und Ordner ersetzen):

```powershell
.\Test-HackCheckManifest.ps1 -Berichtsordner 'E:\Beweise\HackCheck_PC_...' `
  -ErwarteterManifestHash 'HIER_DEN_64_STELLIGEN_SHA256_EINSETZEN'
```

Ohne `-ErwarteterManifestHash` ist ein interner Konsistenzvergleich möglich; eine
gemeinsame Manipulation von Dateien und Manifest lässt sich dann nicht erkennen.
Das Manifest ist **keine digitale Signatur** und belegt weder eine unveränderte
Quelle vor der Erfassung noch eine unabhängige Systemzeit. Ein abgebrochener Lauf
ohne Manifest ist unvollständig.

CSV-Zellen werden gegen Formelauswertung abgesichert. Für unveränderte Werte und
verschachtelte Felder JSON bzw. Original-XML verwenden. Berichte können persönliche
Informationen, Kommandozeilen, Skriptinhalte und gegebenenfalls Geheimnisse enthalten;
Ausgabeziel entsprechend schützen. Es gibt keine automatische Dateiübermittlung.

## Was wird untersucht?

Die bestehenden 15 Module bleiben erhalten:

| Modul | Schwerpunkte und Grenzen |
|---|---|
| Persistenz | Run/RunOnce, Winlogon, IFEO, Autostart, Aufgaben, Dienste, WMI, Profile, COM |
| Erweiterte Persistenz | LSA/SSP, AppCertDLLs, Bedienhilfen, Active Setup, Druck-/Zeitprovider, Logonskripte |
| Prozesse | Frühe Momentaufnahme mit Eltern-PID, Pfad, Startzeit, Kommandozeile; Tarnnamen und Heuristiken |
| Netzwerk | TCP-Verbindungen, Listener, hosts, Proxy/PAC, DNS; zusätzliche UDP-/DNS-Cache-Rohdaten |
| Fernzugriff | Fernwartungssoftware, Portproxy, Firewallfreigaben, SMB/RDP, Hostrouten |
| Browser | Erweiterungen, Richtlinien, Start-/Suchseiten und Verknüpfungen des ausführenden Kontos |
| Konten | Lokale Konten, versteckte Konten, Administratoren-/RDP-Gruppen |
| Anmeldedaten | WDigest, LSASS-Schutz, NTLM, mögliche Dump-Dateien, Autologon-Konfiguration |
| Sicherheitskonfiguration | Defender, Firewall, UAC, RDP, WinRM, Zertifikate; **kein Angriffsnachweis allein** |
| Ereignisse | Security, System, Defender, PowerShell, vorhandenes Sysmon, RDP-Sitzungen |
| Ausführungsspuren | BAM/DAM, UserAssist, RunMRU; Prefetch nur Dateimetadaten, kein vollständiger Parser |
| Dateisystem | Begrenzte Suche nach jungen ausführbaren Dateien/Skripten und ADS |
| Systemintegrität | Treiber, Schattenkopien, versteckte Dateien, Zeitstempel-Heuristiken; kein Rootkit-Ausschluss |
| Office/Outlook | Makroeinstellungen, Trusted Locations, Startup-Add-ins und Persistenzhinweise |
| Signaturen | Textmuster und lokale SHA-256-Liste; Stichprobe, kein vollständiger Malware-Scanner |
| Externe Werkzeuge | Autoruns (alle Benutzerprofile), PersistenceSniper (Admin), Loki-YARA-Scan von `C:\Users` (Standard 20 min, `-LokiMinuten`; `-OhneExterneTools` zum Auslassen). Siehe `..\Tools\README.md` |
| Installierte Software | Was wurde wann installiert (systemweit und je angemeldetem Benutzer), Installer-Protokoll mit genauer Uhrzeit inkl. Deinstallationen, kürzlich installierte Fernwartung; im Bericht oben als „Zuletzt installiert“ |

Konten: Mitglieder der Administratorengruppe, die in der normalen Kontenliste fehlen, werden
als verstecktes Admin-Konto gemeldet. Ausnahme ist das Schattenkonto `ADMIN_<Benutzer>` des
Windows-Administratorschutzes. Läuft der Scan unter einem anderen Konto als der angemeldete
Benutzer (z.B. durch diesen Schutz), weist der Bericht auf die eingeschränkte Profilabdeckung hin.

Neu ausgewertete Ereignisse umfassen Kontoaktivierung, Passwort-Reset-Versuche,
Audit-Änderungen, Aufgabenanlage/-änderung, Prozessstarts und Defender-Aktionsfehler.
Mindestens fünf Fehlanmeldungen in zehn Minuten vor einer erfolgreichen Netzwerk-
oder RDP-Anmeldung ergeben einen korrelierten Hinweis, wenn Quelle, Computer,
Domäne, Konto und Anmeldeart übereinstimmen. Das kann auch legitime Ursachen haben.
Korrelationen erfolgen konservativ innerhalb derselben Eingabequelle; über mehrere
EVTX-Dateien aufgeteilte Anmeldesequenzen werden nicht zusammengeführt.

Ereignisse werden über strukturierte XML-Felder und Provider ausgewertet, nicht
über übersetzte Meldungstexte. Mehrteilige PowerShell-Skriptblöcke werden archiviert,
aber nicht rekonstruiert. Sysmon muss bereits vorhanden und passend konfiguriert
gewesen sein. Die Erfassung kann vergangene, nie protokollierte Ereignisse nicht
nachträglich herstellen.

## Wahrscheinlichkeit für Schadsoftware

Bericht und Konsole zeigen am Ende eine Stufe **Gering (unter 10 %) / Mäßig (ca. 10–30 %) /
Erhöht (ca. 30–60 %) / Hoch (über 60 %)** und darunter „Woran ist das zu erkennen?“ mit
den stärksten Hinweisen, je mit Begründung und Sprunglink zum Detailbefund. Die Übersicht
„Auffälligkeiten im Überblick“ listet alle Indikatoren ab Stufe Mittel mit „Warum auffällig“.

Die Prozentbereiche sind eine **heuristische Einordnung, keine gemessene Wahrscheinlichkeit**.
Starke Hinweise (z.B. Defender-Fund ohne erfolgreiche Entfernung, geleerte Protokolle,
erratenes Passwort, Systemprozess an falschem Ort) zählen voll. Schwache, meist legitime
Auffälligkeiten zählen zusammen höchstens 15 Punkte und ergeben allein nie mehr als
„Mäßig“. „Aussagekraft eingeschränkt“ erscheint z.B. ohne Administratorrechte.

Gegen Fehlalarme: Gleichartige Ereignisse (wiederholte Dienstinstallationen, Defender-
Konfigurationsänderungen, identische Skriptblöcke) werden zusammengefasst. Defender-Funde
werden über die Detection ID mit der Schutzaktion verknüpft („erkannt und behandelt“ statt
pauschal Hoch). Befehlsmuster werden kombiniert bewertet: Base64-Dekodierung oder
Invoke-Expression allein sind Mittel, erst Dekodieren/Herunterladen **und** Ausführen ist
Hoch; jeder Treffer nennt das erkannte Muster. Mehrteilige Skriptblöcke werden für die
Bewertung zusammengesetzt. Der Scan selbst und seine aufrufende Shell sowie gültig signierte
Defender-Plattformdateien gelten nicht als Befund. `Konsole.log` im Fallordner protokolliert
den Lauf, auch wenn er abbricht.

## Befunde bewerten

- **Indikator:** zu prüfende Angriffsspur, einschließlich heuristischer Treffer.
- **Konfiguration:** Sicherheitsrisiko ohne eigenständigen Beleg eines Einbruchs.
- **Beobachtung:** Inventar oder Kontext für die manuelle Analyse.
- **Untersuchungslücke:** fehlende oder nicht auswertbare Informationen.

Die Gesamtbewertung berücksichtigt für den Angriffsverdacht nur Indikatoren.
Hohe Priorität beweist keine Kompromittierung. `Durchlaufen` bedeutet, dass die
Modulfunktion beendet wurde; die Abdeckungstabelle zeigt Einschränkungen.
Ein leeres Ereignisergebnis belegt kein vollständiges Auditing. Bestandsmodule
enthalten weiterhin Prüfungen mit nur grob erfasster Abdeckung.

Die früher erzeugte `Reparatur.ps1`, Fix-Buttons und ausführbare Datei-Links wurden
aus neuen Berichten entfernt. Untersuchung und Bereinigung sollen getrennt bleiben.
Alte Berichte werden nicht verändert. Inspektionsbefehle dienen der manuellen
Prüfung; vor jeder Ausführung Inhalt und Herkunft prüfen.

## Firewall-Freigaben deaktivieren oder löschen

**`Start-Firewall-Verwalten.bat`** startet eine getrennte Verwaltung mit
Administratorrechten. Der Scan selbst bleibt lesend. In der Verwaltung:

1. Nach Regelname oder ID suchen und eine Regelnummer auswählen.
2. Die aktuellen Details prüfen: Programm, Dienst, Ports, Adressen und Profile.
3. **D** zum Deaktivieren (empfohlen) oder **L** zum Löschen wählen.
4. Die angezeigte Aktion mit der vollständigen Regel-ID bestätigen.

Deaktivierte Regeln bleiben erhalten und können bei Bedarf in `wf.msc` unter
„Eingehende Regeln“ wieder aktiviert werden. Gelöschte Regeln werden entfernt.
Gruppenrichtlinien und andere nicht eindeutig lokale Regeln werden nicht bearbeitet.

Für die Auswahl aus einem **neuen** Scanbericht in einer Administrator-PowerShell:

```powershell
.\Firewall-Verwalten.ps1 -Berichtsordner '.\Reports\HackCheck_PC_...'
```

Der HTML-Bericht enthält dafür einen kopierbaren Verwaltungsbefehl. Neue Live-Scans
speichern `FirewallRegeln.json`, einschließlich Regeln ohne Programmzuordnung.
Mit älteren Berichten ohne diese Datei die Verwaltung ohne `-Berichtsordner` starten
oder neu scannen. Die Verwaltung fragt stets den aktuellen Zustand ab; Berichte
liefern nur die Auswahl der IDs und niemals auszuführende Befehle.

Vor jeder Änderung wird die Firewall-Policy als `Firewall-vorher.wfw` und die
ausgewählte Regel mit Filtern als `Regel-vorher.xml` unter `Firewall-Aktionen/`
gesichert. `Aktion.json` dokumentiert Aktion, Ergebnis und Sicherungshashes.
Schlägt die Sicherung fehl oder ändert sich die Regel zwischen Anzeige und Aktion,
wird abgebrochen. Die vorhandenen Beweisberichte werden nicht verändert.

Eine vollständige WFW-Wiederherstellung ersetzt auch andere Firewall-Einstellungen;
sie ist kein automatischer Einzelregel-Undo. Das XML dient der Dokumentation und
ist keine direkt importierbare Regel. Für einfaches Rückgängigmachen deaktivieren
statt löschen. Die Policy-Sicherung entspricht dem von Microsoft beschriebenen
[Firewall-Export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-advfirewall).

**Fernzugriffe, Dateifreigaben und Anwendungen können unterbrochen werden.** Eine
deaktivierte Allow-Regel garantiert keinen geschlossenen Port: andere Freigaben,
Profilzustand und Standardaktionen können weiter Zugriff erlauben. Nach Änderungen
erneut scannen und die tatsächliche Erreichbarkeit separat prüfen.

Tests ohne Änderungen an der echten Firewall:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Tests\Test-Firewall.ps1
```

## Signatur-Scan erweitern

`Signaturen/Hashes.txt`: je Zeile ein SHA-256, optional gefolgt von einer Beschreibung.
Die mitgelieferte Liste enthält **keine aktiven Schad-Hashes**. Nur selbst geprüfte,
vertrauenswürdige Indikatoren hinzufügen. Ein Hash-Treffer belegt Dateigleichheit
zum Listeneintrag, keine Ausführung und keine unabhängig bestätigte Schädlichkeit.

`Signaturen/Regeln.json`: Base64-kodierte UTF-8-Textmuster. Kodierung ist kein
Schutzmechanismus und keine Verschlüsselung. Der Scanner sucht ASCII/UTF-16LE-Muster
in den ersten 20 MB ausgewählter Dateien unter 60 MB. Verzeichnislimits: bis 500
Einträge pro Wurzel, Tiefe 1–2; zusätzliche laufende Prozessdateien. Grenzen und
Lesefehler stehen im Bericht. Datei-Hashes der gelesenen Bytes werden gespeichert.
Es handelt sich nicht um eine YARA-Engine; beigelegte YARA-Dateien werden nur gemeldet.

## Vorgehen im Verdachtsfall

Erfassungszeitpunkt, Anlass und eigene Maßnahmen dokumentieren. Bei einem laufenden
Angriff die Eindämmung mit der verantwortlichen IT abstimmen. Beweise vor
Bereinigung, Neustart oder weiteren Scans sichern; falls RAM-/Datenträgerabbilder
benötigt werden, passende Forensikverfahren einplanen. HackCheck ersetzt diese nicht.
Bericht zuerst nach Untersuchungslücken und danach nach zusammenhängenden Befunden
prüfen. Zeit, Konto, Quelle, Prozess und Persistenz miteinander abgleichen.

Live-Abfragen, Dateizugriffe und PowerShell selbst verändern flüchtigen Zustand und
können Logs, Cache oder AV-Reaktionen erzeugen. Authenticode-Prüfungen können die
Windows-Zertifikatsprüfung verwenden. „Lesend“ bedeutet keine beabsichtigte Reparatur
oder Systemumkonfiguration, **nicht** völlige Spurenfreiheit oder garantierte Netzstille.
Ein kompromittiertes Betriebssystem kann dem Tool manipulierte Daten liefern.

## Entwicklung und Tests

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Tests\Run-Tests.ps1
```

Die Tests benötigen keine Pakete und verwenden synthetische Ereignisse. Geprüft
werden u.a. PowerShell-5.1-Syntax, Anmeldungskorrelationen, Grenzfälle, Lesefehler,
HTML-/CSV-Maskierung, Manifest-Manipulation und ein kompletter simulierter EVTX-Lauf.
Testartefakte liegen separat unter `Tests/Output_*`.

Technische Bestandsaufnahme und weitere Grenzen: [ANALYSE.md](ANALYSE.md).

Ereignissemantik und Exportformat orientieren sich an Microsofts Dokumentation:
[Security 1102](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102),
[Security 4732](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732),
[Defender-Ereignisse](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus),
[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon),
[LSA-Schutz](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection),
[wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil).
