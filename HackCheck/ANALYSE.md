# Technische Bestandsaufnahme und Änderungen

## Ergänzung 2.3: Zuverlässigere Ergebnisse (25.11.2026)

Ausgangslage: Ein nicht-administrativer Live-Lauf ergab 661 Befunde, davon 107 „Hoch“.
84 davon waren PowerShell-Skriptblöcke, die allein wegen `FromBase64String` trafen
(Befehlsparser von Entwicklungswerkzeugen und HackCheck-Modul 15 selbst). Dazu kamen
454 einzelne Defender-Konfigurationsereignisse, bis zu fünf Befunde je neu installiertem
Dienst, Defender-Dienste/-Aufgaben unter ProgramData als „auffällig“, die eigene
Aufrufshell als „Angriffsprozess“ und jede in Quarantäne verschobene Defender-Erkennung
als „Hoch“. `Core\BerichtServer.ps1` fehlte: Jeder Start zeigte sofort einen roten
Fehler, das Öffnen des Berichts schlug fehl, und drei Admin-Läufe vom 11.10.2026 wurden
nach ca. 2 s ohne Bericht abgebrochen.

Änderungen: kombinierte Befehlsbewertung mit Begründung (`Get-KommandoBewertung`),
Gruppierung gleichartiger Ereignisse, Verknüpfung 1116 ↔ 1117/1118/1119 über die
Detection ID, Rekonstruktion mehrteiliger 4104-Skriptblöcke, Ausnahme für die eigene
Prozesskette und gültig signierte Defender-Plattformpfade, Firewall-Befunde je Programm,
neue heuristische Risikoeinschätzung mit „Woran erkennbar“ und Auffälligkeitenübersicht,
Prüfung der Kerndateien beim Start, Konsolenprotokoll. Gleicher Rechner danach: 80 Befunde,
3 „Hoch“, Einschätzung „Erhöht“ (Defender-Funde in Quarantäne, Fernwartungsdienst,
HKCU-COM-Einträge). 71 Regressionstests und 26 Firewall-Tests bestanden. Ein
administrativer Lauf wurde in dieser Sitzung nicht ausgeführt (UAC nicht bedienbar).

## Ergänzung 2.1: Firewall-Verwaltung

Auf ausdrücklichen Wunsch wurde eine separate, interaktive Verwaltung für lokale
eingehende Allow-Regeln ergänzt (`Start-Firewall-Verwalten.bat`). Sie deaktiviert
oder löscht jeweils eine ausgewählte Regel nach Detailanzeige und Bestätigung.
Der Scanner selbst bleibt lesend. Neue Berichte enthalten ein Regelinventar mit
eindeutigen IDs und einen kopierbaren Aufruf zur Verwaltung dieser Auswahl.

Die Verwaltung verwendet feste NetSecurity-Cmdlets mit dem exakt ausgewählten
lokalen Regelobjekt, keine Befehle aus Befunddaten und keine Wildcard-Auswahl.
Gruppenrichtlinien und nicht eindeutig lokale Regeln werden abgewiesen. Regel und
Filter werden vor der Aktion erneut verglichen; vorher werden Policy und
Regeldetails außerhalb des Beweispakets gesichert. Erfolg wird erst nach erneuter
Abfrage des lokalen und aktiven Stores gemeldet. Andere überlappende Freigaben
können weiterhin Zugriff zulassen; dies ist kein Port-Erreichbarkeitstest.

26 isolierte Firewall-Prüfungen testen u.a. Deaktivieren, Löschen, gleiche
Anzeigenamen, Wildcards in IDs, fehlende Rechte, GPOs, veraltete Filter, Änderungen
während der Sicherung, fehlgeschlagene Exporte und Ergebnisprüfung. Dafür wurden
keine echten Firewall-Regeln verändert. Die vorhandene Regression wird zusätzlich
mit der neuen Berichtsanbindung ausgeführt.

Stand: 3. Oktober 2026. Ausgangspunkt: Hauptskript 1.3.0, README noch mit 1.0.0;
15 PowerShell-Module, lokale Textsignaturen und zwei vorhandene Berichtspakete.
Vorhandene Berichte wurden nicht als Nachweis eines aktuellen Angriffs gewertet
und nicht verändert.

## Stärken des Bestands

Breite Windows-Triage mit Persistenz-, Prozess-, Konto-, Netzwerk-, Browser- und
Office-Prüfungen. Portable Ausführung, verständliche manuelle Prüfhinweise,
HTML-Maskierung von Befundtext und maschinenlesbare JSON-Ausgabe. Mehrere
Dateiscanner umgehen bereits Verzeichnis-Junctions.

## Wesentliche Probleme und Umsetzung

| Problem | Änderung in 2.0 |
|---|---|
| Global unterdrückte Fehler; Event-Abfragen lieferten bei Fehlern leere Listen | Ereignisabfragen unterscheiden Fehler, keine Treffer und Abfragelimit; Bestandsmodule melden zusätzlich beobachtete PowerShell-Fehler |
| „Unauffällig“ trotz fehlender Daten möglich | Einschränkungen sichtbar im HTML/JSON; ohne höher priorisierte Indikatoren eingeschränkte Beurteilbarkeit statt grüner Entwarnung |
| Härtung und Einbruchshinweise vermischt | Befundtypen; Sicherheitskonfiguration geht nicht als Angriff in die Gesamtbewertung ein |
| Kritische Heuristik bedeutete automatisch „Kompromittierung wahrscheinlich“ | Prioritätsaussage statt automatischer Kompromittierungsbehauptung |
| Fehlende Quelle, Ereignis-ID und Rohbelege in vielen Event-Befunden | UTC, Computer, Kanal, RecordId, Belegreferenz und Original-XML archiviert |
| Starre Event-Zeitfenster und stille Limits | Seit/Bis, Limit plus zusätzlicher Kontrolltreffer; Abdeckung dokumentiert |
| Nur Einzelindikatoren bei Anmeldungen | Korrelation Fehler → Erfolg mit Konto, Domäne, Quelle, Computer, Typ und Zeitabstand |
| Keine eigenständige Ereignisdatei-Auswertung | EVTX-Modus ohne Live-Module, Eingabehashes vor und nach Auswertung |
| Flüchtige Daten erst nach Persistenzchecks | Frühe Prozess-, TCP-, UDP-, DNS-Cache- und Dienst-Momentaufnahmen |
| Keine Integritätsprüfung der Ausgabe | Manifest, externer Manifest-Hash und separater Prüfer mit Pfad-/ReparsePoint-Prüfung |
| Reparaturkonsole führte Strings aus JSON über Invoke-Expression aus | Keine Reparaturkonsole/Fix-Ausführung mehr in neuen Berichten; kein direkter Start verdächtiger Dateien |
| Prozesspfadprüfung akzeptierte auch C:\WindowsFake | Verzeichnisgrenze im Windows-Präfix berücksichtigt |
| Kernelpfade wurden unzureichend aufgelöst | Unterstützung für \SystemRoot, \??\ und relative System32-Pfade |
| Defender-Fund mit Ausführung gleichgesetzt | Erkennung, Schutzaktion und Aktionsfehler unterschieden |
| Admin-Gruppenänderung sprachabhängig aus Message erkannt | TargetSid S-1-5-32-544 geprüft |
| Zertifikats-NotBefore als Installation interpretiert | Korrekte Kennzeichnung als Gültigkeitsbeginn |
| BAM-Device-Pfade pauschal auf C: umgebogen | Originalpfade und Benutzer-SID erhalten |
| Prefetch-Dateiänderung als exakte Ausführungszeit ausgegeben | Als Dateimetadatum gekennzeichnet |
| Signaturscanner zählte auch unlesbare Dateien als geprüft | Erfolgreiche Lesevorgänge zählen, Lesefehler dokumentieren, SHA-256 der gelesenen Bytes speichern |
| Unsicheres Quoting beim Start aus Ordnern mit Leerzeichen | Skriptpfad im erhöhten PowerShell-Aufruf explizit quotiert |

## Bewusste Grenzen

Das Tool ist Live-Triage und begrenzte Ereignisanalyse. Es erzeugt weder RAM- noch
Datenträgerabbilder, sammelt keine gelöschten Dateien und analysiert weder MFT/USN
noch Amcache/SRUM vollständig. Cloud-, Mail-, VPN-, Firewall- und Domain-Controller-
Logs müssen zusätzlich untersucht werden. Die Ereigniszeitleiste enthält die
erfassten Eventlogs, nicht automatisch sämtliche Registry-/Dateisystemartefakte.

HKCU, Browser und Office beziehen sich überwiegend auf den ausführenden Benutzer.
Erhöhung unter einem anderen Administratorkonto ändert diesen Bezug. Nicht geladene
Registry-Hives fremder Profile werden nicht geladen oder vollständig ausgewertet.

Viele alte Heuristiken haben ohne bekannte Ausgangskonfiguration erhebliche
Fehlalarmmöglichkeiten (WMI-Consumer, Fernwartung, PAC, Office-Add-ins, eigene
Entwicklerskripte). Ein signierter Treiber ist nicht automatisch ungefährlich;
ein BYOVD-Katalog wird nicht mitgeliefert. Die Hashliste ist zunächst leer.
Einige Bestandsmodule fangen Fehler weiterhin lokal ab; die zentrale Erfassung
und explizite Begrenzung reduzieren, beseitigen aber nicht jede Detail-Lücke.

Abfragelimits gelten pro Abfrage, auch für ID-Gruppen. Häufige Ereignistypen können
andere Typen innerhalb derselben Gruppe verdrängen. In diesem Fall kleinere
Zeitfenster wählen und native Exporte sichern. Überlappende EVTX-Dateien behalten
ihre eigene Herkunft; Korrelation über Dateigrenzen und Rekonstruktion fragmentierter
PowerShell-Skriptblöcke sind nicht implementiert.

SHA-256 erkennt spätere Änderungen nur relativ zu einem vertrauenswürdig verwahrten
Vergleichswert. Originalität vor Erfassung, vollständige Beweiskette und
Gerichtsverwertbarkeit werden nicht zugesichert. Systemzeit und Datenquellen können
bereits manipuliert sein. Befunddetails und Skriptinhalte sind Fremddaten.

## Sinnvolle nächste Ausbaustufen

Priorität haben versionierte Parser für Amcache/Prefetch/MFT/USN, kontrollierte
Mehrbenutzer-Erfassung, offline Registry-Analyse und dokumentierte Fallvergleiche
gegen eine bekannte Ausgangskonfiguration. Diese Erweiterungen benötigen eigene
Referenzdatensätze und Validierung. Breitere Textheuristiken allein verbessern die
Beweiskraft nicht ausreichend.

## Validierung dieser Änderung

- 51 automatisierte Prüfungen mit Windows PowerShell 5.1 bestanden, darunter
  synthetische Angriffsspuren, negative Korrelationsfälle, UserData/XML, leere und
  fehlgeschlagene Erfassung, Ausgabe-Maskierung und Manipulation von Beweispaketen.
- Vollständiger Live-Test aller 15 Module ohne Administratorrechte beendet;
  eingeschränkte CIM-/Netzwerkzugriffe und fehlende Kanäle erscheinen als Lücken.
  Dieser Test bestätigt den Ablauf unter eingeschränkten Rechten, nicht die
  vollständige Erfassung eines administrativen Untersuchungslaufs.
- Echtes System-Ereignis als EVTX exportiert, erneut gelesen und XML normalisiert;
  zusätzlich EVTX-Hauptablauf und Manifestprüfung mit dieser Datei ausgeführt.
- HTML-Escaping, Berichtserzeugung und CSV-Sicherheit automatisiert geprüft.
  Eine visuelle Browserprüfung war mangels verbundenem Browser nicht möglich.

Testdaten liegen unter `Tests/`; sie sind keine abgeschlossenen Incident-Berichte.
Die im Live-Test gefundenen Heuristiktreffer wurden nicht als bestätigter Angriff
eingestuft. Ein administrativer Lauf auf dem tatsächlich betroffenen Rechner sowie
eine fachliche Bewertung seiner Befunde bleiben Teil des späteren Einsatzes.
