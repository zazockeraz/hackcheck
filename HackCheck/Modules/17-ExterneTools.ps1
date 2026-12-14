# Modul 17: Externe Forensik-Werkzeuge aus ScanITRisk\Tools
#   - Sysinternals autorunsc: alle Autostarts aller Benutzerkonten mit Signaturpruefung
#   - PersistenceSniper: rund 50 Persistenztechniken (nur mit Administratorrechten)
#   - Loki: YARA-/Hash-/IOC-Scan der Benutzerprofile (und Prozesse als Administrator)
# Jedes Werkzeug laeuft als eigener Prozess mit Zeitlimit; Rohausgaben liegen in Rohdaten\.
# Fehlende oder blockierte Werkzeuge werden als Untersuchungsluecke vermerkt.

function Test-HCWindowsPfad {
    param([string]$Pfad)
    if (-not $Pfad) { return $false }
    return ([Environment]::ExpandEnvironmentVariables($Pfad)).StartsWith($env:windir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-HCAutoruns {
    param([string]$ToolOrdner, [string]$Kat)
    $exe = Join-Path $ToolOrdner $(if ([Environment]::Is64BitOperatingSystem) { 'Sysinternals\autorunsc64.exe' } else { 'Sysinternals\autorunsc.exe' })
    if (-not (Test-Path -LiteralPath $exe)) { Add-Coverage 'Autoruns' 'Uebersprungen' "Nicht gefunden: $exe"; return }
    $ausgabe = Join-Path $script:FallOrdner 'Rohdaten\Autoruns.tsv'
    # -a * alle Kategorien, -ct Tabulator-CSV, -h Hashes, -s Signaturen pruefen, -m Microsoft ausblenden, * = alle Benutzerprofile
    $lauf = Invoke-HCExternesTool -Name 'Autoruns' -Pfad $exe -Argumente @('-accepteula','-nobanner','-a','*','-ct','-h','-s','-m','*') -Sekunden 300 -Ausgabedatei $ausgabe
    if ($lauf.Zeitlimit) { Add-Coverage 'Autoruns' 'Fehler' "Nach $($lauf.Sekunden) s abgebrochen." }
    $text = try { [IO.File]::ReadAllText($ausgabe) } catch { '' }
    $eintraege = @($text.TrimStart([char]0xFEFF) | ConvertFrom-Csv -Delimiter "`t" -ErrorAction SilentlyContinue | Where-Object { $_.Entry })
    if (-not $eintraege.Count) { Add-Coverage 'Autoruns' 'Fehler' "Keine auswertbare Ausgabe (Exitcode $($lauf.ExitCode)). Evtl. durch Virenschutz blockiert."; return }
    Add-Coverage 'Autoruns' 'Erfasst' ("Sysinternals autorunsc, alle Benutzerprofile, Microsoft-Eintraege ausgeblendet. SHA256 Werkzeug: {0}. Hinweis: -accepteula setzt HKCU\Software\Sysinternals\Autoruns\EulaAccepted." -f $lauf.SHA256) $eintraege.Count

    $inventar = New-Object 'System.Collections.Generic.List[object]'
    $einzel = 0
    foreach ($e in $eintraege) {
        $bild = [string]$e.'Image Path'
        $signer = [string]$e.Signer
        $gueltig = $signer -match '^\(Verified\)'
        $fehlt = $bild -like 'File not found:*'
        $pfad = if ($fehlt) { $bild.Substring(15).Trim() } else { $bild }
        $zeile = [pscustomobject]@{ Eintrag = $e.Entry; Ort = $e.'Entry Location'; Profil = $e.Profile; Aktiv = $e.Enabled; Signatur = $(if ($signer) { $signer } else { 'unsigniert/unbekannt' }); Datei = $bild; Befehl = $e.'Launch String'; SHA256 = $e.'SHA-256' }
        $inventar.Add($zeile)
        $schwere = $null; $grund = ''
        if ($fehlt) {
            # Verwaiste Autostarts in Benutzer-/ProgramData-Ordnern: typischer Rest von Adware
            # oder einer von Virenschutz entfernten Bedrohung.
            if ((Test-VerdaechtigerPfad $pfad) -or $pfad -match '(?i)\\(Users|ProgramData)\\') { $schwere = 'Mittel'; $grund = 'Autostart zeigt auf eine geloeschte Datei in einem Benutzer-/ProgramData-Ordner - Rest von Adware/Malware oder einer entfernten Bedrohung.' }
        } elseif (-not $gueltig -and -not (Test-HCWindowsPfad $pfad)) {
            if (Test-VerdaechtigerPfad $pfad) { $schwere = 'Hoch'; $grund = 'Unsigniertes Programm startet automatisch aus einem benutzerbeschreibbaren Ordner.' }
            else { $schwere = 'Mittel'; $grund = 'Autostart ohne gueltige Signatur.' }
        }
        if ($schwere -and $einzel -lt 40) {
            $einzel++
            Add-Finding -Kategorie $Kat -Schwere $schwere -Titel "Autostart (Autoruns): $($e.Entry) [$($e.Profile)]" `
                -Detail ("Ort: {0}`nDatei: {1}`nBefehl: {2}`nSignatur: {3}`nAktiv: {4}`nSHA256: {5}" -f $e.'Entry Location', $bild, $e.'Launch String', $zeile.Signatur, $e.Enabled, $e.'SHA-256') `
                -Begruendung $grund `
                -ManuellePruefung 'Herkunft klaeren (bewusst installiert?). SHA256 bei VirusTotal suchen. Zum Deaktivieren Tools\Sysinternals\Autoruns64.exe verwenden (Haken entfernen statt loeschen).'
        }
    }
    Add-Finding -Kategorie $Kat -Schwere 'Info' -BefundTyp 'Beobachtung' -Titel "Autostarts aller Benutzerprofile ohne Microsoft-Eintraege (Autoruns, $($inventar.Count))" `
        -Detail 'Vollstaendige Liste in Rohdaten\Autoruns.tsv. Unsignierte Windows-Systemdateien sind meist katalogsigniert und werden nicht einzeln gemeldet.' -Daten $inventar.ToArray()
}

function Invoke-HCPersistenceSniper {
    param([string]$ToolOrdner, [string]$Kat)
    $modul = Join-Path $ToolOrdner 'PersistenceSniper\PersistenceSniper.psd1'
    if (-not (Test-Path -LiteralPath $modul)) { Add-Coverage 'PersistenceSniper' 'Uebersprungen' "Nicht gefunden: $modul"; return }
    if (-not $script:IstAdmin) { Add-Coverage 'PersistenceSniper' 'Uebersprungen' 'Benoetigt Administratorrechte.'; return }
    $csv = Join-Path $script:FallOrdner 'Rohdaten\PersistenceSniper.csv'
    $skript = Join-Path $script:FallOrdner 'Rohdaten\PersistenceSniper-Aufruf.ps1'
    $inhalt = "`$ErrorActionPreference = 'SilentlyContinue'`r`nImport-Module -Name '{0}' -Force`r`nFind-AllPersistence | Export-Csv -LiteralPath '{1}' -NoTypeInformation -Encoding UTF8`r`n" -f $modul.Replace("'","''"), $csv.Replace("'","''")
    [IO.File]::WriteAllText($skript, $inhalt, (New-Object Text.UTF8Encoding($true)))
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $lauf = Invoke-HCExternesTool -Name 'PersistenceSniper' -Pfad $ps -Argumente @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',"`"$skript`"") -Sekunden 300 -Ausgabedatei (Join-Path $script:FallOrdner 'Rohdaten\PersistenceSniper-Konsole.txt')
    if ($lauf.Zeitlimit) { Add-Coverage 'PersistenceSniper' 'Fehler' "Nach $($lauf.Sekunden) s abgebrochen." ; return }
    if (-not (Test-Path -LiteralPath $csv)) { Add-Coverage 'PersistenceSniper' 'Fehler' "Keine Ausgabe (Exitcode $($lauf.ExitCode)). Evtl. durch Virenschutz blockiert."; return }
    $treffer = @(Import-Csv -LiteralPath $csv -ErrorAction SilentlyContinue)
    Add-Coverage 'PersistenceSniper' 'Erfasst' "PersistenceSniper Find-AllPersistence, ohne VirusTotal-Abfrage. Rohdaten\PersistenceSniper.csv." $treffer.Count
    $gesehen = @{}; $einzel = 0
    foreach ($t in $treffer) {
        $k = "$($t.Technique)|$($t.Value)"
        if ($gesehen.ContainsKey($k)) { continue }
        $gesehen[$k] = $true
        $signiert = [string]$t.Signature -match 'Status = Valid'
        if ($signiert -or [string]$t.IsBuiltinBinary -eq 'True') { continue }
        $schwere = if (Test-VerdaechtigerPfad ([string]$t.Value)) { 'Hoch' } else { 'Mittel' }
        if ($einzel -ge 30) { continue }
        $einzel++
        Add-Finding -Kategorie $Kat -Schwere $schwere -Titel "Persistenz (PersistenceSniper): $($t.Technique)" `
            -Detail ("Ort: {0}`nWert: {1}`nSignatur: {2}`nZugriff: {3}`nHinweis: {4}`nReferenz: {5}" -f $t.Path, $t.Value, $t.Signature, $t.'Access Gained', $t.Note, $t.Reference) `
            -Begruendung "Persistenzmechanismus '$($t.Technique)' mit nicht gueltig signiertem, nicht eingebautem Programm." `
            -ManuellePruefung 'Pruefen, ob der Eintrag zu bewusst installierter Software gehoert. Erklaerung der Technik unter der angegebenen Referenz.'
    }
    if ($treffer.Count) {
        Add-Finding -Kategorie $Kat -Schwere 'Info' -BefundTyp 'Beobachtung' -Titel "Persistenzmechanismen laut PersistenceSniper ($($treffer.Count))" `
            -Detail 'Alle Funde inkl. signierter Eintraege; Einzelbefunde nur fuer unsignierte, nicht eingebaute Programme.' `
            -Daten @($treffer | Select-Object Technique, Classification, Path, Value, Signature, IsBuiltinBinary, IsLolbin)
    }
}

function Invoke-HCLoki {
    param([string]$ToolOrdner, [string]$Kat, [string]$Ziel = (Join-Path $env:SystemDrive 'Users'))
    if ($LokiMinuten -le 0) { Add-Coverage 'Loki' 'Uebersprungen' 'Parameter -LokiMinuten 0.'; return }
    $loki = Join-Path $ToolOrdner 'Loki\loki.exe'
    $sigs = Join-Path $ToolOrdner 'Loki\signature-base\yara'
    if (-not (Test-Path -LiteralPath $loki)) { Add-Coverage 'Loki' 'Uebersprungen' "Nicht gefunden: $loki"; return }
    if (-not (Test-Path -LiteralPath $sigs)) { Add-Coverage 'Loki' 'Uebersprungen' 'Signaturen fehlen (Tools\Loki\signature-base).'; return }
    $ziel = $Ziel
    # Lokis eigene Logdatei wird zeilenweise geschrieben (Standardausgabe ist gepuffert und
    # waere bei Zeitueberschreitung leer). Format: Zeit,Host,STUFE,Modul,Meldung
    $ausgabe = Join-Path $script:FallOrdner 'Rohdaten\Loki.csv'
    $arg = @('-p', "`"$ziel`"", '--dontwait', '--noindicator', '--csv', '-l', "`"$ausgabe`"")
    if (-not $script:IstAdmin) { $arg += '--noprocscan' }
    $lauf = Invoke-HCExternesTool -Name 'Loki' -Pfad $loki -Argumente $arg -Sekunden ($LokiMinuten * 60) -Ausgabedatei (Join-Path $script:FallOrdner 'Rohdaten\Loki-Konsole.txt') -Fortschrittsdatei $ausgabe -Arbeitsordner (Split-Path $loki)
    $zeilen = @(try {
        $fs = New-Object IO.FileStream($ausgabe, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $sr = New-Object IO.StreamReader($fs)
        while ($null -ne ($zz = $sr.ReadLine())) { $zz }
        $sr.Dispose()
    } catch { })
    if (-not $zeilen.Count) { Add-Coverage 'Loki' 'Fehler' "Keine Ausgabe (Exitcode $($lauf.ExitCode)). Evtl. durch Virenschutz blockiert."; return }
    $status = if ($lauf.Zeitlimit) { 'Begrenzt' } else { 'Erfasst' }
    $umfang = if ($script:IstAdmin) { "Dateien unter $ziel und laufende Prozesse" } else { "Dateien unter $ziel (ohne Prozess-Scan, keine Adminrechte)" }
    $detail = "Loki mit signature-base ($umfang). SHA256 Werkzeug: $($lauf.SHA256)."
    if ($lauf.Zeitlimit) { $detail += " Nach $LokiMinuten min abgebrochen; nur bis dahin gescannte Dateien ausgewertet (-LokiMinuten erhoehen)." }
    $meldungen = @(foreach ($z in $zeilen) {
        $teile = $z.Split([char[]]@(','), 5)
        if ($teile.Count -lt 4) { continue }
        $stufe = $teile[2].Trim().ToUpper()
        if ($stufe -notin @('ALERT','WARNING')) { continue }
        # Logdatei: 5. Feld ist die Meldung, 4. das Loki-Modul (ohne Leerzeichen).
        $text = if ($teile.Count -ge 5 -and $teile[3] -notmatch '\s') { $teile[4] } else { ($teile[3..($teile.Count - 1)] -join ',') }
        $datei = if ($text -match 'FILE:\s*(.+?)\s+SCORE:') { $Matches[1] } elseif ($text -match 'NAME:\s*(\S+)') { "Prozess $($Matches[1])" } else { '' }
        $punkte = if ($text -match 'SCORE:\s*(\d+)') { [int]$Matches[1] } else { 0 }
        $gruende = @([regex]::Matches($text, 'REASON_\d+:\s*(.+?)(?=\s+REASON_\d+:|$)') | ForEach-Object { $_.Groups[1].Value.Trim() })
        [pscustomobject]@{ Stufe = $stufe; Datei = $datei; Score = $punkte; Gruende = ($gruende -join ' | '); Meldung = $text }
    })
    Add-Coverage 'Loki' $status $detail $meldungen.Count
    $einzel = 0
    foreach ($m in @($meldungen | Sort-Object @{ Expression = { if ($_.Stufe -eq 'ALERT') { 0 } else { 1 } } }, @{ Expression = { $_.Score }; Descending = $true })) {
        if ($einzel -ge 40) { break }
        $einzel++
        $alarm = $m.Stufe -eq 'ALERT'
        $kurz = if ($m.Gruende.Length -gt 300) { $m.Gruende.Substring(0, 297) + '...' } else { $m.Gruende }
        Add-Finding -Kategorie $Kat -Schwere $(if ($alarm) { 'Hoch' } else { 'Mittel' }) -Gewicht $(if ($alarm) { 20 } else { 4 }) `
            -Titel ("Loki {0}: {1}" -f $(if ($alarm) { 'Alarm' } else { 'Warnung' }), $m.Datei) `
            -Detail ("Score: {0}`nGruende: {1}`n`nVollstaendige Meldung: {2}" -f $m.Score, $m.Gruende, $m.Meldung) `
            -Begruendung ("Loki-Signaturtreffer (Score {0}): {1}" -f $m.Score, $kurz) `
            -ManuellePruefung 'Treffer der YARA-/Hash-Signaturen. Datei sichern (nicht ausfuehren), SHA256 bei VirusTotal pruefen. Hacktools, Keygens und Admin-Werkzeuge loesen ebenfalls aus.'
    }
    if ($meldungen.Count -gt $einzel) {
        Add-Finding -Kategorie $Kat -Schwere 'Info' -BefundTyp 'Beobachtung' -Titel "Weitere Loki-Meldungen ($($meldungen.Count - $einzel))" -Daten @($meldungen | Select-Object -Skip $einzel | Select-Object Stufe, Datei, Score, Gruende)
    }
}

function Invoke-CheckExterneTools {
    $kat = 'Externe Werkzeuge'
    if ($OhneExterneTools) { Add-Coverage 'Externe Werkzeuge' 'Uebersprungen' 'Parameter -OhneExterneTools.'; return }
    $toolOrdner = Join-Path (Split-Path -Parent $script:BasisOrdner) 'Tools'
    if (-not (Test-Path -LiteralPath $toolOrdner)) {
        Add-Coverage 'Externe Werkzeuge' 'Uebersprungen' "Ordner fehlt: $toolOrdner. Ganzen Ordner ScanITRisk kopieren."
        return
    }
    foreach ($schritt in @(@('Autoruns', 'Invoke-HCAutoruns'), @('PersistenceSniper', 'Invoke-HCPersistenceSniper'), @('Loki', 'Invoke-HCLoki'))) {
        Write-Host ("      -> {0} ..." -f $schritt[0]) -ForegroundColor Gray
        Set-HCStatus $schritt[0]
        try { & $schritt[1] -ToolOrdner $toolOrdner -Kat $kat }
        catch { Add-Coverage $schritt[0] 'Fehler' $_.Exception.Message }
    }
}
