# Modul 02: Laufende Prozesse
# Sucht nach Prozess-Masquerading, unsignierten Programmen an verdaechtigen Orten
# und laufenden Angriffs-Kommandozeilen (MITRE ATT&CK T1036, T1059).

function Invoke-CheckProzesse {
    $kat = 'Laufende Prozesse'

    $prozesse = $script:ProzessSnapshot
    if (-not $prozesse) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Prozessliste konnte nicht gelesen werden'
        return
    }

    # ---------------------------------------------------------------- Masquerading: Systemprozess-Namen ausserhalb C:\Windows
    $systemNamen = @('smss.exe','csrss.exe','wininit.exe','winlogon.exe','services.exe','lsass.exe',
                     'svchost.exe','taskhostw.exe','spoolsv.exe','dwm.exe','fontdrvhost.exe','explorer.exe')
    $windir = $env:windir.ToLower()
    foreach ($p in $prozesse) {
        $name = ([string]$p.Name).ToLower()
        if ($name -in $systemNamen -and $p.ExecutablePath) {
            if (-not $p.ExecutablePath.StartsWith($windir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel "Systemprozess-Name ausserhalb von Windows: $($p.Name) (PID $($p.ProcessId))" `
                    -Detail ("Pfad: {0}`nKommandozeile: {1}" -f $p.ExecutablePath, $p.CommandLine) `
                    -ManuellePruefung 'Ein Prozess mit Systemnamen (z.B. svchost.exe) ausserhalb von C:\Windows ist ein klassisches Malware-Tarnmuster. Datei sichern (nicht loeschen!), Hash bei VirusTotal pruefen, System vom Netz trennen.'
            }
        }
    }

    # ---------------------------------------------------------------- Mehrfaches lsass (Credential-Dumping-Tarnung)
    $lsassAnzahl = @($prozesse | Where-Object { $_.Name -ieq 'lsass.exe' }).Count
    if ($lsassAnzahl -gt 1) {
        Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel "Mehrere lsass.exe-Prozesse aktiv ($lsassAnzahl)" `
            -Detail 'Es darf nur genau eine Instanz von lsass.exe existieren.' `
            -ManuellePruefung 'Pfade beider Prozesse im Task-Manager (Details, Spalte Abbildpfad) pruefen. Zweite Instanz ist mit hoher Wahrscheinlichkeit Malware.'
    }

    # ---------------------------------------------------------------- Verdaechtige Pfade / Signaturen / Kommandozeilen
    $verdaechtigeProzesse = @()
    # Der Scan selbst und die Shell, aus der er gestartet wurde, sind kein Befund.
    $eigeneKette = @(Get-VorfahrenPids $prozesse)
    foreach ($p in $prozesse) {
        $pfad = $p.ExecutablePath
        if (-not $pfad) { continue }
        $verd = Test-VerdaechtigerPfad $pfad
        $bew = Get-KommandoBewertung $p.CommandLine
        $risiko = $bew.Stufe

        if ($risiko -eq 'Hoch') {
            $eigen = [int]$p.ProcessId -in $eigeneKette
            Add-Finding -Kategorie $kat -Schwere $(if ($eigen) { 'Info' } else { 'Hoch' }) -BefundTyp $(if ($eigen) { 'Beobachtung' } else { '' }) `
                -Titel $(if ($eigen) { "Aufrufkette des Scans: $($p.Name) (PID $($p.ProcessId))" } else { "Laufender Prozess mit Angriffs-Kommandomuster: $($p.Name) (PID $($p.ProcessId))" }) `
                -Detail ("Kommandozeile: {0}" -f $p.CommandLine) `
                -Begruendung ($bew.Gruende -join '; ') `
                -ManuellePruefung 'Kodierte/versteckte PowerShell-Befehle oder Download-Kommandos in laufenden Prozessen sind hochverdaechtig. Elternprozess ermitteln (Process Explorer) und Ursprung klaeren.'
        }

        if ($verd) {
            $sig = Get-Signatur $pfad
            $verdaechtigeProzesse += [pscustomobject]@{ Name = $p.Name; PID = $p.ProcessId; Pfad = $pfad; Signatur = $sig }
            if ($sig -in @('NotSigned','HashMismatch')) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Unsignierter Prozess an verdaechtigem Ort: $($p.Name) (PID $($p.ProcessId))" `
                    -Detail ("Pfad: {0}`nSignatur: {1}`nKommandozeile: {2}" -f $pfad, $sig, $p.CommandLine) `
                    -ManuellePruefung 'Programme ohne gueltige Signatur in Temp-/Download-/Public-Ordnern sind ein starker Malware-Indikator. Hash der Datei bei VirusTotal pruefen; Datei fuer forensische Zwecke sichern.'
            }
        }
    }
    if ($verdaechtigeProzesse.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Prozesse aus benutzer-beschreibbaren Ordnern ($($verdaechtigeProzesse.Count))" `
            -Detail 'Viele legitime Apps (Teams, Discord, Updater) laufen aus AppData - signierte Eintraege sind meist unbedenklich.' `
            -ManuellePruefung 'Unsignierte oder unbekannte Eintraege einzeln pruefen.' `
            -Daten $verdaechtigeProzesse
    }

    # ---------------------------------------------------------------- Prozesse ohne lesbaren Pfad (nur mit Admin aussagekraeftig)
    if ($script:IstAdmin) {
        $ohnePfad = @($prozesse | Where-Object { -not $_.ExecutablePath -and $_.ProcessId -gt 4 -and $_.Name -notin @('Registry','Memory Compression','System','Secure System','vmmem','vmmemWSL') })
        if ($ohnePfad.Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "Prozesse ohne lesbaren Abbildpfad ($($ohnePfad.Count))" `
                -Detail 'Meist geschuetzte Systemprozesse; in seltenen Faellen versteckt sich hier ein manipulierter Prozess.' `
                -ManuellePruefung 'Namen mit bekannten Windows-Prozessen abgleichen; im Zweifel mit Process Explorer (Sysinternals) pruefen.' `
                -Daten (@($ohnePfad) | ForEach-Object { [pscustomobject]@{ Name = $_.Name; PID = $_.ProcessId } })
        }
    }

    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel ("Prozessuebersicht: {0} Prozesse gescannt" -f @($prozesse).Count) `
        -Detail 'Prozessdaten aus der fruehen Momentaufnahme inklusive Eltern-PID, Startzeit und Kommandozeile stehen in Rohdaten/Prozesse.json. PIDs koennen wiederverwendet werden.'
}
