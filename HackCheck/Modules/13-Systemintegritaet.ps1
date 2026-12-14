# Modul 13: Treiber & Systemintegritaet
# Prueft die Kernel-Treiber (Rootkit-Oberflaeche), das Loeschen von Schattenkopien
# (Ransomware-Indikator), versteckte Dateien an ungewoehnlichen Orten sowie
# Zeitstempel-Manipulation (MITRE ATT&CK T1014, T1490, T1070.006).

function Invoke-CheckSystemintegritaet {
    $kat = 'Treiber & Systemintegritaet'

    # ---------------------------------------------------------------- Kernel-Treiber pruefen (Rootkit-Oberflaeche)
    $treiber = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)
    $verdTreiber = @()
    $geprueft = 0
    foreach ($t in $treiber) {
        $pfad = Get-PfadAusKommando ([string]$t.PathName)
        if (-not $pfad) { continue }
        # Nur laufende bzw. installierte Treiber ausserhalb der signierten Windows-Basis genauer pruefen
        $imSystem = $pfad.ToLower() -match '\\windows\\system32\\(drivers|driverstore)\\'
        if ($imSystem -and $t.State -ne 'Running') { continue }
        $geprueft++
        if ($geprueft -gt 400) { break }
        $sig = Get-Signatur $pfad
        # Gueltig signierte Treiber (auch legitime Anticheat-/Tool-Treiber in ProgramData)
        # sind kein Rootkit-Indikator. Nur explizit unsignierte/manipulierte melden;
        # ein laufender, nicht auffindbarer Treiber ist immerhin einen Hinweis wert.
        $istUnsigniert = $sig -in @('NotSigned','HashMismatch')
        $laeuftOhneDatei = ($sig -eq 'DateiNichtGefunden' -and $t.State -eq 'Running')
        if ($istUnsigniert -or $laeuftOhneDatei) {
            $schwere = if ($istUnsigniert -and $t.State -eq 'Running') { 'Hoch' } else { 'Mittel' }
            $verdTreiber += [pscustomobject]@{ Name = $t.Name; Status = $t.State; Start = $t.StartMode; Pfad = $pfad; Signatur = $sig }
            Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Nicht vertrauenswuerdiger Kernel-Treiber: $($t.Name)" `
                -Detail ("Pfad: {0}`nSignatur: {1}`nStatus: {2} / Start: {3}" -f $pfad, $sig, $t.State, $t.StartMode) `
                -ManuellePruefung 'Ein unsignierter/manipulierter Kernel-Treiber ist die Grundlage vieler Rootkits (laeuft mit hoechsten Rechten, kann sich verstecken). Herkunft klaeren; im Zweifel Datei-Hash bei VirusTotal pruefen. Auch "Bring Your Own Vulnerable Driver"-Angriffe nutzen echte, aber verwundbare Treiber.'
        }
    }
    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Kernel-Treiber geprueft: $geprueft (auffaellig: $($verdTreiber.Count))" `
        -Detail 'Geprueft wurden Signatur und Pfad laufender bzw. ausserhalb der Windows-Treiberbasis liegender Treiber.'

    # ---------------------------------------------------------------- Volumenschattenkopien (VSS)
    $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
    if ($script:IstAdmin) {
        if ($shadows.Count -eq 0) {
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Keine Volumenschattenkopien vorhanden' `
                -ManuellePruefung 'Fuer sich unauffaellig. Falls Sie Systemschutz/Wiederherstellungspunkte aktiviert hatten und diese fehlen: Ransomware loescht Schattenkopien gezielt (siehe auch Ereignisprotokolle nach "vssadmin delete").'
        } else {
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Volumenschattenkopien vorhanden ($($shadows.Count))" `
                -Daten (@($shadows) | ForEach-Object { [pscustomobject]@{ Erstellt = $_.InstallDate; Volume = $_.VolumeName } })
        }
    }

    # ---------------------------------------------------------------- Versteckte ausfuehrbare Dateien im Laufwerks-Root
    $rootFunde = @()
    foreach ($root in @('C:\')) {
        try {
            $rd = [System.IO.DirectoryInfo]::new($root).EnumerateFiles('*', [System.IO.SearchOption]::TopDirectoryOnly)
            foreach ($f in $rd) {
                $versteckt = ($f.Attributes -band [System.IO.FileAttributes]::Hidden) -ne 0
                if ($versteckt -and $f.Extension -in @('.exe','.dll','.bat','.cmd','.ps1','.vbs','.scr')) {
                    $rootFunde += [pscustomobject]@{ Datei = $f.FullName; Geaendert = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); Signatur = (Get-Signatur $f.FullName) }
                }
            }
        } catch { }
    }
    if ($rootFunde.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Versteckte ausfuehrbare Dateien im Laufwerks-Stammverzeichnis ($($rootFunde.Count))" `
            -Detail 'Versteckte EXE/Skripte direkt unter C:\ sind ungewoehnlich und ein moeglicher Malware-Ablageort.' `
            -ManuellePruefung 'Dateien pruefen (Herkunft, Signatur, Hash bei VirusTotal). Nicht einfach ausfuehren.' `
            -Daten $rootFunde
    }

    # ---------------------------------------------------------------- Zeitstempel-Manipulation (Timestomping) in System32
    # Angreifer setzen Aenderungsdatum ihrer Dateien auf "alt", um unauffaellig zu wirken;
    # ein verraeterisches Muster ist ein Erstellungsdatum deutlich NACH dem Aenderungsdatum.
    $tsFunde = @()
    $tsGeprueft = 0
    foreach ($ordner in @("$env:windir\System32", "$env:windir\System32\drivers")) {
        if (-not (Test-Path $ordner)) { continue }
        try {
            $dateien = [System.IO.DirectoryInfo]::new($ordner).EnumerateFiles('*.*', [System.IO.SearchOption]::TopDirectoryOnly)
            foreach ($f in $dateien) {
                if ($f.Extension -notin @('.exe','.dll','.sys')) { continue }
                $tsGeprueft++
                if ($tsGeprueft -gt 6000) { break }
                # Erstellungszeit mehr als 1 Tag NACH letzter Aenderung = klassisches Timestomping-Artefakt
                if ($f.CreationTimeUtc -gt $f.LastWriteTimeUtc.AddDays(1)) {
                    $sig = Get-Signatur $f.FullName
                    if ($sig -ne 'Valid') {
                        $tsFunde += [pscustomobject]@{ Datei = $f.Name; Erstellt = $f.CreationTime.ToString('yyyy-MM-dd'); Geaendert = $f.LastWriteTime.ToString('yyyy-MM-dd'); Signatur = $sig }
                    }
                }
            }
        } catch { }
    }
    if ($tsFunde.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Moegliche Zeitstempel-Manipulation in System32 ($($tsFunde.Count))" `
            -Detail 'Unsignierte Dateien, deren Erstellungsdatum nach dem Aenderungsdatum liegt - ein Hinweis auf manipulierte Zeitstempel (Timestomping), um alt/legitim zu wirken.' `
            -ManuellePruefung 'Dateien einzeln pruefen (Hash bei VirusTotal). Kann in seltenen Faellen auch durch Installer/Kopiervorgaenge entstehen - im Kontext bewerten.' `
            -Daten $tsFunde
    }
}
