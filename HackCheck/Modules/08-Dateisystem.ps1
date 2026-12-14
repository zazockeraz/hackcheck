# Modul 08: Dateisystem
# Sucht nach kuerzlich abgelegten ausfuehrbaren Dateien an Malware-typischen Orten
# und nach versteckten Alternate Data Streams (MITRE ATT&CK T1564.004, T1105).

function Invoke-CheckDateisystem {
    $kat = 'Dateisystem'
    Add-Coverage 'Dateisystem' 'Begrenzt' 'Stichprobe mit Alters-, Tiefen- und Dateilimits; keine vollstaendige Datentraegeranalyse.'
    $stichtag = (Get-Date).AddDays(-30)
    $exeEndungen = @('.exe', '.dll', '.scr', '.com')
    $skriptEndungen = @('.vbs', '.js', '.jse', '.hta', '.ps1', '.bat', '.cmd', '.wsf')

    # Robuste, fehlertolerante Datei-Enumeration: faengt auch ABBRECHENDE
    # "Zugriff verweigert"-Ausnahmen ab (z.B. geschuetzte Ordner unter Adminrechten)
    # und folgt keinen Verzeichnis-Verknuepfungen (Junctions -> keine Endlosschleifen).
    function Get-DateienSicher {
        param([string]$Wurzel, [int]$MaxTiefe, [int]$Limit = 400)
        $ergebnis = New-Object System.Collections.Generic.List[object]
        $zuBesuchen = New-Object System.Collections.Generic.Queue[object]
        $zuBesuchen.Enqueue([pscustomobject]@{ Pfad = $Wurzel; Tiefe = 0 })
        while ($zuBesuchen.Count -gt 0 -and $ergebnis.Count -lt $Limit) {
            $akt = $zuBesuchen.Dequeue()
            $eintraege = $null
            try {
                $eintraege = [System.IO.DirectoryInfo]::new($akt.Pfad).EnumerateFileSystemInfos()
            } catch { continue }   # Zugriff verweigert o.ae. -> Ordner ueberspringen
            try {
                foreach ($e in $eintraege) {
                    if ($ergebnis.Count -ge $Limit) { break }
                    $istReparse = ($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
                    if ($e -is [System.IO.DirectoryInfo]) {
                        if (-not $istReparse -and $akt.Tiefe -lt $MaxTiefe) {
                            $zuBesuchen.Enqueue([pscustomobject]@{ Pfad = $e.FullName; Tiefe = $akt.Tiefe + 1 })
                        }
                    } elseif ($e -is [System.IO.FileInfo] -and -not $istReparse) {
                        $ergebnis.Add($e)
                    }
                }
            } catch { continue }   # Enumeration mittendrin abgebrochen -> Rest ueberspringen
        }
        return $ergebnis
    }

    $suchOrte = @(
        @{ Pfad = $env:TEMP; Tiefe = 2 }
        @{ Pfad = (Join-Path $env:LOCALAPPDATA 'Temp'); Tiefe = 2 }
        @{ Pfad = (Join-Path $env:USERPROFILE 'Downloads'); Tiefe = 1 }
        @{ Pfad = 'C:\Users\Public'; Tiefe = 3 }
        @{ Pfad = $env:ProgramData; Tiefe = 2 }
        @{ Pfad = 'C:\PerfLogs'; Tiefe = 2 }
    )

    $funde = @()
    foreach ($ort in ($suchOrte | Sort-Object { $_.Pfad } -Unique)) {
        if (-not $ort.Pfad -or -not (Test-Path $ort.Pfad)) { continue }
        $dateien = @(Get-DateienSicher -Wurzel $ort.Pfad -MaxTiefe $ort.Tiefe -Limit 400 |
            Where-Object { ($_.Extension -in ($exeEndungen + $skriptEndungen)) -and $_.LastWriteTime -gt $stichtag } |
            Select-Object -First 150)
        foreach ($d in $dateien) {
            $istExe = $d.Extension -in $exeEndungen
            $sig = if ($istExe) { Get-Signatur $d.FullName } else { 'Skript' }
            $funde += [pscustomobject]@{
                Datei = $d.FullName
                Geaendert = $d.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                GroesseKB = [math]::Round($d.Length / 1KB, 1)
                Signatur = $sig
            }
            if ($istExe -and $sig -in @('NotSigned','HashMismatch') -and $d.FullName -match '(?i)\\(temp|public|perflogs)\\') {
                Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Unsignierte ausfuehrbare Datei in $([System.IO.Path]::GetDirectoryName($d.FullName))" `
                    -Detail ("Datei: {0}`nGeaendert: {1}`nSignatur: {2}" -f $d.FullName, $d.LastWriteTime, $sig) `
                    -ManuellePruefung 'Herkunft klaeren: Gehoert die Datei zu einer bekannten Installation? SHA256-Hash bilden (Get-FileHash) und bei virustotal.com pruefen. Viele Installer legen legitime Dateien in Temp ab - das Alter und der Kontext entscheiden.'
            }
        }
    }
    if ($funde.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Neue ausfuehrbare Dateien/Skripte (30 Tage) an ueberwachten Orten: $($funde.Count)" `
            -ManuellePruefung 'Liste durchsehen: Zeitpunkte mit eigenen Installationen abgleichen. Dateien, die zu keiner bekannten Aktion passen, per Hash bei VirusTotal pruefen.' `
            -Daten ($funde | Sort-Object Geaendert -Descending)
    }

    # ---------------------------------------------------------------- Alternate Data Streams
    $adsOrte = @((Join-Path $env:USERPROFILE 'Downloads'), $env:TEMP, 'C:\Users\Public')
    $adsFunde = @()
    $adsGeprueft = 0
    foreach ($ort in ($adsOrte | Select-Object -Unique)) {
        if (-not $ort -or -not (Test-Path $ort)) { continue }
        $adsDateien = @(Get-DateienSicher -Wurzel $ort -MaxTiefe 1 -Limit 300)
        foreach ($d in $adsDateien) {
            $adsGeprueft++
            # Stream-Enumeration einzeln absichern: manche System-/gesperrten Dateien
            # werfen unter Adminrechten eine abbrechende "Zugriff verweigert"-Ausnahme.
            try {
                $streams = @(Get-Item -LiteralPath $d.FullName -Stream * -ErrorAction Stop |
                    Where-Object { $_.Stream -notin @(':$DATA', 'Zone.Identifier', 'SmartScreen') })
            } catch { continue }
            foreach ($s in $streams) {
                $adsFunde += [pscustomobject]@{ Datei = $d.FullName; Stream = $s.Stream; GroesseBytes = $s.Length }
            }
        }
    }
    if ($adsFunde.Count -gt 0) {
        $grosse = @($adsFunde | Where-Object { $_.GroesseBytes -gt 10KB })
        $schwere = if ($grosse.Count -gt 0) { 'Hoch' } else { 'Mittel' }
        Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Versteckte Alternate Data Streams gefunden ($($adsFunde.Count))" `
            -Detail 'In NTFS-Datenstroemen koennen komplette Programme unsichtbar in harmlosen Dateien versteckt werden.' `
            -ManuellePruefung 'Inhalt anzeigen mit: Get-Content <Datei> -Stream <Streamname>. Grosse Streams (>10 KB) mit ausfuehrbarem Inhalt sind hochverdaechtig.' `
            -Daten $adsFunde
    } else {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Alternate-Data-Stream-Pruefung unauffaellig ($adsGeprueft Dateien geprueft)"
    }
}
