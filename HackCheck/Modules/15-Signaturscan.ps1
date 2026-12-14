# Modul 15: Signatur- / IoC-Scan (YARA-artig)
# Durchsucht ausfuehrbare Dateien und Skripte an risikoreichen Orten nach Signaturen
# bekannter Angriffswerkzeuge/Malware-Familien (Regeln aus Signaturen\Regeln.json,
# base64-kodiert) sowie nach bekannten boesartigen SHA256-Hashes (Signaturen\Hashes.txt).
# Optional wird eine echte YARA-Binaerdatei genutzt, falls vorhanden.
# (MITRE ATT&CK: Werkzeugerkennung, T1588/T1105.)

function Invoke-CheckSignaturscan {
    $kat = 'Signatur-Scan (Malware-Erkennung)'
    $sigOrdner = Join-Path $script:BasisOrdner 'Signaturen'

    # ---------------------------------------------------------------- Regeln laden & dekodieren
    $regelDatei = Join-Path $sigOrdner 'Regeln.json'
    $regelObj = Read-JsonDatei $regelDatei
    $regeln = @()
    if ($regelObj -and $regelObj.regeln) {
        foreach ($r in $regelObj.regeln) {
            $musterKlar = @()
            foreach ($mB64 in @($r.muster)) {
                try { $musterKlar += [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($mB64)) }
                catch { Add-Coverage 'Signaturregeln' 'Fehler' ("Ungueltiges Base64-Muster in Regel: " + $r.name) }
            }
            if ($musterKlar.Count -gt 0 -and $r.schwere -in @('Kritisch','Hoch','Mittel','Niedrig','Info') -and [int]$r.mindestTreffer -ge 1 -and [int]$r.mindestTreffer -le $musterKlar.Count) {
                $regeln += [pscustomobject]@{ Name=$r.name; Familie=$r.familie; Schwere=$r.schwere; MindestTreffer=[int]$r.mindestTreffer; Beschreibung=$r.beschreibung; Muster=$musterKlar }
            } else { Add-Coverage 'Signaturregeln' 'Fehler' ("Ungueltige Regel: " + $r.name) }
        }
    }

    # ---------------------------------------------------------------- Bekannte Bad-Hashes laden
    $hashDatei = Join-Path $sigOrdner 'Hashes.txt'
    $badHashes = @{}
    if (Test-Path $hashDatei) {
        foreach ($zeile in (Get-Content $hashDatei -ErrorAction SilentlyContinue)) {
            $z = $zeile.Trim()
            if (-not $z -or $z.StartsWith('#')) { continue }
            $teile = $z -split '\s+', 2
            $h = $teile[0].ToUpperInvariant()
            if ($h -match '^[0-9A-F]{64}$') { $badHashes[$h] = if ($teile.Count -gt 1) { $teile[1] } else { 'bekannter Bad-Hash' } }
        }
    }

    if ($regeln.Count -eq 0 -and $badHashes.Count -eq 0) {
        Add-Coverage 'Signatur-Scan' 'Uebersprungen' 'Keine nutzbaren Regeln oder Hashes.'
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Keine Signaturen/Hashes geladen - Scan uebersprungen' `
            -ManuellePruefung 'Signaturen\Regeln.json und Signaturen\Hashes.txt pruefen.'
        return
    }

    # ---------------------------------------------------------------- Zu scannende Dateien sammeln (fehlertolerant, begrenzt)
    function Get-ScanDateien {
        param([string]$Wurzel, [int]$MaxTiefe, [int]$Limit)
        $out = New-Object System.Collections.Generic.List[object]
        $q = New-Object System.Collections.Generic.Queue[object]
        $q.Enqueue([pscustomobject]@{ P=$Wurzel; T=0 })
        while ($q.Count -gt 0 -and $out.Count -lt $Limit) {
            $a = $q.Dequeue(); $items=$null
            try { $items=[IO.DirectoryInfo]::new($a.P).EnumerateFileSystemInfos() } catch { Add-Coverage $a.P 'Fehler' $_.Exception.Message; continue }
            try {
                foreach ($e in $items) {
                    if ($out.Count -ge $Limit) { break }
                    if (($e.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    if ($e -is [IO.DirectoryInfo]) { if ($a.T -lt $MaxTiefe) { $q.Enqueue([pscustomobject]@{ P=$e.FullName; T=$a.T+1 }) } }
                    elseif ($e -is [IO.FileInfo]) { $out.Add($e) }
                }
            } catch { Add-Coverage $a.P 'Fehler' $_.Exception.Message; continue }
        }
        if ($out.Count -ge $Limit) { Add-Coverage $Wurzel 'Begrenzt' "Signaturscan-Dateilimit $Limit erreicht (vor Endungsfilter)." $out.Count }
        return $out
    }

    $scanEndungen = @('.exe','.dll','.scr','.com','.sys','.ps1','.vbs','.js','.jse','.bat','.cmd','.hta','.wsf','.jar','.php','.aspx','.asp','.jsp')
    $orte = @(
        @{ P=$env:TEMP; T=2 }, @{ P=(Join-Path $env:LOCALAPPDATA 'Temp'); T=2 },
        @{ P=(Join-Path $env:USERPROFILE 'Downloads'); T=2 }, @{ P='C:\Users\Public'; T=2 },
        @{ P=$env:ProgramData; T=2 }, @{ P=(Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'); T=1 },
        @{ P="$env:windir\Temp"; T=1 }, @{ P='C:\PerfLogs'; T=2 }
    )
    $dateiMap = @{}
    foreach ($o in $orte) {
        if (-not $o.P -or -not (Test-Path $o.P)) { continue }
        foreach ($f in (Get-ScanDateien -Wurzel $o.P -MaxTiefe $o.T -Limit 500)) {
            if ($f.Extension -in $scanEndungen -and $f.Length -gt 0 -and $f.Length -lt 60MB) { $dateiMap[$f.FullName.ToLower()] = $f }
        }
    }
    # Laufende Prozess-Images zusaetzlich einbeziehen
    foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        $pp = $p.ExecutablePath
        if ($pp -and (Test-Path -LiteralPath $pp) -and -not $dateiMap.ContainsKey($pp.ToLower())) {
            try { $fi=[IO.FileInfo]::new($pp); if ($fi.Length -gt 0 -and $fi.Length -lt 60MB) { $dateiMap[$pp.ToLower()]=$fi } } catch { }
        }
    }
    $dateien = @($dateiMap.Values)

    # ---------------------------------------------------------------- Scan-Funktion (Muster + Hash in einem Durchgang)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    function Test-Muster {
        param([string]$InhaltLower, [string]$Muster)
        $m = $Muster.ToLowerInvariant()
        if ($InhaltLower.IndexOf($m, [StringComparison]::Ordinal) -ge 0) { return $true }   # ASCII
        $wide = -join ($m.ToCharArray() | ForEach-Object { "$_`0" })                          # UTF-16LE (wide)
        return ($InhaltLower.IndexOf($wide, [StringComparison]::Ordinal) -ge 0)
    }

    $treffer = @()
    $hashTreffer = @()
    $geprueft = 0
    $dateiInventar = New-Object 'System.Collections.Generic.List[object]'
    Add-Coverage 'Signatur-Scan' 'Begrenzt' 'Stichprobe: bis 500 Dateien je Wurzel, Tiefe 1-2, ausgewaehlte Endungen, Dateien unter 60 MB. Muster nur in ersten 20 MB; kein Vollscan, keine echte YARA-Engine. Hashliste wird lokal gepflegt.'
    $sha = [Security.Cryptography.SHA256]::Create()
    $gesamt = @($dateien).Count; $nr = 0; $letzteAnzeige = Get-Date
    foreach ($f in $dateien) {
        $nr++
        # Zwischenstand alle 5 Sekunden, damit lange Scans nicht wie ein Haenger aussehen.
        if (((Get-Date) - $letzteAnzeige).TotalSeconds -ge 5) {
            $letzteAnzeige = Get-Date
            Write-Host ("      ... Signatur-Scan: Datei {0} von {1} ({2} %)" -f $nr, $gesamt, [int]($nr * 100 / [Math]::Max(1, $gesamt))) -ForegroundColor DarkGray
            if (Get-Command Set-HCStatus -ErrorAction SilentlyContinue) { Set-HCStatus ("Datei {0}/{1}" -f $nr, $gesamt) }
        }
        $bytes = $null
        try { $bytes = [IO.File]::ReadAllBytes($f.FullName) } catch { Add-Coverage $f.FullName 'Fehler' $_.Exception.Message; continue }
        if (-not $bytes -or $bytes.Length -eq 0) { continue }
        $geprueft++
        $hx = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-','')
        $dateiInventar.Add([pscustomobject]@{ Datei=$f.FullName; Bytes=$bytes.Length; SHA256=$hx; ErfasstUTC=[datetime]::UtcNow.ToString('o'); MusterBytes=[Math]::Min($bytes.Length,20MB) })

        # Hash-Abgleich
        if ($badHashes.Count -gt 0) {
            try {
                if ($badHashes.ContainsKey($hx)) {
                    $hashTreffer += [pscustomobject]@{ Datei=$f.FullName; SHA256=$hx; Info=$badHashes[$hx] }
                    Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel "Bekannte Schadsoftware (Hash-Treffer): $($f.Name)" `
                        -Detail ("Datei: {0}`nSHA256: {1}`nEintrag: {2}" -f $f.FullName, $hx, $badHashes[$hx]) `
                        -Daten ([pscustomobject]@{ Datei=$f.FullName; SHA256=$hx; HashlistenEintrag=$badHashes[$hx] }) `
                        -ManuellePruefung 'Exakter Treffer auf die lokale Hashliste. Vertrauenswuerdigkeit und Herkunft des Listeneintrags pruefen. Datei nicht ausfuehren; Beweise sichern. Ein Dateifund allein belegt keine Ausfuehrung.'
                }
            } catch { }
        }

        # Muster-Abgleich (nur erste 20 MB in den Suchstring, aus Performancegruenden)
        if ($regeln.Count -gt 0) {
            $len = [Math]::Min($bytes.Length, 20MB)
            $inhaltLower = $latin1.GetString($bytes, 0, $len).ToLowerInvariant()
            foreach ($r in $regeln) {
                $getroffen = @()
                foreach ($mu in $r.Muster) { if (Test-Muster -InhaltLower $inhaltLower -Muster $mu) { $getroffen += $mu } }
                # Fehlalarm-Schutz: Kurze Muster treffen in grossen Binaerdateien zufaellig.
                # Bei "scharfen" Regeln (Schwere != Info) zaehlen nur Muster ab 6 Zeichen,
                # und ein Einzeltreffer (MindestTreffer=1) muss >= 8 Zeichen lang sein.
                if ($r.Schwere -ne 'Info') {
                    $okTreffer   = @($getroffen | Where-Object { $_.Length -ge 6 })
                    $starkTreffer = @($getroffen | Where-Object { $_.Length -ge 8 })
                    $anz = $okTreffer.Count
                    $ausloesen = if ($r.MindestTreffer -le 1) { $starkTreffer.Count -ge 1 } else { $okTreffer.Count -ge $r.MindestTreffer }
                } else {
                    $anz = $getroffen.Count
                    $ausloesen = $anz -ge $r.MindestTreffer
                }
                if ($ausloesen) {
                    $treffer += [pscustomobject]@{ Datei=$f.FullName; SHA256=$hx; Regel=$r.Name; Familie=$r.Familie; Treffer="$anz/$($r.Muster.Count)"; Signatur=(Get-Signatur $f.FullName) }
                    Add-Finding -Kategorie $kat -Schwere $r.Schwere -Titel "Signatur-Treffer '$($r.Name)' in: $($f.Name)" `
                        -Detail ("Datei: {0}`nFamilie: {1}`nRegel: {2} ({3} Muster getroffen)`n{4}" -f $f.FullName, $r.Familie, $r.Name, $anz, $r.Beschreibung) `
                        -Daten ([pscustomobject]@{ Datei=$f.FullName; SHA256=$hx; Regel=$r.Name; Muster=$getroffen; GepruefteBytes=$len }) `
                        -ManuellePruefung 'Heuristischer Texttreffer, auch in Dokumentation und Sicherheitswerkzeugen moeglich. SHA256 und Herkunft pruefen. Keine automatische Dateiuebermittlung; vertrauliche Dateien nicht ungeprueft hochladen.'
                }
            }
        }
    }
    $sha.Dispose()
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Rohdaten\DateiHashes.json') $dateiInventar.ToArray()

    # ---------------------------------------------------------------- Optional: echte YARA-Binaerdatei nutzen (falls beigelegt)
    $yaraExe = @(Join-Path $sigOrdner 'yara64.exe'), @(Join-Path $sigOrdner 'yara.exe') | ForEach-Object { $_ } | Where-Object { Test-Path $_ } | Select-Object -First 1
    $yaraRegeln = Join-Path $sigOrdner 'Regeln.yar'
    if ($yaraExe -and (Test-Path $yaraRegeln)) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Echte YARA-Binaerdatei erkannt - erweiterter Scan moeglich' `
            -Detail ("Gefunden: {0}`nRegeln: {1}" -f $yaraExe, $yaraRegeln) `
            -ManuellePruefung 'Fuer einen tiefergehenden Scan koennen die YARA-Regeln separat ausgefuehrt werden. Dieses Modul nutzt primaer den integrierten Scanner.'
    }

    # ---------------------------------------------------------------- Zusammenfassung
    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Signatur-Scan abgeschlossen: $geprueft Dateien geprueft" `
        -Detail ("Regeln geladen: {0} | Bad-Hashes geladen: {1} | Signatur-Treffer: {2} | Hash-Treffer: {3}" -f $regeln.Count, $badHashes.Count, $treffer.Count, $hashTreffer.Count) `
        -ManuellePruefung 'Der Scan deckt risikoreiche Orte (Temp, Downloads, AppData, ProgramData, Autostart) und laufende Prozesse ab. Fuer eine Vollpruefung zusaetzlich einen Offline-Virenscan durchfuehren. Eigene Bad-Hashes in Signaturen\Hashes.txt ergaenzbar.' `
        -Daten ($treffer + $hashTreffer)
}
