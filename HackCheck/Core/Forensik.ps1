# Gemeinsame Erfassung, Herkunftsnachweise und Untersuchungsgrenzen (PowerShell 5.1).
function Write-JsonArtifact {
    param([string]$Pfad, $Objekt)
    $json = ConvertTo-Json -InputObject $Objekt -Depth 16
    [IO.File]::WriteAllText($Pfad, $json, (New-Object Text.UTF8Encoding($false)))
}

function Add-Coverage {
    param([string]$Quelle, [string]$Status, [string]$Detail, [int]$Anzahl = 0)
    $script:Abdeckung.Add([pscustomobject]@{
        Quelle = $Quelle; Status = $Status; Anzahl = $Anzahl; Detail = $Detail
        ErfasstUTC = [datetime]::UtcNow.ToString('o')
    })
}

function Initialize-Forensik {
    $script:Abdeckung = New-Object 'System.Collections.Generic.List[object]'
    $script:Zeitleiste = New-Object 'System.Collections.Generic.List[object]'
    $script:EventKeys = @{}
    $script:EventQuellen = @{}
    $script:UntersuchungsId = [guid]::NewGuid().ToString()
    $name = 'HackCheck_{0}_{1}_{2}' -f $env:COMPUTERNAME, $script:Start.ToString('yyyyMMdd_HHmmss'), $script:UntersuchungsId.Substring(0,8)
    $script:FallOrdner = Join-Path ([IO.Path]::GetFullPath($ReportVerzeichnis)) $name
    New-Item -ItemType Directory -Path $script:FallOrdner -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $script:FallOrdner 'Rohdaten') -ErrorAction Stop | Out-Null
    [IO.File]::WriteAllText((Join-Path $script:FallOrdner 'Ereignisse.jsonl'), '', (New-Object Text.UTF8Encoding($false)))
    $quellen = @(Get-Item -LiteralPath (Join-Path $script:BasisOrdner 'Invoke-HackCheck.ps1'))
    $quellen += Get-Item -LiteralPath (Join-Path $script:BasisOrdner 'Firewall-Verwalten.ps1') -ErrorAction Stop
    foreach ($ordner in @('Core','Modules','Signaturen')) {
        $quellen += @(Get-ChildItem -LiteralPath (Join-Path $script:BasisOrdner $ordner) -File -ErrorAction Stop)
    }
    $hashes = @(foreach ($datei in $quellen) {
        [pscustomobject]@{ Datei = $datei.FullName.Substring($script:BasisOrdner.Length).TrimStart('\'); SHA256 = (Get-FileHash -LiteralPath $datei.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
    })
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Werkzeug.json') $hashes
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Untersuchung.json') ([pscustomobject]@{
        SchemaVersion = 2; UntersuchungsId = $script:UntersuchungsId; FallId = $FallId
        Werkzeug = "HackCheck $script:Version"; BeginnUTC = $script:Start.ToUniversalTime().ToString('o')
        AnalyseComputer = $env:COMPUTERNAME; Benutzer = "$env:USERDOMAIN\$env:USERNAME"
        Zeitzone = [TimeZoneInfo]::Local.Id; PowerShell = $PSVersionTable.PSVersion.ToString()
        Prozess64Bit = [Environment]::Is64BitProcess; Administrator = $script:IstAdmin
        Modus = $(if ($EreignisDateien) { 'EVTX-Analyse' } else { 'Live-Triage' })
        SeitUTC = $Seit.ToUniversalTime().ToString('o'); BisUTC = $Bis.ToUniversalTime().ToString('o')
        MaxEreignisseProAbfrage = $MaxEreignisse; EVTXExport = [bool]$SichereEreignisprotokolle
        Hinweis = 'Live-Erfassung veraendert fluechtige Daten und erzeugt eigene Betriebssystemspuren. Keine Datentraeger- oder RAM-Abbildung. Systemuhr nicht unabhaengig verifiziert.'
    })
}

function Save-Snapshot {
    param([string]$Name, [scriptblock]$Abfrage)
    try {
        $werte = @(& $Abfrage)
        Write-JsonArtifact (Join-Path $script:FallOrdner "Rohdaten\$Name.json") $werte
        Add-Coverage $Name 'Erfasst' 'Momentaufnahme; nachfolgende Aenderungen sind nicht enthalten.' $werte.Count
        return ,$werte
    } catch {
        Add-Coverage $Name 'Fehler' $_.Exception.Message
        return ,@()
    }
}

function Save-VolatileEvidence {
    # Vor den langsameren Pruefungen erfassen; keine Namensaufloesung / Netzabfragen.
    $script:ProzessSnapshot = Save-Snapshot 'Prozesse' {
        Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine,
            @{n='StartUTC';e={if ($_.CreationDate) {$_.CreationDate.ToUniversalTime().ToString('o')}}}
    }
    $null = Save-Snapshot 'TCP' { Get-NetTCPConnection -ErrorAction Stop | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess }
    $null = Save-Snapshot 'UDP' { Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess }
    $null = Save-Snapshot 'DNSCache' { Get-DnsClientCache -ErrorAction Stop | Select-Object Entry,Name,Data,Type,Status,TimeToLive }
    $null = Save-Snapshot 'Dienste' { Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,DisplayName,PathName,StartMode,State,StartName,ProcessId }
    Add-Coverage 'Benutzerprofile' 'Begrenzt' 'HKCU, Browser und Office beziehen sich auf das ausfuehrende Konto; fremde/nicht geladene Benutzerprofile werden nicht vollstaendig untersucht.'
}

function ConvertFrom-HackCheckEvent {
    param($Event, [string]$Quelle)
    $roh = $Event.ToXml()
    $doc = New-Object Xml.XmlDocument
    $doc.XmlResolver = $null
    $doc.LoadXml($roh)
    $sys = $doc.SelectSingleNode('/*[local-name()="Event"]/*[local-name()="System"]')
    $daten = @{}
    $nr = 0
    foreach ($node in $doc.SelectNodes('/*[local-name()="Event"]/*[local-name()="EventData"]/*[local-name()="Data"]')) {
        # Unbenannte Felder (z.B. MsiInstaller) nicht ueberschreiben, sondern durchnummerieren.
        $feld = $node.GetAttribute('Name')
        if (-not $feld) { $feld = "Data$nr" }
        $daten[$feld] = $node.InnerText
        $nr++
    }
    foreach ($node in $doc.SelectNodes('/*[local-name()="Event"]/*[local-name()="UserData"]//*[not(*)]')) {
        $daten[$node.LocalName] = $node.InnerText
    }
    $zeit = [datetimeoffset]::Parse($sys.TimeCreated.SystemTime, [Globalization.CultureInfo]::InvariantCulture)
    [pscustomobject]@{
        ZeitUTC = $zeit.UtcDateTime.ToString('o'); Computer = [string]$sys.Computer
        Kanal = [string]$sys.Channel; Provider = [string]$sys.Provider.Name
        EreignisId = [int]$Event.Id; RecordId = [long]$Event.RecordId
        Quelle = $Quelle; Daten = $daten; XML = $roh
    }
}

function Read-ForensicEvents {
    param([string]$Log, [int[]]$Ids, [string]$Provider)
    $quellen = @($Log)
    if ($EreignisDateien) { $quellen = @($EreignisDateien) }
    $result = New-Object 'System.Collections.Generic.List[object]'
    foreach ($quelle in $quellen) {
        $abfrageName = "$quelle | $Log | IDs $($Ids -join ',')"
        $filter = @{Id=$Ids; StartTime=$Seit; EndTime=$Bis; ProviderName=$Provider}
        if (-not $EreignisDateien) { $filter.LogName = $Log }
        if (-not $script:EventQuellen.ContainsKey($quelle) -and -not $EreignisDateien) {
            try {
                $info = Get-WinEvent -ListLog $Log -ErrorAction Stop
                if (-not $info.IsEnabled) { Add-Coverage "$Log (Kanal)" 'Begrenzt' 'Kanal ist deaktiviert. Vorhandene historische Daten werden weiterhin abgefragt.' }
                if ($info.RecordCount -gt 0) {
                    $aeltestes = Get-WinEvent -LogName $Log -Oldest -MaxEvents 1 -ErrorAction Stop
                    $detail = 'Aeltestes verfuegbares Ereignis UTC: ' + $aeltestes.TimeCreated.ToUniversalTime().ToString('o') + '; Kanalmodus: ' + $info.LogMode + '; aktiv: ' + $info.IsEnabled
                    $state = if ($aeltestes.TimeCreated -gt $Seit) { 'Begrenzt' } else { 'Erfasst' }
                    Add-Coverage "$Log (Aufbewahrung)" $state $detail ([int][Math]::Min($info.RecordCount,[int]::MaxValue))
                } else { Add-Coverage "$Log (Aufbewahrung)" 'Begrenzt' 'Kanal enthaelt keine Ereignisse; keine historische Abdeckung belegbar.' }
            } catch { Add-Coverage "$Log (Kanalmetadaten)" 'Fehler' $_.Exception.Message }
        }
        $script:EventQuellen[$quelle] = $true
        try {
            if ($EreignisDateien) {
                # ProviderName im FilterHashtable wird gegen lokale Publisher aufgeloest.
                # XPath funktioniert auch ohne installierten Sysmon/anderen Quell-Provider.
                # Kanal und Provider stammen ausschliesslich aus der festen Modulliste.
                if ($Provider.Contains("'") -or $Log.Contains("'")) { throw 'Ungueltiger interner Ereignisfilter.' }
                $idFilter = ($Ids | ForEach-Object { 'EventID=' + $_ }) -join ' or '
                $vonUTC = $Seit.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
                $bisUTC = $Bis.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
                $xpath = "*[System[Provider[@Name='$Provider'] and Channel='$Log' and ($idFilter) and TimeCreated[@SystemTime >= '$vonUTC' and @SystemTime <= '$bisUTC']]]"
                $events = @(Get-WinEvent -Path $quelle -FilterXPath $xpath -MaxEvents ($MaxEreignisse + 1) -ErrorAction Stop)
            } else {
                $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents ($MaxEreignisse + 1) -ErrorAction Stop)
            }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                Add-Coverage $abfrageName 'KeineTreffer' 'Keine passenden Ereignisse im Zeitfenster. Dies belegt weder aktiviertes Auditing noch vollstaendige Aufbewahrung.'
            } else { Add-Coverage $abfrageName 'Fehler' $_.Exception.Message }
            continue
        }
        $status = 'Erfasst'; $detail = 'Neueste passende Ereignisse im angefragten Zeitfenster.'
        if ($events.Count -gt $MaxEreignisse) {
            $status = 'Begrenzt'; $detail = "Limit $MaxEreignisse erreicht; aeltere Treffer fehlen. Zeitfenster verkleinern oder -MaxEreignisse erhoehen."
        }
        Add-Coverage $abfrageName $status $detail ([Math]::Min($events.Count,$MaxEreignisse))
        foreach ($event in ($events | Select-Object -First $MaxEreignisse)) {
            try {
                $e = ConvertFrom-HackCheckEvent $event $quelle
                if ($e.Kanal -ne $Log -or $e.Provider -ne $Provider) { continue }
                # Die Quelle gehoert zur Identitaet: ueberlappende Exporte bleiben unterscheidbar.
                $key = "$quelle|$($e.Computer)|$($e.Kanal)|$($e.RecordId)|$($e.ZeitUTC)"
                if ($script:EventKeys.ContainsKey($key)) { continue }
                $script:EventKeys[$key] = $true
                $e | Add-Member -NotePropertyName Referenz -NotePropertyValue ('EVT-{0:D7}' -f ($script:EventKeys.Count))
                [IO.File]::AppendAllText((Join-Path $script:FallOrdner 'Ereignisse.jsonl'), ((ConvertTo-Json -InputObject $e -Depth 10 -Compress) + [Environment]::NewLine), (New-Object Text.UTF8Encoding($false)))
                $script:Zeitleiste.Add([pscustomobject]@{
                    ZeitUTC=$e.ZeitUTC; Computer=$e.Computer; Kanal=$e.Kanal; EreignisId=$e.EreignisId
                    RecordId=$e.RecordId; Referenz=$e.Referenz; Quelle=$e.Quelle
                    Konto=([string]$e.Daten.TargetUserName); QuellIP=([string]$e.Daten.IpAddress)
                    Beschreibung=($e.Daten | ConvertTo-Json -Compress -Depth 5)
                })
                $result.Add($e)
            } catch { Add-Coverage $abfrageName 'Fehler' ("Ereignis konnte nicht archiviert/ausgewertet werden: " + $_.Exception.Message) }
        }
    }
    return $result.ToArray()
}

function Export-EventEvidence {
    if (-not $SichereEreignisprotokolle -or $EreignisDateien) { return }
    $von = $Seit.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
    $bisZeit = $Bis.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
    $query = "*[System[TimeCreated[@SystemTime >= '$von' and @SystemTime <= '$bisZeit']]]"
    foreach ($log in @($script:EventQuellen.Keys)) {
        $datei = Join-Path $script:FallOrdner ('Rohdaten\' + ($log -replace '[^a-zA-Z0-9-]', '_') + '.evtx')
        try {
            $ausgabe = & "$env:SystemRoot\System32\wevtutil.exe" epl $log $datei "/q:$query" /ow:false 2>&1
            if ($LASTEXITCODE -ne 0) { throw "wevtutil Exitcode ${LASTEXITCODE}: $ausgabe" }
            if (-not (Test-Path -LiteralPath $datei -PathType Leaf)) { throw 'Exportdatei fehlt.' }
            Add-Coverage "EVTX: $log" 'Erfasst' 'Native Ereigniskopie fuer das Zeitfenster; unabhaengig vom Abfragelimit. Kein vollstaendiger Kanalexport.'
        } catch { Add-Coverage "EVTX: $log" 'Fehler' $_.Exception.Message }
    }
}

function Complete-ForensicArtifacts {
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Abdeckung.json') $script:Abdeckung.ToArray()
    $timeline = @($script:Zeitleiste | Sort-Object ZeitUTC,Computer,RecordId)
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Zeitleiste.json') $timeline
    # Tabellenzellen neutralisieren, damit aus Angreiferdaten keine Excel-Formeln werden.
    $csv = @($timeline | ForEach-Object {
        $row = [ordered]@{}
        foreach ($p in $_.PSObject.Properties) {
            $v = [string]$p.Value
            if ($v -match '^\s*[=+@-]' -or $v -match '^[\t\r\n]') { $v = "'" + $v }
            $row[$p.Name] = $v
        }
        [pscustomobject]$row
    })
    if ($csv.Count) { $csv | Export-Csv -LiteralPath (Join-Path $script:FallOrdner 'Zeitleiste.csv') -NoTypeInformation -Encoding UTF8 -ErrorAction Stop }
    else { [IO.File]::WriteAllText((Join-Path $script:FallOrdner 'Zeitleiste.csv'), '"ZeitUTC","Computer","Kanal","EreignisId","RecordId","Referenz","Quelle","Konto","QuellIP","Beschreibung"' + [Environment]::NewLine) }
}

function Write-EvidenceManifest {
    param([string]$Ordner)
    $dateien = @(Get-ChildItem -LiteralPath $Ordner -Recurse -File -ErrorAction Stop | Where-Object { $_.Name -ne 'Manifest.json' } | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{ Pfad=$_.FullName.Substring($Ordner.Length).TrimStart('\'); Bytes=$_.Length; SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
    })
    Write-JsonArtifact (Join-Path $Ordner 'Manifest.json') ([pscustomobject]@{
        SchemaVersion=1; ErstelltUTC=[datetime]::UtcNow.ToString('o'); Algorithmus='SHA256'; Dateien=$dateien
        Hinweis='Integritaetsvergleich, keine digitale Signatur. Manifest-Hash separat auf vertrauenswuerdigem Medium verwahren; Manipulation vor Erfassung wird nicht erkannt.'
    })
}
