# Strukturierte Ereignisauswertung ohne sprachabhaengige Message-Regexe.
# Gleichartige Ereignisse werden zu einem Befund zusammengefasst (Anzahl, erstes/letztes
# Auftreten, alle Belegreferenzen), damit wiederholte Updates oder Konfigurationsaenderungen
# die wirklich relevanten Spuren nicht ueberdecken.
$script:EventPruefHinweis = 'Quelle, Computer, UTC-Zeit, RecordId und Felder mit autorisierten Aenderungen abgleichen. Original-XML steht in Ereignisse.jsonl. Ein Ereignis allein beweist keinen unbefugten Zugriff.'

function Add-EventFinding {
    param($Event, [string]$Schwere, [string]$Titel, [string]$Detail, [string]$Typ = 'Indikator', [string]$Begruendung = '', [int]$Gewicht = -1)
    Add-Finding -Kategorie 'Ereignisprotokolle' -Schwere $Schwere -Titel $Titel -BefundTyp $Typ `
        -Detail $Detail -EreignisZeitUTC $Event.ZeitUTC -BelegReferenzen @($Event.Referenz) `
        -ManuellePruefung $script:EventPruefHinweis -Begruendung $Begruendung -Gewicht $Gewicht `
        -Daten ([pscustomobject]@{ ZeitUTC=$Event.ZeitUTC; Computer=$Event.Computer; Kanal=$Event.Kanal; EreignisId=$Event.EreignisId; RecordId=$Event.RecordId; Referenz=$Event.Referenz; Felder=($Event.Daten | ConvertTo-Json -Compress -Depth 6) })
}

function Group-HCEvents {
    # Gruppiert Ereignisse stabil nach einem Schluessel; Reihenfolge nach erstem Auftreten.
    param([object[]]$Events, [scriptblock]$Schluessel)
    $gruppen = [ordered]@{}
    foreach ($e in @($Events | Where-Object { $_ } | Sort-Object ZeitUTC)) {
        $k = [string](& $Schluessel $e)
        if (-not $gruppen.Contains($k)) { $gruppen[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $gruppen[$k].Add($e)
    }
    foreach ($k in $gruppen.Keys) { [pscustomobject]@{ Schluessel = $k; Events = $gruppen[$k].ToArray() } }
}

function Add-EventGroupFinding {
    param([object[]]$Events, [string]$Schwere, [string]$Titel, [string]$Detail, [string]$Typ = 'Indikator',
          [string]$Begruendung = '', [int]$Gewicht = -1, [string[]]$Felder = @())
    $liste = @($Events | Where-Object { $_ } | Sort-Object ZeitUTC)
    if (-not $liste.Count) { return }
    $erstes = $liste[0].ZeitUTC; $letztes = $liste[-1].ZeitUTC
    $zeitraum = if ($liste.Count -eq 1) { "1 Ereignis ($letztes UTC)." } else { "$($liste.Count) Ereignisse, erstes $erstes, letztes $letztes UTC." }
    $zeilen = @($liste | Select-Object -Last 50 | ForEach-Object {
        $row = [ordered]@{ ZeitUTC = $_.ZeitUTC; EreignisId = $_.EreignisId; RecordId = $_.RecordId; Referenz = $_.Referenz }
        foreach ($f in $Felder) { $row[$f] = [string]$_.Daten[$f] }
        [pscustomobject]$row
    })
    Add-Finding -Kategorie 'Ereignisprotokolle' -Schwere $Schwere -Titel $Titel -BefundTyp $Typ `
        -Detail ("$zeitraum $Detail").Trim() -EreignisZeitUTC $letztes -BelegReferenzen @($liste | ForEach-Object { $_.Referenz }) `
        -ManuellePruefung $script:EventPruefHinweis -Begruendung $Begruendung -Gewicht $Gewicht -Daten $zeilen
}

function Get-TextHash {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-','') }
    finally { $sha.Dispose() }
}

function Get-DefenderBedrohungsklasse {
    # Grobe Einordnung ueber das sprachunabhaengige Praefix des Bedrohungsnamens.
    param([string]$Name)
    if ($Name -match '^(?i)(Ransom|Backdoor|PWS|Exploit|TrojanSpy|Spyware|Behavior):' -or $Name -match '(?i)mimikatz|cobalt|meterpreter') { return 'Schwer' }
    if ($Name -match '^(?i)(HackTool|PUA|PUADlManager|PUAMiner|Program|App|Adware|BrowserModifier|SoftwareBundler|Misleading|RemoteAccess|Tool|MonitoringTool):') { return 'Gering' }
    return 'Mittel'
}

function Find-LoginCorrelation {
    param([object[]]$Fehler, [object[]]$Erfolge)
    $gruppen = @{}
    foreach ($e in $Fehler) {
        $d = $e.Daten
        if (-not $d.IpAddress -or $d.IpAddress -in @('-','127.0.0.1','::1') -or -not $d.TargetUserName) { continue }
        $key = ConvertTo-Json -InputObject @($e.Quelle,$e.Computer,$d.IpAddress,$d.TargetDomainName,$d.TargetUserName,$d.LogonType) -Compress
        if (-not $gruppen.ContainsKey($key)) { $gruppen[$key] = New-Object 'System.Collections.Generic.List[object]' }
        $gruppen[$key].Add($e)
    }
    foreach ($e in $Erfolge) {
        $d = $e.Daten
        if ($d.LogonType -notin @('3','10')) { continue }
        $key = ConvertTo-Json -InputObject @($e.Quelle,$e.Computer,$d.IpAddress,$d.TargetDomainName,$d.TargetUserName,$d.LogonType) -Compress
        if (-not $gruppen.ContainsKey($key)) { continue }
        $zeit = [datetimeoffset]::Parse($e.ZeitUTC)
        $vorher = @($gruppen[$key] | Where-Object {
            $delta = ($zeit - [datetimeoffset]::Parse($_.ZeitUTC)).TotalMinutes
            $delta -ge 0 -and $delta -le 10
        })
        if ($vorher.Count -ge 5) {
            Add-Finding -Kategorie 'Ereignisprotokolle' -Schwere 'Hoch' -BefundTyp 'Indikator' -Gewicht 20 `
                -Titel "Erfolgreiche Anmeldung nach $($vorher.Count) Fehlversuchen in 10 Minuten" `
                -Begruendung "Erst $($vorher.Count) Fehlversuche, dann Erfolg von $($d.IpAddress) fuer $($d.TargetUserName) - typisch fuer erratene Passwoerter." `
                -Detail "Computer: $($e.Computer); Konto: $($d.TargetDomainName)\$($d.TargetUserName); Quelle: $($d.IpAddress); LogonType: $($d.LogonType). Gleiche Quelle, Zielkonto und Anmeldeart. Moeglicher erfolgreicher Rateversuch; Tippfehler oder Dienste mit alten Passwoertern sind ebenfalls moeglich." `
                -EreignisZeitUTC $e.ZeitUTC -BelegReferenzen (@($vorher | ForEach-Object { $_.Referenz }) + @($e.Referenz)) `
                -ManuellePruefung 'Anmeldung mit betroffener Person und IT abgleichen; folgende Prozessstarts, Dienste und Kontenaenderungen in der Zeitleiste pruefen. Begrenzte Logabfragen koennen Korrelationen verpassen.'
        }
    }
}

function Invoke-CheckEreignisse {
    if ($OhneEreignisprotokolle) {
        Add-Coverage 'Ereignisprotokolle' 'Uebersprungen' 'Parameter -OhneEreignisprotokolle.'
        return
    }
    $secProvider = 'Microsoft-Windows-Security-Auditing'
    $sicherheit = @(Read-ForensicEvents 'Security' @(1102) 'Microsoft-Windows-Eventlog')
    $sicherheit += @(Read-ForensicEvents 'Security' @(4719,4720,4722,4724,4732,4698,4702,4697) $secProvider)
    foreach ($e in $sicherheit) {
        switch ($e.EreignisId) {
            1102 { Add-EventFinding $e 'Hoch' 'Security-Protokoll geleert' 'Moegliche Spurenbeseitigung; ausfuehrendes Konto und Wartungsvorgaenge pruefen.' -Begruendung 'Angreifer loeschen Protokolle, um Spuren zu verwischen.' -Gewicht 20 }
            4719 { Add-EventFinding $e 'Mittel' 'Audit-Richtlinie geaendert' 'Kann Sichtbarkeit reduzieren; Aenderung und Gruppenrichtlinien pruefen.' -Begruendung 'Abgeschaltete Protokollierung verbirgt spaetere Aktivitaet.' }
            4720 { Add-EventFinding $e 'Mittel' 'Benutzerkonto erstellt' 'Ersteller, Zielkonto und Freigabe pruefen.' -Begruendung "Neues Konto '$($e.Daten.TargetUserName)' durch '$($e.Daten.SubjectUserName)'." }
            4722 { Add-EventFinding $e 'Mittel' 'Benutzerkonto aktiviert' 'Regulaere Aktivierung oder Wiederverwendung eines alten Kontos moeglich.' -Begruendung "Konto '$($e.Daten.TargetUserName)' aktiviert." }
            4724 { Add-EventFinding $e 'Mittel' 'Passwort-Zuruecksetzung versucht' 'Ereignis beschreibt einen Versuch; Audit-Ergebnis im XML pruefen.' -Begruendung "Passwort von '$($e.Daten.TargetUserName)' durch '$($e.Daten.SubjectUserName)'." }
            4732 { if ($e.Daten.TargetSid -eq 'S-1-5-32-544') { Add-EventFinding $e 'Hoch' 'Mitglied zur lokalen Administratorengruppe hinzugefuegt' 'An Gruppen-SID erkannt; MemberSid und SubjectUserName pruefen.' -Begruendung "Neues Admin-Mitglied $($e.Daten.MemberSid) - typischer Schritt zur Rechteausweitung." -Gewicht 15 } }
        }
    }
    foreach ($g in @(Group-HCEvents @($sicherheit | Where-Object { $_.EreignisId -in 4698,4702 }) { param($e) $e.Daten.TaskName })) {
        Add-EventGroupFinding $g.Events 'Mittel' "Geplante Aufgabe erstellt oder geaendert: $($g.Schluessel)" 'TaskContent im XML enthaelt Aktionen und Konto; legitime Updater erzeugen ebenfalls diese Ereignisse.' -Felder @('SubjectUserName') `
            -Begruendung 'Geplante Aufgaben sind ein haeufiger Persistenzweg.'
    }
    foreach ($g in @(Group-HCEvents @($sicherheit | Where-Object { $_.EreignisId -eq 4697 }) { param($e) "$($e.Daten.ServiceName)|$($e.Daten.ServiceFileName)" })) {
        Add-EventGroupFinding $g.Events 'Mittel' "Dienst installiert (Security): $($g.Events[0].Daten.ServiceName)" "Dienstpfad: $($g.Events[0].Daten.ServiceFileName). Installation abgleichen." -Felder @('SubjectUserName') `
            -Begruendung 'Neue Dienste sind ein haeufiger Persistenzweg.'
    }
    $fehl = @(Read-ForensicEvents 'Security' @(4625) $secProvider)
    $erfolg = @(Read-ForensicEvents 'Security' @(4624) $secProvider)
    if ($fehl.Count -ge 10) {
        Add-Finding -Kategorie 'Ereignisprotokolle' -Schwere 'Mittel' -BefundTyp 'Indikator' `
            -Titel "Fehlgeschlagene Anmeldungen im Zeitfenster: $($fehl.Count) erfasst" `
            -Detail 'Fehlversuche koennen Rateversuche oder Konfigurationsfehler sein. Bei erreichtem Abfragelimit ist die Anzahl nur eine Untergrenze.' `
            -Begruendung "$($fehl.Count) fehlgeschlagene Anmeldungen; Rateversuche moeglich." `
            -BelegReferenzen @($fehl | ForEach-Object { $_.Referenz }) `
            -ManuellePruefung 'Zeitleiste nach QuellIP, Konto und Zeit gruppieren. Kein Beleg fuer eine erfolgreiche Kompromittierung.'
    }
    foreach ($g in @(Group-HCEvents @($erfolg | Where-Object { $_.Daten.LogonType -eq '10' }) { param($e) "$($e.Daten.TargetDomainName)\$($e.Daten.TargetUserName)|$($e.Daten.IpAddress)" })) {
        $d = $g.Events[0].Daten
        Add-EventGroupFinding $g.Events 'Mittel' "Erfolgreiche Remotedesktop-Anmeldung: $($d.TargetDomainName)\$($d.TargetUserName) von $($d.IpAddress)" 'RemoteInteractive-Logon belegt; Autorisierung anhand Konto, Quelle und Zeitpunkt klaeren.' -Felder @('IpAddress','TargetUserName') `
            -Begruendung 'Fernanmeldung per RDP; nur unauffaellig, wenn bekannt und gewollt.'
    }
    Find-LoginCorrelation -Fehler $fehl -Erfolge $erfolg
    foreach ($e in @(Read-ForensicEvents 'System' @(104) 'Microsoft-Windows-Eventlog')) {
        Add-EventFinding $e 'Hoch' 'Ereignisprotokoll geleert (System)' 'Kanal und Benutzer pruefen; Wartung kann die Ursache sein.' -Begruendung "Protokoll '$($e.Daten.Channel)' geleert - moegliche Spurenbeseitigung." -Gewicht 15
    }

    # Neue Dienste: je Dienst und Pfad ein Befund; Bewertung ueber Pfad, Kommando und Signatur.
    foreach ($g in @(Group-HCEvents @(Read-ForensicEvents 'System' @(7045) 'Service Control Manager') { param($e) "$($e.Daten.ServiceName)|$($e.Daten.ImagePath)" })) {
        $d = $g.Events[0].Daten
        $cmd = [string]$d.ImagePath
        $bew = Get-KommandoBewertung $cmd
        $verd = Test-VerdaechtigerPfad $cmd
        $sig = 'Nicht geprueft (EVTX-Modus)'
        if (-not $EreignisDateien) { $sig = Get-Signatur (Get-PfadAusKommando $cmd) }
        if ($bew.Stufe -eq 'Hoch' -or ($verd -and $sig -ne 'Valid')) {
            $schwere = 'Hoch'
            $grund = if ($bew.Stufe -eq 'Hoch') { 'Dienstbefehl: ' + ($bew.Gruende -join '; ') } else { "Dienstprogramm an typischem Malware-Ort, Signatur: $sig" }
        } elseif ($sig -eq 'Valid' -and -not $verd) {
            $schwere = 'Niedrig'; $grund = 'Gueltig signiertes Programm an ueblichem Ort; vermutlich Softwareinstallation oder Update.'
        } else {
            $schwere = 'Mittel'; $grund = "Signatur: $sig" + $(if ($verd) { '; Pfad in benutzerbeschreibbarem Ordner' } else { '' })
        }
        Add-EventGroupFinding $g.Events $schwere "Neuer Dienst: $($d.ServiceName)" "Dienstpfad: $cmd. Signatur der aktuellen Datei: $sig. Mit Softwareinstallation und Administratoraktivitaeten abgleichen." `
            -Begruendung $grund -Felder @('ServiceType','StartType','AccountName')
    }

    # Defender: Erkennungen mit Schutzaktionen ueber die Detection ID verknuepfen.
    $defender = @(Read-ForensicEvents 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5001,5007) 'Microsoft-Windows-Windows Defender')
    $erfolgreich = @{}; $fehlgeschlagen = @{}
    foreach ($e in $defender) {
        $id = [string]$e.Daten.'Detection ID'
        if (-not $id) { continue }
        if ($e.EreignisId -eq 1117 -and ([string]$e.Daten.'Error Code' -in @('', '0x00000000', '0'))) { $erfolgreich[$id] = $true }
        if ($e.EreignisId -in 1118,1119) { $fehlgeschlagen[$id] = $true }
    }
    $erkennungen = @($defender | Where-Object { $_.EreignisId -in 1116,1117,1118,1119 })
    foreach ($g in @(Group-HCEvents $erkennungen { param($e) "$($e.Daten.'Threat Name')|$((([string]$e.Daten.Path) -split ';')[0])" })) {
        $funde = @($g.Events | Where-Object EreignisId -eq 1116)
        $ids = @($g.Events | ForEach-Object { [string]$_.Daten.'Detection ID' } | Where-Object { $_ } | Select-Object -Unique)
        $d = $g.Events[0].Daten
        $name = [string]$d.'Threat Name'
        $pfad = (([string]$d.Path) -split ';')[0]
        $klasse = Get-DefenderBedrohungsklasse $name
        $fehler = @($ids | Where-Object { $fehlgeschlagen.ContainsKey($_) }).Count
        $offen = if ($ids.Count) { @($ids | Where-Object { -not $erfolgreich.ContainsKey($_) }).Count } else { 1 }
        $felder = @('Threat Name','Severity Name','Category Name','Action Name','Error Code','Detection ID','Process Name','Path')
        if ($fehler -gt 0) {
            Add-EventGroupFinding $g.Events 'Hoch' "Defender-Schutzaktion fehlgeschlagen: $name" "Pfad: $pfad. Fehler und betroffene Bedrohung im Originalereignis pruefen. Die Erkennung belegt nicht zwingend eine Ausfuehrung." -Felder $felder `
                -Begruendung "Defender hat '$name' gefunden, konnte die Bedrohung aber nicht entfernen." -Gewicht 30
        } elseif (-not $funde.Count) {
            Add-EventGroupFinding $g.Events 'Info' "Defender-Schutzaktion protokolliert: $name" "Pfad: $pfad. Aktion ohne zugehoerige Erkennung im Zeitfenster." -Typ 'Beobachtung' -Felder $felder
        } elseif ($offen -gt 0) {
            Add-EventGroupFinding $g.Events 'Hoch' "Defender hat eine Bedrohung erkannt - keine erfolgreiche Schutzaktion belegt: $name" "Pfad: $pfad. Erkennung belegt einen Fund, nicht zwingend Ausfuehrung. Ressource, Erkennungszeit und nachfolgende Aktion pruefen." -Felder $felder `
                -Begruendung "Defender meldet '$name', eine erfolgreiche Quarantaene/Entfernung ist im Zeitfenster nicht protokolliert." -Gewicht $(if ($klasse -eq 'Gering') { 10 } else { 25 })
        } else {
            $gw = switch ($klasse) { 'Gering' { 1 } 'Schwer' { 8 } default { 4 } }
            Add-EventGroupFinding $g.Events $(if ($klasse -eq 'Gering') { 'Niedrig' } else { 'Mittel' }) "Defender hat eine Bedrohung erkannt und behandelt: $name" "Pfad: $pfad. Erkennung belegt einen Fund, nicht zwingend Ausfuehrung. Alle $($ids.Count) Erkennung(en) wurden laut Defender erfolgreich behandelt (Quarantaene/Entfernung)." -Felder $felder `
                -Begruendung "Schadsoftware '$name' war auf dem System und wurde von Defender entfernt. Pruefen, ob sie vorher ausgefuehrt wurde (Ausfuehrungsspuren, Process Name)." -Gewicht $gw
        }
    }
    $echtzeit = @($defender | Where-Object EreignisId -eq 5001)
    if ($echtzeit.Count) {
        Add-EventGroupFinding $echtzeit 'Mittel' 'Defender-Echtzeitschutz deaktiviert (Ereignis)' 'Mit Wartung und eingesetztem AV-Produkt abgleichen.' -Begruendung 'Schadsoftware schaltet den Virenschutz gern ab.'
    }
    $konfig = @($defender | Where-Object EreignisId -eq 5007)
    if ($konfig.Count) {
        Add-EventGroupFinding $konfig 'Info' 'Defender-Konfiguration geaendert' 'Alter und neuer Wert stehen in den Rohdaten (Old Value / New Value). Viele Aenderungen sind regulaer (Signatur- und Plattformupdates).' -Typ 'Beobachtung' -Felder @('Old Value','New Value')
        $ausschluss = @($konfig | Where-Object { ([string]$_.Daten.'New Value') -match '(?i)\\Exclusions\\' })
        if ($ausschluss.Count) {
            Add-EventGroupFinding $ausschluss 'Mittel' 'Defender-Ausschluss hinzugefuegt oder geaendert (Ereignis)' 'Neue Ausnahmen pruefen: Wer hat sie angelegt und warum?' -Felder @('New Value') `
                -Begruendung 'Ausnahmen im Virenschutz werden von Schadsoftware genutzt, um unentdeckt zu bleiben.'
        }
    }

    # PowerShell-Skriptbloecke: mehrteilige Bloecke ueber die ScriptBlockId zusammensetzen,
    # danach identische Inhalte zusammenfassen.
    $bloecke = @{}
    foreach ($e in @(Read-ForensicEvents 'Microsoft-Windows-PowerShell/Operational' @(4104) 'Microsoft-Windows-PowerShell')) {
        $id = [string]$e.Daten.ScriptBlockId
        if (-not $id) { $id = 'ohne-id-' + $e.Referenz }
        if (-not $bloecke.ContainsKey($id)) { $bloecke[$id] = New-Object 'System.Collections.Generic.List[object]' }
        $bloecke[$id].Add($e)
    }
    $treffer = New-Object 'System.Collections.Generic.List[object]'
    foreach ($id in @($bloecke.Keys)) {
        $teile = @($bloecke[$id] | Sort-Object { [int]$_.Daten.MessageNumber })
        $text = ($teile | ForEach-Object { [string]$_.Daten.ScriptBlockText }) -join ''
        $bew = Get-KommandoBewertung $text
        if ($bew.Stufe -ne 'Hoch') { continue }
        $hash = Get-TextHash $text
        foreach ($t in $teile) {
            $t | Add-Member -NotePropertyName HCHash -NotePropertyValue $hash -Force
            $t | Add-Member -NotePropertyName HCGruende -NotePropertyValue ($bew.Gruende -join '; ') -Force
            $treffer.Add($t)
        }
    }
    foreach ($g in @(Group-HCEvents $treffer.ToArray() { param($e) $e.HCHash })) {
        $pfade = @($g.Events | ForEach-Object { [string]$_.Daten.Path } | Where-Object { $_ } | Select-Object -Unique)
        $ort = if ($pfade.Count) { 'Skriptdatei: ' + ($pfade -join ', ') + '.' } else { 'Interaktiv oder ohne Dateipfad ausgefuehrt.' }
        Add-EventGroupFinding $g.Events 'Hoch' 'PowerShell-Skriptblock mit auffaelligem Befehlsmuster' "$ort Heuristik; auch legitime Skripte treffen. Text, ScriptBlockId und Path pruefen. Mehrteilige Bloecke wurden fuer die Bewertung zusammengesetzt." `
            -Felder @('ScriptBlockId','MessageNumber','MessageTotal','Path') -Begruendung $g.Events[0].HCGruende
    }

    $prozessStarts = @(Read-ForensicEvents 'Security' @(4688) $secProvider | Where-Object { (Get-KommandoRisiko ([string]$_.Daten.CommandLine)) -eq 'Hoch' })
    foreach ($g in @(Group-HCEvents $prozessStarts { param($e) $e.Daten.CommandLine })) {
        $d = $g.Events[0].Daten
        Add-EventGroupFinding $g.Events 'Hoch' "Prozessstart mit auffaelliger Kommandozeile (4688): $(([string]$d.NewProcessName -split '\\')[-1])" 'Elternprozess, Zielprozess und Konto pruefen. Kommandozeilen sind nur bei entsprechendem Auditing verfuegbar.' `
            -Felder @('NewProcessName','ParentProcessName','SubjectUserName','CommandLine') -Begruendung ((Get-KommandoBewertung ([string]$d.CommandLine)).Gruende -join '; ')
    }
    $sysmonStarts = @(Read-ForensicEvents 'Microsoft-Windows-Sysmon/Operational' @(1,3,11,13,22,23,26) 'Microsoft-Windows-Sysmon' | Where-Object { $_.EreignisId -eq 1 -and (Get-KommandoRisiko ([string]$_.Daten.CommandLine)) -eq 'Hoch' })
    foreach ($g in @(Group-HCEvents $sysmonStarts { param($e) $e.Daten.CommandLine })) {
        $d = $g.Events[0].Daten
        Add-EventGroupFinding $g.Events 'Hoch' "Sysmon-Prozessstart mit auffaelliger Kommandozeile: $(([string]$d.Image -split '\\')[-1])" 'ProcessGuid, ParentProcessGuid, Hashes und Netzwerkereignisse in der Zeitleiste abgleichen.' `
            -Felder @('Image','ParentImage','User','CommandLine') -Begruendung ((Get-KommandoBewertung ([string]$d.CommandLine)).Gruende -join '; ')
    }
    $null = @(Read-ForensicEvents 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' @(21,22,24,25) 'Microsoft-Windows-TerminalServices-LocalSessionManager')
    Add-Finding -Kategorie 'Ereignisprotokolle' -Schwere 'Info' -BefundTyp 'Beobachtung' `
        -Titel "Ereignis-Zeitleiste: $($script:Zeitleiste.Count) Datensaetze" `
        -Detail 'Ereignisse.jsonl: Original-XML und Referenzen; Zeitleiste.json/CSV: UTC-sortiert. Abdeckung.json: Abfragelimits, Fehler und leere Abfragen. Sysmon wird nur gelesen.'
}
