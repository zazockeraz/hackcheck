# Modul 10: Fernzugriff & Lateral Movement
# Erkennt Werkzeuge und Konfigurationen fuer dauerhaften Fernzugriff sowie
# Umleitungen/Freigaben, die Angreifer zur Fernsteuerung und Ausbreitung nutzen
# (MITRE ATT&CK T1219, T1090, T1021, T1136).

function Invoke-CheckFernzugriff {
    $kat = 'Fernzugriff & Lateral Movement'

    # ---------------------------------------------------------------- Fernwartungs-/RAT-Software erkennen
    # Dual-use: legitime Fernwartung ODER von Angreifern (v.a. Support-Scam) missbraucht.
    $fernTools = @(
        'anydesk','teamviewer','ultraviewer','rustdesk','vnc','tightvnc','ultravnc','tigervnc',
        'radmin','ammyy','remoteutilities','remote utilities','supremo','aeroadmin','dwservice',
        'screenconnect','connectwise','splashtop','logmein','gotoassist','atera','ninjarmm','syncro',
        'dameware','zoho assist','iperius remote','getscreen','ngrok','chisel','frp ','netsupport'
    )
    $muster = ($fernTools | ForEach-Object { [regex]::Escape($_) }) -join '|'

    # a) Installierte Programme
    $gefundenInstalliert = @()
    foreach ($uninst in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                         'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                         'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        foreach ($app in (Get-ItemProperty $uninst -ErrorAction SilentlyContinue)) {
            if ($app.DisplayName -and $app.DisplayName -match "(?i)($muster)") {
                $gefundenInstalliert += [pscustomobject]@{ Name = $app.DisplayName; Version = $app.DisplayVersion; Herausgeber = $app.Publisher; Installiert = $app.InstallDate }
            }
        }
    }
    if ($gefundenInstalliert.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Fernwartungs-/Fernzugriffssoftware installiert ($($gefundenInstalliert.Count))" `
            -Detail 'Solche Programme erlauben die vollstaendige Fernsteuerung des Rechners.' `
            -ManuellePruefung 'ENTSCHEIDEND: Haben Sie diese Software selbst installiert und nutzen sie bewusst? Wenn nein - besonders nach einem Anruf von angeblichem "Microsoft-Support" - ist das ein KRITISCHER Befund: sofort deinstallieren, Rechner vom Netz trennen, Passwoerter aendern.' `
            -Daten $gefundenInstalliert
    }

    # b) Laufende Prozesse dieser Tools
    $laufende = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "(?i)($muster)" } |
        ForEach-Object { [pscustomobject]@{ Name = $_.Name; PID = $_.ProcessId; Pfad = $_.ExecutablePath } })
    if ($laufende.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Fernzugriffs-Programm laeuft aktuell ($($laufende.Count))" `
            -ManuellePruefung 'Ein aktiver Fernzugriffsprozess bedeutet, dass gerade jemand zugreifen KOENNTE. Wenn nicht von Ihnen gestartet: sofort beenden und Rechner vom Netz trennen.' `
            -Daten $laufende
    }

    # c) Als Dienst installierte Fernzugriffstools (unbeaufsichtigter Zugang!)
    $fernDienste = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { ($_.Name + ' ' + $_.DisplayName + ' ' + $_.PathName) -match "(?i)($muster)" } |
        ForEach-Object { [pscustomobject]@{ Dienst = $_.Name; Anzeige = $_.DisplayName; Start = $_.StartMode; Status = $_.State } })
    if ($fernDienste.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Fernzugriffstool als Dienst eingerichtet ($($fernDienste.Count))" `
            -Detail 'Als Dienst laeuft das Tool dauerhaft im Hintergrund und erlaubt unbeaufsichtigten Zugriff - auch ohne angemeldeten Benutzer.' `
            -ManuellePruefung 'Bewusst als unbeaufsichtigten Zugang eingerichtet? Sonst kritisch. Support-Scammer richten AnyDesk/TeamViewer gern als Dienst mit Autostart ein.' `
            -Daten $fernDienste
    }

    # ---------------------------------------------------------------- netsh Portproxy (Pivoting/Tunnel)
    $ppRaw = (netsh interface portproxy show all 2>$null) -join "`n"
    if ($ppRaw -match '\d+\s+\d+\.\d+\.\d+\.\d+|Connect') {
        $ppZeilen = @($ppRaw -split "`n" | Where-Object { $_ -match '^\s*\d' })
        if ($ppZeilen.Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Portweiterleitung (netsh portproxy) konfiguriert" `
                -Detail $ppRaw.Trim() `
                -ManuellePruefung 'Portproxy leitet Verbindungen weiter und wird zum Tunneln/Pivoting durch Angreifer genutzt. Wenn nicht selbst eingerichtet: entfernen mit "netsh interface portproxy reset".' `
                -Daten $ppZeilen
        }
    }

    # ---------------------------------------------------------------- Eingehende Firewall-Regeln (Allow) fuer fremde Programme
    # Direkt aus der Registry gelesen (die Get-NetFirewall*-Cmdlets sind extrem langsam).
    # Regelformat: "v2.xx|Action=Allow|Active=TRUE|Dir=In|App=C:\...\prog.exe|Name=...|..."
    $verdRegeln = @()
    $alleFirewallRegeln = @()
    foreach ($fwKey in @('HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules',
                       'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules')) {
        $fwProps = Get-ItemProperty $fwKey -ErrorAction SilentlyContinue
        if (-not $fwProps) { continue }
        foreach ($p in $fwProps.PSObject.Properties) {
            if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $regel = [string]$p.Value
            $quelle = if ($fwKey -like '*\Policies\*') { 'Gruppenrichtlinie' } else { 'Lokal' }
            $inventar = ConvertFrom-HCFirewallRegistryRule -Id $p.Name -Wert $regel -Quelle $quelle
            if ($inventar) { $alleFirewallRegeln += $inventar }
            if ($regel -notmatch '(?i)\|Action=Allow\|' -or $regel -notmatch '(?i)\|Dir=In\|' -or $regel -notmatch '(?i)\|Active=TRUE\|') { continue }
            if ($regel -notmatch '(?i)\|App=([^|]+)\|') { continue }
            $prog = [Environment]::ExpandEnvironmentVariables($Matches[1])
            $sig = Get-Signatur $prog
            if ($sig -in @('NotSigned','HashMismatch')) {
                $name = if ($regel -match '(?i)\|Name=([^|]+)\|') { $Matches[1] } else { $p.Name }
                $verdRegeln += [pscustomobject]@{ RegelId=$p.Name; Regel = $name; Quelle=$quelle; Programm = $prog; Signatur = $sig; LokalePorts=$inventar.LokalePorts; Protokoll=$inventar.Protokoll }
            }
        }
    }
    Write-JsonArtifact (Join-Path $script:FallOrdner 'FirewallRegeln.json') ([pscustomobject]@{
        SchemaVersion=2; Computer=$env:COMPUTERNAME; ErfasstUTC=[datetime]::UtcNow.ToString('o'); Regeln=$verdRegeln
        Hinweis='Registry-Inventar aktivierter eingehender Allow-Regeln. Keine Aussage ueber tatsaechliche Port-Erreichbarkeit oder vollstaendige effektive Policy. Verwaltung liest aktuelle Regeln erneut.'
    })
    Add-Coverage 'Firewall-Regelinventar' 'Begrenzt' 'Registry-Inventar aus lokalem Store und Policies. Effektive Policy, dynamische Quellen und Netzwerk-Erreichbarkeit sind dadurch nicht vollstaendig abgebildet.' $alleFirewallRegeln.Count
    # Je Programm ein Befund (TCP-/UDP-Varianten derselben Freigabe zusammengefasst).
    foreach ($gruppe in @($verdRegeln | Group-Object Programm)) {
        $regeln = @($gruppe.Group)
        $lokal = @($regeln | Where-Object Quelle -eq 'Lokal')
        $aktionsId = if ($lokal.Count) { $lokal[0].RegelId } else { '' }
        $sig = $regeln[0].Signatur
        $schwere = if ($sig -eq 'HashMismatch' -or (Test-VerdaechtigerPfad $gruppe.Name)) { 'Hoch' } else { 'Mittel' }
        $namen = (@($regeln | ForEach-Object { $_.Regel } | Select-Object -Unique) -join ', ')
        Add-Finding -Kategorie $kat -Schwere $schwere -BefundTyp 'Indikator' -FirewallRegelId $aktionsId `
            -Titel "Auffaellige Firewall-Freigabe: $namen" `
            -Detail ("Programm: {0}`nSignatur: {1}`nRegeln: {2}. Eingehende Allow-Regel fuer ein unsigniertes oder signaturveraendertes Programm. Legitime Anwendungen koennen ebenfalls treffen; Herkunft pruefen." -f $gruppe.Name, $sig, $regeln.Count) `
            -Begruendung $(if ($schwere -eq 'Hoch') { "Eingehende Freigabe fuer Programm mit Signatur '$sig' bzw. aus benutzerbeschreibbarem Ordner - so oeffnen Hintertueren Ports." } else { "Eingehende Freigabe fuer unsigniertes Programm ($sig); oft legitime Tools, Herkunft pruefen." }) `
            -ManuellePruefung 'Mit Start-Firewall-Verwalten.bat diese Regel pruefen und bei Bedarf deaktivieren oder loeschen. Gruppenrichtlinien sind dort nicht bearbeitbar.' `
            -Daten $regeln
    }

    # ---------------------------------------------------------------- SMB-Freigaben (nicht-standard)
    $shares = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('ADMIN$','IPC$','print$') -and $_.Name -notmatch '^[A-Z]\$$' })
    if ($shares.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Nicht-standardmaessige Dateifreigaben ($($shares.Count))" `
            -ManuellePruefung 'Jede Freigabe pruefen: Bewusst eingerichtet? Unbekannte Freigaben (v.a. auf ganze Laufwerke oder Benutzerordner) koennen zum Datenabfluss dienen. Zugriffsrechte mit "Get-SmbShareAccess" pruefen.' `
            -Daten (@($shares) | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Pfad = $_.Path; Beschreibung = $_.Description } })
    }

    # ---------------------------------------------------------------- Aktive Remote-Sessions
    $smbSessions = @(Get-SmbSession -ErrorAction SilentlyContinue)
    if ($smbSessions.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Aktive eingehende SMB-Sitzungen ($($smbSessions.Count))" `
            -ManuellePruefung 'Jemand greift gerade per Dateifreigabe auf diesen Rechner zu. Client-Adressen pruefen - unbekannte Gegenstellen sind verdaechtig.' `
            -Daten (@($smbSessions) | ForEach-Object { [pscustomobject]@{ Client = $_.ClientComputerName; Benutzer = $_.ClientUserName; Sitzung = $_.SessionId } })
    }
    # Interaktive/RDP-Sitzungen via quser
    $quser = @(quser 2>$null)
    if ($quser.Count -gt 1) {
        $sessionZeilen = @($quser | Select-Object -Skip 1)
        $rdpSession = @($sessionZeilen | Where-Object { $_ -match '(?i)rdp-tcp' })
        if ($rdpSession.Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Aktive RDP-Sitzung(en) gefunden ($($rdpSession.Count))" `
                -ManuellePruefung 'Es ist gerade jemand per Remotedesktop angemeldet. Wenn Sie das nicht selbst sind: sofort trennen und Passwort aendern.' `
                -Daten $sessionZeilen
        }
    }

    # ---------------------------------------------------------------- Statische Routen (ungewoehnliche Umleitungen)
    $routen = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.DestinationPrefix -notin @('0.0.0.0/0') -and $_.DestinationPrefix -notmatch '^(224\.|255\.|127\.)' -and $_.Publish -eq 'No' } )
    # nur manuell hinzugefuegte, ungewoehnliche Hostrouten sind interessant
    $manuelleRouten = @($routen | Where-Object { $_.DestinationPrefix -match '/32$' })
    if ($manuelleRouten.Count -gt 0) {
        $prefixe = @($manuelleRouten | ForEach-Object { $_.DestinationPrefix })
        $prefListe = ($prefixe | ForEach-Object { "'$_'" }) -join ','
        $viewCmd = "Get-NetRoute -DestinationPrefix $prefListe | Format-List DestinationPrefix,NextHop,InterfaceAlias,RouteMetric,Protocol,Store; Get-NetIPConfiguration | Format-List InterfaceAlias,IPv4DefaultGateway"
        $fixCmd  = ($prefixe | ForEach-Object { "Remove-NetRoute -DestinationPrefix '$_' -Confirm:`$false" }) -join '; '
        Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "Spezifische statische Hostrouten vorhanden ($($manuelleRouten.Count))" `
            -ManuellePruefung 'Selten, aber Umleitungen einzelner Ziele koennen Traffic zu einem Angreifer lenken. Pruefen: Ist der NextHop Ihr normales Gateway (dann meist harmlos, oft per DHCP/Option 121 vom Router gepusht) oder eine fremde IP (dann verdaechtig)? Protocol=NetMgmt + Store=ActiveStore = nicht dauerhaft am PC gespeichert, kommt vom Router.' `
            -ViewTyp 'Befehl' -ViewZiel $viewCmd `
            -FixBefehl $fixCmd -FixBeschreibung 'Entfernt die statischen Hostrouten. Hinweis: Werden sie per DHCP vom Router gepusht, kommen sie nach Neustart/ipconfig /renew zurueck - dann im Router-Webinterface (DHCP-Optionen) entfernen.' `
            -Daten (@($manuelleRouten) | ForEach-Object { [pscustomobject]@{ Ziel = $_.DestinationPrefix; NextHop = $_.NextHop } })
    }
}
