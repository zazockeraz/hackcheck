# Modul 03: Netzwerk
# Prueft aktive Verbindungen, Listener, hosts-Datei, Proxy-/PAC-Einstellungen und
# DNS-Server auf Hijacking und Command-and-Control-Indikatoren (T1071, T1090, T1565).

function Invoke-CheckNetzwerk {
    $kat = 'Netzwerk'

    # Prozess-Zuordnung fuer PIDs
    $prozMap = @{}
    foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        $prozMap[[int]$p.ProcessId] = $p
    }
    function Get-ProzInfo([int]$ProzId) {
        if ($prozMap.ContainsKey($ProzId)) {
            $p = $prozMap[$ProzId]
            return [pscustomobject]@{ Name = $p.Name; Pfad = $p.ExecutablePath }
        }
        return [pscustomobject]@{ Name = "PID $ProzId"; Pfad = $null }
    }

    # ---------------------------------------------------------------- Listener
    $listener = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
    $listenerTab = @()
    foreach ($l in $listener) {
        $pi = Get-ProzInfo ([int]$l.OwningProcess)
        $listenerTab += [pscustomobject]@{ LokaleAdresse = $l.LocalAddress; Port = $l.LocalPort; Prozess = $pi.Name; Pfad = $pi.Pfad }
        if ($pi.Pfad -and (Test-VerdaechtigerPfad $pi.Pfad)) {
            $sig = Get-Signatur $pi.Pfad
            if ($sig -ne 'Valid') {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Unsignierter Prozess lauscht auf Port $($l.LocalPort): $($pi.Name)" `
                    -Detail ("Pfad: {0}`nSignatur: {1}`nAdresse: {2}:{3}" -f $pi.Pfad, $sig, $l.LocalAddress, $l.LocalPort) `
                    -ManuellePruefung 'Ein lauschender Port kann eine Backdoor sein (Angreifer verbindet sich von aussen). Programm identifizieren; wenn unbekannt: Datei-Hash bei VirusTotal pruefen und System vom Netz nehmen.'
            }
        }
    }
    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Alle lauschenden TCP-Ports ($($listenerTab.Count))" `
        -ManuellePruefung 'Jeden Listener einem bekannten Dienst zuordnen. Unerklaerbare Ports (v.a. auf 0.0.0.0) genauer pruefen: "netstat -abno" als Admin zeigt Details.' `
        -Daten ($listenerTab | Sort-Object Port)

    # ---------------------------------------------------------------- Ausgehende Verbindungen
    $verbindungen = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' })
    $c2Ports = @(4444, 5555, 6666, 6667, 1337, 31337, 12345, 54321)
    $verbTab = @()
    foreach ($v in $verbindungen) {
        $pi = Get-ProzInfo ([int]$v.OwningProcess)
        $verbTab += [pscustomobject]@{ Ziel = "$($v.RemoteAddress):$($v.RemotePort)"; Prozess = $pi.Name; Pfad = $pi.Pfad }
        if ([int]$v.RemotePort -in $c2Ports) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Verbindung zu typischem C2-/Backdoor-Port $($v.RemotePort)" `
                -Detail ("Ziel: {0}:{1}`nProzess: {2}`nPfad: {3}" -f $v.RemoteAddress, $v.RemotePort, $pi.Name, $pi.Pfad) `
                -ManuellePruefung 'Ziel-IP recherchieren (z.B. abuseipdb.com, virustotal.com). Diese Ports werden haeufig von Fernsteuerungs-Malware (Meterpreter, RATs) genutzt, aber auch von legitimen Spezialanwendungen.'
        }
        if ($pi.Pfad -and (Test-VerdaechtigerPfad $pi.Pfad)) {
            $sig = Get-Signatur $pi.Pfad
            if ($sig -in @('NotSigned','HashMismatch')) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Unsignierter Prozess mit aktiver Internetverbindung: $($pi.Name)" `
                    -Detail ("Ziel: {0}:{1}`nPfad: {2}`nSignatur: {3}" -f $v.RemoteAddress, $v.RemotePort, $pi.Pfad, $sig) `
                    -ManuellePruefung 'Unsignierte Programme aus Temp/AppData mit Internetverbindung sind ein starker Hinweis auf Malware mit C2-Kanal. Ziel-IP recherchieren, Datei-Hash pruefen.'
            }
        }
    }
    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Aktive ausgehende Verbindungen ($($verbTab.Count))" `
        -ManuellePruefung 'Unbekannte Ziel-IPs stichprobenartig recherchieren (whois, abuseipdb.com). Auffaellig: dauerhafte Verbindungen unbekannter Prozesse zu auslaendischen Servern.' `
        -Daten ($verbTab | Sort-Object Prozess)

    # ---------------------------------------------------------------- hosts-Datei
    $hostsPfad = Join-Path $env:windir 'System32\drivers\etc\hosts'
    if (Test-Path $hostsPfad) {
        $aktiveZeilen = @(Get-Content $hostsPfad -ErrorAction SilentlyContinue |
            Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })
        if ($aktiveZeilen.Count -gt 0) {
            $kritischeDomains = '(?i)(google|microsoft|windowsupdate|defender|kaspersky|avira|avast|bitdefender|eset|norton|mcafee|paypal|bank|sparkasse|volksbank|comdirect|ing-diba|amazon|ebay|facebook|instagram|apple|icloud|login|signin)'
            $kritisch = @($aktiveZeilen | Where-Object { $_ -match $kritischeDomains })
            if ($kritisch.Count -gt 0) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'hosts-Datei leitet sicherheitsrelevante Domains um' `
                    -Detail 'Umleitungen von Banken-, Login-, Update- oder Antivirus-Domains in der hosts-Datei sind ein klassisches Hijacking (Phishing / Update-Blockade).' `
                    -ManuellePruefung ('Datei pruefen: {0}. Nicht selbst angelegte Eintraege entfernen (als Admin mit Editor oeffnen).' -f $hostsPfad) `
                    -ViewTyp 'Datei' -ViewZiel $hostsPfad `
                    -FixBefehl ("notepad `"$hostsPfad`"") -FixBeschreibung 'Oeffnet die hosts-Datei zum manuellen Pruefen/Entfernen der Eintraege (bewusst KEIN automatisches Loeschen - hosts wird auch legitim genutzt). Editor als Administrator noetig, um zu speichern.' `
                    -Daten $kritisch
            }
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "hosts-Datei enthaelt $($aktiveZeilen.Count) aktive Eintraege" `
                -ManuellePruefung 'Jeden Eintrag pruefen: Selbst angelegt (z.B. fuer Entwicklung/Adblocking)? Unerklaerliche Eintraege sind ein Hijacking-Indikator.' `
                -Daten $aktiveZeilen
        }
    }

    # ---------------------------------------------------------------- Proxy- und PAC-Einstellungen
    $inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet) {
        $isPfad = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        if ($inet.ProxyEnable -eq 1 -and $inet.ProxyServer) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "System-Proxy ist aktiv: $($inet.ProxyServer)" `
                -Detail 'Ein Proxy kann saemtlichen Browser-Verkehr mitlesen/umleiten.' `
                -ManuellePruefung 'Wurde der Proxy bewusst konfiguriert (Firma, VPN-Software, Fiddler)? Unbekannte Proxys (v.a. 127.0.0.1 mit fremdem Port oder externe IPs) deuten auf Traffic-Interception hin. Pruefen unter: Einstellungen > Netzwerk > Proxy.' `
                -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty '$isPfad' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL" `
                -FixBefehl "Set-ItemProperty -Path '$isPfad' -Name ProxyEnable -Value 0" -FixBeschreibung 'Deaktiviert den benutzerweiten Proxy (ProxyEnable=0). Browser ggf. neu starten.'
        }
        if ($inet.AutoConfigURL) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Automatisches Proxy-Skript (PAC) konfiguriert: $($inet.AutoConfigURL)" `
                -Detail 'PAC-Skripte koennen den gesamten Web-Verkehr selektiv ueber Angreifer-Server umleiten - beliebte Banking-Trojaner-Technik.' `
                -ManuellePruefung 'URL pruefen: Gehoert sie zur eigenen Firma/zum eigenen Setup? Fremde oder kryptische URLs sind ein starker Hijacking-Indikator. Entfernen unter: Einstellungen > Netzwerk > Proxy > Setupskript.' `
                -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty '$isPfad' | Select-Object AutoConfigURL" `
                -FixBefehl "Remove-ItemProperty -Path '$isPfad' -Name AutoConfigURL" -FixBeschreibung 'Entfernt die automatische Proxy-Konfigurations-URL (PAC).'
        }
    }
    $winhttp = (netsh winhttp show proxy 2>$null) -join ' '
    if ($winhttp -and $winhttp -notmatch '(?i)(direkter zugriff|direct access)') {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel 'WinHTTP-Systemproxy ist gesetzt' `
            -Detail $winhttp.Trim() `
            -ManuellePruefung 'WinHTTP-Proxy betrifft Systemdienste (inkl. Windows Update). Pruefen mit "netsh winhttp show proxy"; Zuruecksetzen (falls unerwuenscht) mit "netsh winhttp reset proxy" als Admin.'
    }

    # ---------------------------------------------------------------- DNS-Server
    $bekanntePublicDns = @('8.8.8.8','8.8.4.4','1.1.1.1','1.0.0.1','9.9.9.9','149.112.112.112','208.67.222.222','208.67.220.220')
    $dnsServer = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { $_.ServerAddresses } | Select-Object -Unique | Where-Object { $_ })
    $fremdeDns = @($dnsServer | Where-Object {
        ($_ -notmatch '^(10\.|192\.168\.|127\.|169\.254\.)') -and
        ($_ -notmatch '^172\.(1[6-9]|2[0-9]|3[01])\.') -and
        ($_ -notin $bekanntePublicDns)
    })
    if ($fremdeDns.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Unbekannte oeffentliche DNS-Server konfiguriert: $($fremdeDns -join ', ')" `
            -Detail 'Manipulierte DNS-Server koennen beliebige Webseiten auf Phishing-Kopien umleiten (DNS-Hijacking).' `
            -ManuellePruefung 'DNS-Server-IP recherchieren: Gehoert sie zum eigenen Provider/VPN? Unbekannte DNS-Server in den Adaptereinstellungen zuruecksetzen. Auch den Router pruefen (DNS-Einstellungen im Router-Webinterface)!' `
            -ViewTyp 'Befehl' -ViewZiel 'Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,ServerAddresses' `
            -FixBefehl 'Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses }' `
            -FixBeschreibung 'Setzt die DNS-Server aller Adapter auf automatisch (DHCP) zurueck. WICHTIG: Danach auch die DNS-Einstellungen im Router pruefen - Router-Hijacking bleibt sonst bestehen.' `
            -Daten $dnsServer
    } else {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'DNS-Server unauffaellig' -Daten $dnsServer `
            -ManuellePruefung 'Zusaetzlich die DNS-Einstellungen im Router pruefen - Router-Hijacking sieht ein lokaler Scan nicht.'
    }
}
