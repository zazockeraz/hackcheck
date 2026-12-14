# Modul 06: Sicherheitskonfiguration
# Prueft, ob Schutzmechanismen abgeschaltet oder ausgehoehlt wurden - Angreifer
# deaktivieren typischerweise zuerst Defender & Co. (MITRE ATT&CK T1562, T1553).

function Invoke-CheckSicherheitskonfig {
    $kat = 'Sicherheitskonfiguration'

    # ---------------------------------------------------------------- Windows Defender Status
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp) {
        if (-not $mp.RealTimeProtectionEnabled) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'Defender-Echtzeitschutz ist DEAKTIVIERT' `
                -ManuellePruefung 'Wenn kein anderes AV-Produkt installiert ist und Sie das nicht selbst deaktiviert haben: starker Kompromittierungsindikator. Windows-Sicherheit oeffnen und aktivieren; pruefen, wann/von wem es deaktiviert wurde (Eventlog Microsoft-Windows-Windows Defender/Operational, Ereignis 5001).'
        }
        if ($mp.PSObject.Properties['IsTamperProtected'] -and -not $mp.IsTamperProtected) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel 'Defender-Manipulationsschutz (Tamper Protection) ist aus' `
                -ManuellePruefung 'In Windows-Sicherheit > Viren- & Bedrohungsschutz > Einstellungen aktivieren. Ohne Manipulationsschutz kann Malware den Defender abschalten.'
        }
        if ($mp.AntivirusSignatureLastUpdated -and ((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays -gt 7) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Defender-Signaturen veraltet (Stand: $($mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd')))" `
                -ManuellePruefung 'Updates koennten blockiert sein (hosts-Datei/Proxy pruefen). Manuell aktualisieren in Windows-Sicherheit.'
        }
    } else {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel 'Defender-Status nicht abfragbar' `
            -ManuellePruefung 'Anderes AV-Produkt installiert? Sonst pruefen, ob der Defender-Dienst (WinDefend) manipuliert wurde.'
    }

    # DisableAntiSpyware-Registry-Kill-Switch
    $das = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -ErrorAction SilentlyContinue).DisableAntiSpyware
    if ($das -eq 1) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'Defender per Registry-Richtlinie komplett deaktiviert (DisableAntiSpyware=1)' `
            -ManuellePruefung 'Diese Richtlinie wird haeufig von Malware gesetzt. Wenn nicht durch eigene IT gesetzt: Schluessel HKLM\SOFTWARE\Policies\Microsoft\Windows Defender pruefen/entfernen.' `
            -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' | Select-Object DisableAntiSpyware" `
            -FixBefehl "Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware -ErrorAction SilentlyContinue; Set-MpPreference -DisableRealtimeMonitoring `$false" `
            -FixBeschreibung 'Entfernt die Deaktivierungs-Richtlinie und schaltet den Echtzeitschutz wieder ein (Adminrechte noetig; ggf. Neustart).'
    }

    # ---------------------------------------------------------------- Defender-Ausschluesse
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($pref) {
        $ausschluesse = @()
        foreach ($t in @(@{L='Pfad';W=$pref.ExclusionPath}, @{L='Prozess';W=$pref.ExclusionProcess}, @{L='Endung';W=$pref.ExclusionExtension})) {
            foreach ($e in @($t.W)) { if ($e) { $ausschluesse += [pscustomobject]@{ Typ = $t.L; Wert = $e } } }
        }
        if ($ausschluesse.Count -gt 0) {
            $riskant = @($ausschluesse | Where-Object { (Test-VerdaechtigerPfad $_.Wert) -or $_.Wert -match '(?i)(c:\\$|\.exe$|\\users\\)' })
            $schwere = if ($riskant.Count -gt 0) { 'Hoch' } else { 'Mittel' }
            Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Defender-Ausschluesse konfiguriert ($($ausschluesse.Count))" `
                -Detail 'Malware traegt sich gern selbst als Ausschluss ein, um unentdeckt zu bleiben. Besonders kritisch: Ausschluesse fuer Temp/AppData/ganze Laufwerke.' `
                -ManuellePruefung 'Jeden Ausschluss pruefen: Selbst angelegt (z.B. fuer Entwicklungsordner)? Unbekannte Ausschluesse entfernen und die ausgeschlossenen Pfade gezielt scannen.' `
                -Daten $ausschluesse
        }
        if ($pref.DisableRealtimeMonitoring) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'Echtzeitueberwachung per Einstellung deaktiviert (DisableRealtimeMonitoring)' `
                -ManuellePruefung 'Pruefen, ob bewusst deaktiviert. Sonst Kompromittierungsindikator.'
        }
    }

    # ---------------------------------------------------------------- Firewall
    $fwProfile = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
    $fwAus = @($fwProfile | Where-Object { -not $_.Enabled })
    if ($fwAus.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel ("Windows-Firewall deaktiviert fuer Profil(e): " + (($fwAus | ForEach-Object { $_.Name }) -join ', ')) `
            -ManuellePruefung 'Wenn nicht bewusst deaktiviert (z.B. durch Dritt-Firewall ersetzt): aktivieren und pruefen, wann sie deaktiviert wurde (Eventlog Microsoft-Windows-Windows Firewall With Advanced Security/Firewall, Ereignis 2003).' `
            -ViewTyp 'Befehl' -ViewZiel 'Get-NetFirewallProfile | Format-Table Name,Enabled' `
            -FixBefehl 'Set-NetFirewallProfile -All -Enabled True' -FixBeschreibung 'Aktiviert die Windows-Firewall fuer alle Profile (Domaene/Privat/Oeffentlich). Adminrechte noetig.'
    }

    # ---------------------------------------------------------------- UAC
    $uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    if ($uac) {
        if ($uac.EnableLUA -eq 0) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'Benutzerkontensteuerung (UAC) ist komplett deaktiviert' `
                -ManuellePruefung 'UAC=aus bedeutet: jedes Programm laeuft ungefragt mit Adminrechten. Wenn nicht bewusst deaktiviert: Indikator fuer Manipulation. Wieder aktivieren (EnableLUA=1) und neu starten.' `
                -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' | Select-Object EnableLUA,ConsentPromptBehaviorAdmin" `
                -FixBefehl "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 1" -FixBeschreibung 'Aktiviert die Benutzerkontensteuerung wieder (EnableLUA=1). NEUSTART erforderlich. Adminrechte noetig.'
        } elseif ($uac.ConsentPromptBehaviorAdmin -eq 0) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel 'UAC fragt bei Administratoren nicht mehr nach (Auto-Elevate)' `
                -ManuellePruefung 'ConsentPromptBehaviorAdmin=0 unterdrueckt alle UAC-Abfragen. Zuruecksetzen ueber Systemsteuerung > Benutzerkonten > UAC-Einstellungen.'
        }
    }

    # ---------------------------------------------------------------- RDP / WinRM (Fernzugriff)
    $rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
    if ($rdp -eq 0) {
        $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue).UserAuthentication
        $detail = if ($nla -eq 0) { 'Zusaetzlich ist die Netzwerkauthentifizierung (NLA) deaktiviert - erleichtert Brute-Force-Angriffe erheblich.' } else { 'Netzwerkauthentifizierung (NLA) ist aktiv.' }
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel 'Remotedesktop (RDP) ist aktiviert' `
            -Detail $detail `
            -ManuellePruefung 'Nutzen Sie RDP bewusst? Wenn nicht: deaktivieren (Einstellungen > System > Remotedesktop). Angreifer aktivieren RDP gern als dauerhaften Zugang. RDP-Anmeldungen siehe Kategorie Ereignisprotokolle.' `
            -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' | Select-Object fDenyTSConnections" `
            -FixBefehl "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1; Disable-NetFirewallRule -DisplayGroup 'Remotedesktop' -ErrorAction SilentlyContinue" `
            -FixBeschreibung 'Deaktiviert eingehende Remotedesktop-Verbindungen und die zugehoerigen Firewall-Regeln. Adminrechte noetig.'
    }
    $winrm = Get-Service WinRM -ErrorAction SilentlyContinue
    if ($winrm -and $winrm.Status -eq 'Running') {
        $trusted = (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction SilentlyContinue).Value
        $schwere = if ($trusted -eq '*') { 'Hoch' } else { 'Niedrig' }
        Add-Finding -Kategorie $kat -Schwere $schwere -Titel "WinRM-Dienst (PowerShell-Fernzugriff) laeuft$(if ($trusted) { " - TrustedHosts: $trusted" })" `
            -ManuellePruefung 'Auf Privatrechnern selten noetig. Wenn nicht bewusst aktiviert: "Disable-PSRemoting" als Admin ausfuehren. TrustedHosts="*" ist ein starkes Warnsignal.'
    }

    # ---------------------------------------------------------------- Vertrauenswuerdige Stammzertifikate
    $stichtag = (Get-Date).AddDays(-180)
    $neueRoots = @(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue |
        Where-Object { $_.NotBefore -gt $stichtag -and $_.Subject -eq $_.Issuer })
    if ($neueRoots.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Stammzertifikate mit jungem Gueltigkeitsbeginn ($($neueRoots.Count))" `
            -Detail 'NotBefore ist der Gueltigkeitsbeginn, NICHT das Installationsdatum. Die Auswahl belegt keine kuerzlich erfolgte Installation. Unbekannte Vertrauensanker koennen TLS-Interception ermoeglichen.' `
            -ManuellePruefung 'Jedes Zertifikat pruefen (certmgr.msc > Vertrauenswuerdige Stammzertifizierungsstellen): Gehoert es zu bekannter Software (AV-Produkte, Firmen-Proxy)? Unbekannte Aussteller sind hochverdaechtig.' `
            -Daten ($neueRoots | ForEach-Object { [pscustomobject]@{ Aussteller = $_.Subject; GueltigAb = $_.NotBefore.ToString('yyyy-MM-dd'); Fingerabdruck = $_.Thumbprint } })
    }
    $userRoots = @(Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $_.Issuer })
    # Benutzerspeicher enthaelt normalerweise Kopien der Systemzertifikate; nur juengst hinzugekommene melden
    $neueUserRoots = @($userRoots | Where-Object { $_.NotBefore -gt $stichtag })
    if ($neueUserRoots.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Benutzer-Stammzertifikate mit jungem Gueltigkeitsbeginn ($($neueUserRoots.Count))" `
            -Detail 'NotBefore belegt kein Installationsdatum. Unbekannte Vertrauensanker im Benutzerspeicher auf Herkunft und betrieblichen Zweck pruefen.' `
            -ManuellePruefung 'certmgr.msc (Benutzer) pruefen. Unbekannte Aussteller entfernen.' `
            -Daten ($neueUserRoots | ForEach-Object { [pscustomobject]@{ Aussteller = $_.Subject; GueltigAb = $_.NotBefore.ToString('yyyy-MM-dd'); Fingerabdruck = $_.Thumbprint } })
    }

    # ---------------------------------------------------------------- PowerShell ExecutionPolicy
    $ep = Get-ExecutionPolicy -Scope LocalMachine -ErrorAction SilentlyContinue
    if ($ep -in @('Unrestricted','Bypass')) {
        Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "PowerShell-ExecutionPolicy (Maschine): $ep" `
            -ManuellePruefung 'Kein direkter Hack-Indikator (und kein echter Schutz), aber unueblich. Pruefen, ob bewusst gesetzt.'
    }
}
