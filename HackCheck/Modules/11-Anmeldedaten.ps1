# Modul 11: Anmeldedaten (Credential Access)
# Erkennt Konfigurationen und Artefakte, die auf das Abgreifen von Passwoertern
# hindeuten - eine der wichtigsten Angreifer-Aktivitaeten (MITRE ATT&CK T1003, T1552, T1555).

function Invoke-CheckAnmeldedaten {
    $kat = 'Anmeldedaten'

    # ---------------------------------------------------------------- WDigest (Klartext-Passwoerter im Speicher)
    $wdigest = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction SilentlyContinue
    if ($wdigest -and $wdigest.UseLogonCredential -eq 1) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'WDigest UseLogonCredential=1 - Klartext-Passwoerter im Speicher aktiviert' `
            -Detail 'Diese Einstellung erzwingt, dass Windows Anmeldepasswoerter im Klartext im Speicher haelt - genau das, was Tools zum Auslesen von Anmeldedaten brauchen.' `
            -ManuellePruefung 'Sicherheitsrisiko: Herkunft der Einstellung, Gruppenrichtlinien und betriebliche Anforderungen pruefen. Der Wert allein beweist keinen Zugriff auf Anmeldedaten.' `
            -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' | Select-Object UseLogonCredential" `
            -FixBefehl "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Value 0" `
            -FixBeschreibung 'Setzt UseLogonCredential=0, sodass keine Klartext-Passwoerter mehr im Speicher gehalten werden. Adminrechte noetig; Abmelden/Neustart empfohlen.'
    }

    # ---------------------------------------------------------------- LSASS-Schutz (RunAsPPL) fehlt
    $lsaCfg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
    if (-not $lsaCfg -or ($lsaCfg.RunAsPPL -notin @(1,2) -and $lsaCfg.RunAsPPLBoot -notin @(1,2))) {
        Add-Finding -Kategorie $kat -Schwere 'Niedrig' -BefundTyp 'Konfiguration' -Titel 'LSASS-Schutz nicht aus den geprueften Registry-Werten bestaetigbar' `
            -Detail 'Fehlende Registry-Werte beweisen keinen deaktivierten Laufzeitschutz. Windows-Standardwerte, Richtlinien und UEFI-Konfiguration koennen abweichen.' `
            -ManuellePruefung 'Tatsaechlichen PPL-Status separat pruefen. RunAsPPL 1 und 2 sind Aktivierungsvarianten; eine Registry-Aenderung belegt noch keinen erfolgten Neustart.'
    }

    # ---------------------------------------------------------------- LM/NTLM-Schwaechung
    $lmc = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue).LmCompatibilityLevel
    if ($null -ne $lmc -and $lmc -lt 3) {
        Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "Schwache NTLM-Authentifizierungsstufe (LmCompatibilityLevel=$lmc)" `
            -ManuellePruefung 'Niedrige Werte erlauben angreifbare LM/NTLMv1-Antworten. Wenn nicht bewusst gesetzt: auf 5 anheben (Gruppenrichtlinie/Registry).'
    }

    # ---------------------------------------------------------------- Gespeicherte Windows-Anmeldeinformationen
    $cmdkey = @(cmdkey /list 2>$null | Where-Object { $_ -match '(?i)Ziel|Target' })
    if ($cmdkey.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Niedrig' -BefundTyp 'Beobachtung' -Titel "Gespeicherte Anmeldeinformationen im Windows-Tresor ($($cmdkey.Count))" `
            -Detail 'Im Anmeldeinformations-Manager gespeicherte Zugangsdaten koennen von Schadsoftware im Benutzerkontext genutzt werden.' `
            -ManuellePruefung 'Liste pruefen (Systemsteuerung > Anmeldeinformationsverwaltung): Unerwartete Eintraege (v.a. TERMSRV/* fuer RDP-Ziele) koennen auf Lateral Movement hindeuten.' `
            -Daten $cmdkey
    }

    # ---------------------------------------------------------------- Hive-/Speicherabbild-Dumps (Passwort-Diebstahl-Artefakte)
    $dumpMuster = @('(?i)\\(sam|security|system)$', '(?i)ntds\.dit$', '(?i)lsass.*\.dmp$')
    $dumpOrte = @($env:TEMP, 'C:\Users\Public', $env:windir + '\Temp', 'C:\PerfLogs', (Join-Path $env:LOCALAPPDATA 'Temp'))
    $dumpFunde = @()
    foreach ($ort in ($dumpOrte | Select-Object -Unique)) {
        if (-not $ort -or -not (Test-Path $ort)) { continue }
        $kandidaten = @()
        try { $kandidaten = [System.IO.DirectoryInfo]::new($ort).EnumerateFiles('*', [System.IO.SearchOption]::TopDirectoryOnly) } catch { continue }
        foreach ($f in $kandidaten) {
            $ist = $false
            foreach ($m in $dumpMuster) { if ($f.FullName -match $m) { $ist = $true; break } }
            # generische .dmp nur melden, wenn gross (Speicherabbild) - kleine Absturzberichte ignorieren
            if ($f.Extension -eq '.dmp' -and $f.Length -lt 5MB) { $ist = $false }
            if ($ist) { $dumpFunde += [pscustomobject]@{ Datei = $f.FullName; GroesseMB = [math]::Round($f.Length/1MB,1); Geaendert = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm') } }
        }
    }
    if ($dumpFunde.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Moegliche Passwort-/Speicherabbild-Dateien gefunden ($($dumpFunde.Count))" `
            -Detail 'Kopien von SAM/SECURITY/SYSTEM-Hives, ntds.dit oder LSASS-Speicherabbilder (.dmp) an diesen Orten sind typische Artefakte des Passwort-Diebstahls.' `
            -ManuellePruefung 'Dateien pruefen (NICHT oeffnen/ausfuehren): Wer hat sie erzeugt? Solche Dumps deuten stark darauf hin, dass ein Angreifer Anmeldedaten exfiltrieren wollte. Beweis sichern, dann entfernen.' `
            -Daten $dumpFunde
    }

    # ---------------------------------------------------------------- Credential Guard / DeviceGuard Status (Info)
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        $credGuardAktiv = @($dg.SecurityServicesRunning) -contains 1
        if (-not $credGuardAktiv) {
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Credential Guard ist nicht aktiv' `
                -ManuellePruefung 'Haertungsempfehlung (kein Hack-Beleg): Credential Guard schuetzt Anmeldedaten hardwaregestuetzt. Auf unterstuetzter Hardware aktivierbar.'
        }
    } catch { }

    # ---------------------------------------------------------------- AutoLogon-Passwort im Klartext
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl -and $wl.AutoAdminLogon -eq '1' -and $wl.DefaultPassword) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel 'Automatische Anmeldung mit Klartext-Passwort in der Registry' `
            -Detail ("Benutzer: {0}\{1}" -f $wl.DefaultDomainName, $wl.DefaultUserName) `
            -ManuellePruefung 'Das Anmeldepasswort steht im Klartext in der Registry (Winlogon\DefaultPassword) und ist fuer jeden lesbar. Autologon nur bewusst nutzen; sonst deaktivieren.' `
            -ViewTyp 'Registry' -ViewZiel "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' | Select-Object AutoAdminLogon,DefaultUserName,DefaultDomainName" `
            -FixBefehl "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name AutoAdminLogon -Value 0; Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultPassword -ErrorAction SilentlyContinue" `
            -FixBeschreibung 'Schaltet die automatische Anmeldung ab und entfernt das Klartext-Passwort aus der Registry. Danach normale Anmeldung mit Passwort noetig.'
    }
}
