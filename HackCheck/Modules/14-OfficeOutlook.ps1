# Modul 14: Office & Outlook
# Prueft Microsoft-Office/Outlook auf Persistenz und Manipulationen, die per
# Phishing-Dokument gesetzt werden: Makro-Sicherheit, Startup-Add-ins, VSTO-Add-ins,
# Outlook-Regeln/Home-Page/WebView (MITRE ATT&CK T1137, T1566).

function Invoke-CheckOfficeOutlook {
    $kat = 'Office & Outlook'

    $officeInstalliert = Test-Path 'HKCU:\SOFTWARE\Microsoft\Office'
    if (-not $officeInstalliert) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Kein Microsoft Office erkannt - Modul uebersprungen'
        return
    }

    $officeVersionen = @('16.0','15.0','14.0')  # 2016/2019/365, 2013, 2010

    # ---------------------------------------------------------------- Makro-Sicherheitseinstellungen
    $officeApps = @('Word','Excel','PowerPoint','Outlook','Access')
    foreach ($ver in $officeVersionen) {
        foreach ($app in $officeApps) {
            $secKey = "HKCU:\SOFTWARE\Microsoft\Office\$ver\$app\Security"
            $sec = Get-ItemProperty $secKey -ErrorAction SilentlyContinue
            if (-not $sec) { continue }
            if ($null -ne $sec.VBAWarnings -and $sec.VBAWarnings -eq 1) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "$app ($ver): Alle Makros ohne Warnung aktiviert" `
                    -Detail 'VBAWarnings=1 bedeutet: Makros in Dokumenten laufen ohne jede Nachfrage - Einfallstor Nr. 1 fuer Phishing-Schadsoftware.' `
                    -ManuellePruefung 'Wenn nicht bewusst (z.B. fuer eigene Makros) gesetzt: hochverdaechtig. In den Office-Einstellungen > Trust Center > Makroeinstellungen auf "mit Benachrichtigung deaktivieren" zuruecksetzen.'
            }
            if ($null -ne $sec.AccessVBOM -and $sec.AccessVBOM -eq 1) {
                Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "$app ($ver): Programmzugriff auf VBA-Projektmodell erlaubt" `
                    -ManuellePruefung 'AccessVBOM=1 erlaubt Makros, sich selbst zu veraendern/zu verbreiten. Nur fuer Entwicklung noetig - sonst zuruecksetzen.'
            }
            # Trusted Locations mit Netzwerkpfaden
            $tlBasis = "$secKey\Trusted Locations"
            if (Test-Path $tlBasis) {
                foreach ($tl in (Get-ChildItem $tlBasis -ErrorAction SilentlyContinue)) {
                    $loc = (Get-ItemProperty $tl.PSPath -ErrorAction SilentlyContinue)
                    if ($loc.Path -and ($loc.Path -match '^\\\\' -or $loc.AllowNetworkLocations -eq 1)) {
                        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "$app ($ver): Vertrauenswuerdiger Speicherort im Netzwerk" `
                            -Detail ("Pfad: {0}" -f $loc.Path) `
                            -ManuellePruefung 'Dokumente aus vertrauenswuerdigen Speicherorten fuehren Makros ungefragt aus. Netzwerk-/ungewoehnliche Pfade pruefen.'
                    }
                }
            }
        }
    }

    # ---------------------------------------------------------------- Word/Excel Startup-Ordner (Add-ins/Vorlagen)
    $startupOrdner = @(
        (Join-Path $env:APPDATA 'Microsoft\Word\STARTUP'),
        (Join-Path $env:APPDATA 'Microsoft\Excel\XLSTART'),
        (Join-Path $env:APPDATA 'Microsoft\AddIns')
    )
    foreach ($ordner in $startupOrdner) {
        if (-not (Test-Path $ordner)) { continue }
        $addins = @(Get-ChildItem $ordner -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.dotm','.xlam','.xla','.dot','.xlsm','.wll','.xll','.ppa','.ppam') })
        foreach ($a in $addins) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Office-Startup-Add-in gefunden: $($a.Name)" `
                -Detail ("Pfad: {0}`nGeaendert: {1}" -f $a.FullName, $a.LastWriteTime) `
                -ManuellePruefung 'Dateien in Word\STARTUP / Excel\XLSTART werden bei jedem Start der Anwendung automatisch geladen und koennen Makros ausfuehren - ein beliebter Persistenzort. Bewusst installiert? Sonst Inhalt/Herkunft pruefen.'
        }
    }

    # Normal.dotm (globale Word-Vorlage) - Makros darin laufen immer mit
    $normalDotm = Join-Path $env:APPDATA 'Microsoft\Templates\Normal.dotm'
    if (Test-Path $normalDotm) {
        $groesse = (Get-Item $normalDotm).Length
        if ($groesse -gt 50KB) {
            Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "Word-Standardvorlage Normal.dotm ist ungewoehnlich gross ($([math]::Round($groesse/1KB))KB)" `
                -ManuellePruefung 'Eine grosse Normal.dotm kann eingebettete Makros enthalten (laufen bei jedem Word-Start). In Word > Entwicklertools > Visual Basic pruefen, ob unbekannter Makrocode enthalten ist.'
        }
    }

    # ---------------------------------------------------------------- VSTO / COM-Add-ins
    foreach ($hive in @('HKCU','HKLM')) {
        foreach ($app in $officeApps) {
            $addinBasis = "${hive}:\SOFTWARE\Microsoft\Office\$app\Addins"
            if (-not (Test-Path $addinBasis)) { continue }
            foreach ($addin in (Get-ChildItem $addinBasis -ErrorAction SilentlyContinue)) {
                $props = Get-ItemProperty $addin.PSPath -ErrorAction SilentlyContinue
                $manifest = $props.Manifest
                if ($manifest -and $manifest -match '(?i)(temp|appdata|downloads|http)') {
                    Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "$app-Add-in aus ungewoehnlicher Quelle: $($addin.PSChildName)" `
                        -Detail ("Manifest: {0}" -f $manifest) `
                        -ManuellePruefung 'Add-in-Manifeste, die auf Temp/AppData/URLs verweisen, sind verdaechtig. In der App unter Optionen > Add-Ins pruefen und ggf. entfernen.'
                }
            }
        }
    }

    # ---------------------------------------------------------------- Outlook: Home Page / WebView-Persistenz
    $olVer = $officeVersionen
    foreach ($ver in $olVer) {
        $olBasis = "HKCU:\SOFTWARE\Microsoft\Office\$ver\Outlook"
        if (-not (Test-Path $olBasis)) { continue }
        # WebView/Home-Page auf Ordnern (aeltere, aber wirksame Persistenz)
        foreach ($sub in (Get-ChildItem "$olBasis" -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '(?i)WebView|Today' })) {
            $wp = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
            if ($wp.URL -and $wp.URL -match '(?i)^(https?|file|\\\\)') {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Outlook-Ordner mit Home-Page/WebView-URL: $($sub.PSChildName)" `
                    -Detail ("URL: {0}" -f $wp.URL) `
                    -ManuellePruefung 'Outlook kann pro Ordner eine "Home Page"-URL laden und dabei Code ausfuehren - eine bekannte Persistenztechnik. Wenn nicht selbst gesetzt: URL/Datei pruefen und entfernen.'
            }
        }
        # Roaming-Regeln, die Programme starten
        $enableRoaming = (Get-ItemProperty "$olBasis\Options\General" -ErrorAction SilentlyContinue)
    }

    # ---------------------------------------------------------------- Outlook VbaProject (Makros in Outlook selbst)
    $olVbaOrdner = Join-Path $env:APPDATA 'Microsoft\Outlook'
    if (Test-Path $olVbaOrdner) {
        $vba = @(Get-ChildItem $olVbaOrdner -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)VbaProject\.OTM' })
        foreach ($v in $vba) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Outlook-Makroprojekt vorhanden: $($v.Name)" `
                -Detail ("Pfad: {0}`nGroesse: {1} KB`nGeaendert: {2}" -f $v.FullName, [math]::Round($v.Length/1KB), $v.LastWriteTime) `
                -ManuellePruefung 'VbaProject.OTM enthaelt Outlook-Makros, die per Regel bei eingehenden Mails ausgeloest werden koennen (Persistenz). Bewusst angelegt? Sonst in Outlook > Entwicklertools pruefen.'
        }
    }
}
