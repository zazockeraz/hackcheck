# Modul 04: Browser-Hijacking
# Prueft Chrome, Edge, Brave und Firefox auf manipulierte Suchmaschinen, Startseiten,
# aufgezwungene Erweiterungen, Policy-Hijacking und manipulierte Verknuepfungen (T1176, T1539).

function Invoke-CheckBrowser {
    $kat = 'Browser-Hijacking'

    $bekannteSuchmaschinen = '(?i)(google\.|bing\.com|duckduckgo\.|ecosia\.org|startpage\.com|yahoo\.com|qwant\.com|metager\.|brave\.com|search\.brave)'
    $riskantePermissions = @('<all_urls>','*://*/*','http://*/*','https://*/*','webRequest','webRequestBlocking',
                             'proxy','debugger','nativeMessaging','cookies','history','management','clipboardRead','tabs','declarativeNetRequest')

    function Get-ExtensionName {
        param([string]$ExtOrdner, $Manifest)
        $name = [string]$Manifest.name
        if ($name -notmatch '^__MSG_(.+)__$') { return $name }
        $msgKey = $Matches[1]
        $locale = if ($Manifest.default_locale) { $Manifest.default_locale } else { 'en' }
        foreach ($loc in @($locale, 'en', 'en_US', 'de')) {
            $msgPfad = Join-Path $ExtOrdner "_locales\$loc\messages.json"
            $msgs = Read-JsonDatei $msgPfad
            if ($msgs) {
                $prop = $msgs.PSObject.Properties | Where-Object { $_.Name -ieq $msgKey } | Select-Object -First 1
                if ($prop -and $prop.Value.message) { return [string]$prop.Value.message }
            }
        }
        return $name
    }

    # ---------------------------------------------------------------- Chromium-Browser (Chrome / Edge / Brave)
    $chromiumBrowser = @(
        @{ Name = 'Google Chrome'; Basis = (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data') }
        @{ Name = 'Microsoft Edge'; Basis = (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data') }
        @{ Name = 'Brave'; Basis = (Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data') }
    )

    foreach ($browser in $chromiumBrowser) {
        if (-not (Test-Path $browser.Basis)) { continue }
        $profile = @(Get-ChildItem $browser.Basis -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })

        foreach ($prof in $profile) {
            $profName = "$($browser.Name) / $($prof.Name)"

            # Preferences + Secure Preferences zusammenfuehren
            $prefs = Read-JsonDatei (Join-Path $prof.FullName 'Preferences')
            $securePrefs = Read-JsonDatei (Join-Path $prof.FullName 'Secure Preferences')

            # --- Suchmaschine
            $tud = $null
            foreach ($quelle in @($securePrefs, $prefs)) {
                if ($quelle -and $quelle.default_search_provider_data -and $quelle.default_search_provider_data.template_url_data) {
                    $tud = $quelle.default_search_provider_data.template_url_data; break
                }
            }
            if ($tud -and $tud.search_url -and ($tud.search_url -notmatch $bekannteSuchmaschinen)) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Unbekannte Standard-Suchmaschine in $profName" `
                    -Detail ("Name: {0}`nSuch-URL: {1}" -f $tud.short_name, $tud.search_url) `
                    -ManuellePruefung 'Klassisches Search-Hijacking: Suchanfragen laufen ueber einen fremden Server (Tracking, Werbung, Phishing). Wenn nicht bewusst eingestellt: In den Browser-Einstellungen unter "Suchmaschine" zuruecksetzen und Erweiterungen pruefen.'
            }

            # --- Startseiten
            $startUrls = @()
            if ($prefs -and $prefs.session -and $prefs.session.startup_urls) { $startUrls += @($prefs.session.startup_urls) }
            if ($prefs -and $prefs.homepage) { $startUrls += $prefs.homepage }
            $fremdeStarts = @($startUrls | Where-Object { $_ -and ($_ -notmatch $bekannteSuchmaschinen) -and ($_ -notmatch '(?i)^(about:|chrome:|edge:)') })
            if ($fremdeStarts.Count -gt 0) {
                Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Startseite(n) in $profName pruefen" `
                    -ManuellePruefung 'Selbst eingestellt? Unbekannte Start-URLs sind ein Hijacking-Indikator (Einstellungen > Beim Start).' `
                    -Daten $fremdeStarts
            }

            # --- Erweiterungen
            $extBasis = Join-Path $prof.FullName 'Extensions'
            if (Test-Path $extBasis) {
                $extListe = @()
                foreach ($extDir in (Get-ChildItem $extBasis -Directory -ErrorAction SilentlyContinue)) {
                    $versionDir = Get-ChildItem $extDir.FullName -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
                    if (-not $versionDir) { continue }
                    $manifest = Read-JsonDatei (Join-Path $versionDir.FullName 'manifest.json')
                    if (-not $manifest) { continue }
                    $name = Get-ExtensionName -ExtOrdner $versionDir.FullName -Manifest $manifest
                    $perms = @()
                    if ($manifest.permissions) { $perms += @($manifest.permissions | Where-Object { $_ -is [string] }) }
                    if ($manifest.host_permissions) { $perms += @($manifest.host_permissions) }
                    $riskant = @($perms | Where-Object { $_ -in $riskantePermissions })
                    $extListe += [pscustomobject]@{ Name = $name; ID = $extDir.Name; Version = $versionDir.Name; RiskanteBerechtigungen = ($riskant -join ', ') }
                    if ($riskant.Count -ge 3) {
                        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Erweiterung mit weitreichenden Berechtigungen in $($browser.Name): $name" `
                            -Detail ("ID: {0}`nBerechtigungen: {1}" -f $extDir.Name, ($riskant -join ', ')) `
                            -ManuellePruefung 'Erweiterung bewusst installiert? Kann sie alle Webseiten lesen/aendern (Session-Diebstahl moeglich)? Unbekannte Erweiterungen unter chrome://extensions bzw. edge://extensions entfernen. Die ID kann im Chrome Web Store recherchiert werden.'
                    }
                }
                if ($extListe.Count -gt 0) {
                    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Installierte Erweiterungen in $profName ($($extListe.Count))" `
                        -ManuellePruefung 'Alle Erweiterungen durchsehen: Jede bewusst installiert? Bewertungen/Herkunft im Store pruefen.' `
                        -Daten $extListe
                }
            }
        }

        # --- Policy-Hijacking (Registry-Richtlinien)
        $polPfadName = if ($browser.Name -eq 'Google Chrome') { 'Google\Chrome' } elseif ($browser.Name -eq 'Microsoft Edge') { 'Microsoft\Edge' } else { 'BraveSoftware\Brave' }
        foreach ($hive in @('HKLM','HKCU')) {
            $polBasis = "${hive}:\SOFTWARE\Policies\$polPfadName"
            if (-not (Test-Path $polBasis)) { continue }

            $forceListe = "$polBasis\ExtensionInstallForcelist"
            if (Test-Path $forceListe) {
                $eintraege = (Get-ItemProperty $forceListe).PSObject.Properties |
                    Where-Object { $_.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') } |
                    ForEach-Object { [string]$_.Value }
                if (@($eintraege).Count -gt 0) {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Zwangsinstallierte Erweiterungen per Richtlinie ($($browser.Name), $hive)" `
                        -Detail 'Per ExtensionInstallForcelist erzwungene Erweiterungen koennen vom Benutzer nicht entfernt werden - eine haeufige Adware-/Hijacker-Technik auf Privatrechnern.' `
                        -ManuellePruefung ('Auf Firmenrechnern kann das legitim sein (IT-Abteilung fragen). Auf Privatrechnern: Registry-Schluessel pruefen und entfernen: {0}' -f $forceListe) `
                        -ViewTyp 'Registry' -ViewZiel ("Get-ItemProperty '{0}'" -f $forceListe) `
                        -FixBefehl ("Remove-Item -Path '{0}' -Recurse -Force" -f $forceListe) `
                        -FixBeschreibung 'Entfernt die Richtlinie fuer zwangsinstallierte Erweiterungen. Browser danach neu starten; ggf. verbleibende Erweiterung manuell deinstallieren.' `
                        -Daten @($eintraege)
                }
            }

            $pol = Get-ItemProperty $polBasis -ErrorAction SilentlyContinue
            $verdaechtigeWerte = @()
            foreach ($wertName in @('HomepageLocation','DefaultSearchProviderSearchURL','DefaultSearchProviderEnabled','RestoreOnStartupURLs','ProxyServer','ProxyPacUrl','NewTabPageLocation')) {
                if ($pol -and $pol.PSObject.Properties[$wertName]) {
                    $verdaechtigeWerte += [pscustomobject]@{ Richtlinie = $wertName; Wert = [string]$pol.$wertName }
                }
            }
            if ($verdaechtigeWerte.Count -gt 0) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Browser-Richtlinien steuern Startseite/Suche/Proxy ($($browser.Name), $hive)" `
                    -Detail 'Diese Richtlinien uebersteuern die Browser-Einstellungen des Benutzers.' `
                    -ManuellePruefung ('Auf Privatrechnern fast immer Hijacking. Pruefen unter chrome://policy bzw. edge://policy und im Registry-Pfad: {0}' -f $polBasis) `
                    -Daten $verdaechtigeWerte
            }
        }
    }

    # ---------------------------------------------------------------- Firefox
    $ffBasis = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path $ffBasis) {
        foreach ($prof in (Get-ChildItem $ffBasis -Directory -ErrorAction SilentlyContinue)) {
            # Erweiterungen
            $addonsJson = Read-JsonDatei (Join-Path $prof.FullName 'extensions.json')
            if ($addonsJson -and $addonsJson.addons) {
                $extListe = @($addonsJson.addons | Where-Object { $_.type -eq 'extension' -and $_.active } |
                    ForEach-Object { [pscustomobject]@{ Name = $_.defaultLocale.name; ID = $_.id; Quelle = $_.sourceURI } })
                if ($extListe.Count -gt 0) {
                    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Aktive Firefox-Erweiterungen ($($prof.Name), $($extListe.Count))" `
                        -ManuellePruefung 'Alle Erweiterungen pruefen (about:addons): Jede bewusst installiert? Quelle = addons.mozilla.org?' `
                        -Daten $extListe
                }
            }
            # prefs.js: Homepage / Proxy
            $prefsPfad = Join-Path $prof.FullName 'prefs.js'
            if (Test-Path $prefsPfad) {
                $prefsInhalt = Get-Content $prefsPfad -Raw -ErrorAction SilentlyContinue
                if ($prefsInhalt -match 'user_pref\("browser\.startup\.homepage",\s*"([^"]+)"\)') {
                    $hp = $Matches[1]
                    if ($hp -notmatch $bekannteSuchmaschinen -and $hp -notmatch '(?i)^about:') {
                        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Firefox-Startseite pruefen ($($prof.Name)): $hp" `
                            -ManuellePruefung 'Selbst eingestellt? Sonst Hijacking-Indikator (Einstellungen > Startseite).'
                    }
                }
                if ($prefsInhalt -match 'user_pref\("network\.proxy\.type",\s*(\d)\)') {
                    $proxyTyp = [int]$Matches[1]
                    if ($proxyTyp -in @(1, 2)) {
                        $detail = if ($prefsInhalt -match 'user_pref\("network\.proxy\.autoconfig_url",\s*"([^"]+)"\)') { "PAC-URL: $($Matches[1])" } else { 'Manueller Proxy konfiguriert.' }
                        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Firefox nutzt eigenen Proxy ($($prof.Name))" `
                            -Detail $detail `
                            -ManuellePruefung 'Firefox-Proxy kann den gesamten Browserverkehr umleiten. Pruefen unter Einstellungen > Verbindungs-Einstellungen. Wenn nicht selbst konfiguriert: Hijacking-Indikator.'
                    }
                }
            }
        }
    }
    # Firefox Enterprise-Policies
    foreach ($ffPol in @("$env:ProgramFiles\Mozilla Firefox\distribution\policies.json", "${env:ProgramFiles(x86)}\Mozilla Firefox\distribution\policies.json")) {
        if (Test-Path $ffPol) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Firefox-Unternehmensrichtlinien vorhanden: $ffPol" `
                -ManuellePruefung 'Auf Privatrechnern unueblich. Datei oeffnen und pruefen, ob Erweiterungen/Suche/Proxy erzwungen werden.' `
                -Daten (Get-Content $ffPol -Raw -ErrorAction SilentlyContinue)
        }
    }

    # ---------------------------------------------------------------- Manipulierte Browser-Verknuepfungen (.lnk)
    $browserExe = '(?i)(chrome|msedge|firefox|brave|opera|iexplore)\.exe'
    $lnkOrdner = @(
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('CommonDesktopDirectory'),
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu'),
        (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')
    )
    $geprueft = 0
    foreach ($ordner in $lnkOrdner) {
        if (-not $ordner -or -not (Test-Path $ordner)) { continue }
        foreach ($lnkDatei in (Get-ChildItem $ordner -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 200)) {
            $lnk = Get-LnkZiel $lnkDatei.FullName
            if (-not $lnk -or -not $lnk.Ziel) { continue }
            if ($lnk.Ziel -match $browserExe) {
                $geprueft++
                if ($lnk.Argumente -and ($lnk.Argumente -match '(?i)(https?://|--load-extension|--proxy-server|--disable-web-security)')) {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Manipulierte Browser-Verknuepfung: $($lnkDatei.Name)" `
                        -Detail ("Verknuepfung: {0}`nZiel: {1}`nArgumente: {2}" -f $lnkDatei.FullName, $lnk.Ziel, $lnk.Argumente) `
                        -ManuellePruefung 'Klassisches Shortcut-Hijacking: Der Browser startet immer mit einer aufgezwungenen URL, fremden Erweiterung oder fremdem Proxy. Verknuepfung loeschen und neu anlegen.'
                }
            }
        }
    }
    Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Browser-Verknuepfungen geprueft: $geprueft" `
        -Detail 'Desktop, Startmenue und Taskleiste wurden auf angehaengte URLs, --load-extension und --proxy-server untersucht.'
}
