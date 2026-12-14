# Modul 16: Installierte Software mit Installationszeitpunkt
# Inventur aus den Deinstallationseintraegen (systemweit 64/32 Bit und je geladenem
# Benutzerprofil) plus Installationen/Deinstallationen laut Windows-Installer-Protokoll.
# Ziel: "Was wurde zuletzt wann installiert?" - Angreifer und Telefonbetrueger
# installieren Fernwartung, Tools oder Adware typischerweise kurz vor/nach dem Vorfall.

function ConvertTo-HCInstallDatum {
    # InstallDate ist meist yyyyMMdd, teils andere Formate; ungueltig -> $null.
    param([string]$Wert)
    if ([string]::IsNullOrWhiteSpace($Wert)) { return $null }
    $w = $Wert.Trim()
    $formate = [string[]]@('yyyyMMdd', 'yyyy-MM-dd', 'dd.MM.yyyy', 'MM/dd/yyyy', 'M/d/yyyy', 'yyyy/MM/dd')
    $datum = [datetime]::MinValue
    if ([datetime]::TryParseExact($w, $formate, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$datum)) {
        if ($datum.Year -ge 1995 -and $datum -le (Get-Date).AddDays(1)) { return $datum }
    }
    return $null
}

function Invoke-CheckSoftware {
    $kat = 'Installierte Software'
    $fernMuster = '(?i)(anydesk|teamviewer|ultraviewer|rustdesk|vnc|radmin|ammyy|remote ?utilities|supremo|aeroadmin|dwservice|screenconnect|connectwise|splashtop|logmein|gotoassist|atera|ninjarmm|syncro|dameware|zoho assist|iperius remote|getscreen|netsupport|meshagent|quick ?assist)'

    # ---------------------------------------------------------------- Deinstallationseintraege
    $quellen = @(
        @{ Pfad = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Bereich = 'Alle Benutzer (64 Bit)' }
        @{ Pfad = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Bereich = 'Alle Benutzer (32 Bit)' }
    )
    foreach ($hive in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $sid = $hive.PSChildName
        $konto = try { (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { $sid }
        $quellen += @{ Pfad = "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall"; Bereich = "Benutzer $konto" }
    }
    $programme = New-Object 'System.Collections.Generic.List[object]'
    $gesehen = @{}
    foreach ($q in $quellen) {
        foreach ($schluessel in @(Get-ChildItem -LiteralPath $q.Pfad -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $schluessel.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or -not $p.DisplayName) { continue }
            if ($p.SystemComponent -eq 1 -or $p.ParentKeyName) { continue }   # Updates/Unterkomponenten ausblenden
            $id = ('{0}|{1}|{2}' -f $p.DisplayName, $p.DisplayVersion, $q.Bereich).ToLower()
            if ($gesehen.ContainsKey($id)) { continue }
            $gesehen[$id] = $true
            $datum = ConvertTo-HCInstallDatum ([string]$p.InstallDate)
            $quelleDatum = if ($datum) { 'InstallDate' } else { '' }
            if (-not $datum -and $p.InstallLocation) {
                # Ersatz: Erstellzeit des Installationsordners (ungenauer, als solcher gekennzeichnet).
                $ordner = Get-Item -LiteralPath ([string]$p.InstallLocation).Trim('"') -ErrorAction SilentlyContinue
                if ($ordner -and $ordner.PSIsContainer) { $datum = $ordner.CreationTime; $quelleDatum = 'Ordnerdatum' }
            }
            $programme.Add([pscustomobject]@{
                Installiert = $datum; Programm = [string]$p.DisplayName; Version = [string]$p.DisplayVersion
                Hersteller = [string]$p.Publisher; Bereich = $q.Bereich; Ort = [string]$p.InstallLocation
                Datumsquelle = $quelleDatum; Fernwartung = ([string]$p.DisplayName -match $fernMuster)
            })
        }
    }
    Add-Coverage 'Installierte Software' 'Begrenzt' 'Deinstallationseintraege systemweit und der aktuell geladenen Benutzerprofile. Nicht angemeldete Benutzer, portable Programme und Store-Apps sind nicht enthalten. InstallDate ist herstellerabhaengig und teils das Datum des letzten Updates.' $programme.Count

    # ---------------------------------------------------------------- Windows Installer: genaue Zeitpunkte
    $msi = @()
    if (-not $EreignisDateien) {
        $msi = @(Read-ForensicEvents 'Application' @(1033,1034,11707,11724) 'MsiInstaller')
    }
    $genau = @{}
    $msiZeilen = @(foreach ($e in ($msi | Sort-Object ZeitUTC -Descending)) {
        $d = $e.Daten
        $aktion = switch ($e.EreignisId) { 1033 { 'Installiert' } 11707 { 'Installiert' } 1034 { 'Deinstalliert' } 11724 { 'Deinstalliert' } }
        $name = [string]$d.Data0
        if ($e.EreignisId -in 11707,11724) {
            # "Product: <Name> -- Installation completed successfully." -> Produktname herausloesen
            if ($name -match '^\s*\w+:\s*(.+?)\s+--\s') { $name = $Matches[1] }
        }
        $lokal = ([datetimeoffset]::Parse($e.ZeitUTC)).LocalDateTime
        if ($e.EreignisId -eq 1033 -and $name) {
            $k = ("$name|$($d.Data1)").ToLower()
            if (-not $genau.ContainsKey($k)) { $genau[$k] = $lokal }
        }
        if ($e.EreignisId -in 1033,1034) {
            [pscustomobject]@{ Zeitpunkt = $lokal.ToString('yyyy-MM-dd HH:mm'); Aktion = $aktion; Programm = $name; Version = [string]$d.Data1; Hersteller = [string]$d.Data4; Status = $(if ([string]$d.Data3 -eq '0') { 'erfolgreich' } else { "fehlgeschlagen ($($d.Data3))" }); Referenz = $e.Referenz }
        }
    })

    # ---------------------------------------------------------------- Zuletzt installiert (Untersuchungszeitraum)
    $grenze = $Seit
    foreach ($prog in $programme) {
        $k = ("$($prog.Programm)|$($prog.Version)").ToLower()
        if ($genau.ContainsKey($k)) { $prog.Installiert = $genau[$k]; $prog.Datumsquelle = 'Windows Installer (genau)' }
    }
    $neu = @($programme | Where-Object { $_.Installiert -and $_.Installiert -ge $grenze } | Sort-Object Installiert -Descending)
    $alsTabelle = {
        param($liste)
        @($liste | ForEach-Object {
            $zeit = if (-not $_.Installiert) { 'unbekannt' } elseif ($_.Datumsquelle -like 'Windows Installer*') { $_.Installiert.ToString('yyyy-MM-dd HH:mm') } else { $_.Installiert.ToString('yyyy-MM-dd') }
            [pscustomobject]@{ Installiert = $zeit; Programm = $_.Programm; Version = $_.Version; Hersteller = $_.Hersteller; Bereich = $_.Bereich; Datumsquelle = $_.Datumsquelle; Hinweis = $(if ($_.Fernwartung) { 'Fernwartung' } elseif (-not $_.Hersteller) { 'ohne Hersteller' } else { '' }) }
        })
    }
    Add-Finding -Kategorie $kat -Schwere 'Info' -BefundTyp 'Beobachtung' `
        -Titel ("Zuletzt installierte Programme seit {0:dd.MM.yyyy}: {1}" -f $grenze, $neu.Count) `
        -Detail 'Neueste zuerst. Mit Zeitpunkt des Vorfalls und den Aussagen des Benutzers abgleichen: Was wurde bewusst installiert?' `
        -ManuellePruefung 'Unbekannte Programme, Fernwartung oder Programme ohne Hersteller im Vorfallzeitraum genauer pruefen (Herkunft, Signatur, Autostart).' `
        -Daten (& $alsTabelle $neu)
    if ($programme.Count) {
        $alle = @($programme | Sort-Object @{ Expression = { if ($_.Installiert) { $_.Installiert } else { [datetime]::MinValue } }; Descending = $true }, Programm)
        Add-Finding -Kategorie $kat -Schwere 'Info' -BefundTyp 'Beobachtung' -Titel "Alle installierten Programme ($($programme.Count))" `
            -Detail 'Vollstaendige Liste aus den Deinstallationseintraegen, nach Installationsdatum sortiert.' -Daten (& $alsTabelle $alle)
    }

    # Kuerzlich installierte Fernwartung: typische Masche von Telefonbetruegern.
    foreach ($fw in @($neu | Where-Object Fernwartung)) {
        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel ("Fernwartungsprogramm kuerzlich installiert: {0} ({1:dd.MM.yyyy})" -f $fw.Programm, $fw.Installiert) `
            -Detail ("Version: {0}; Hersteller: {1}; Bereich: {2}; Ort: {3}" -f $fw.Version, $fw.Hersteller, $fw.Bereich, $fw.Ort) `
            -Begruendung 'Fernwartung, die im Untersuchungszeitraum installiert wurde - typisch nach Anrufen falscher Support-Mitarbeiter.' `
            -ManuellePruefung 'Benutzer fragen: Bewusst installiert? Wenn nein: Rechner vom Netz, Programm sichern und entfernen, Passwoerter und Online-Banking pruefen.'
    }
    if ($msiZeilen.Count) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -BefundTyp 'Beobachtung' -Titel "Installationen und Deinstallationen laut Windows Installer ($($msiZeilen.Count))" `
            -Detail 'Genaue Zeitpunkte aus dem Anwendungsprotokoll (MsiInstaller). Erfasst nur MSI-Pakete; viele Setup-Programme protokollieren hier nicht. Deinstallationen koennen auf entfernte Angreiferwerkzeuge hinweisen.' `
            -BelegReferenzen @($msiZeilen | ForEach-Object { $_.Referenz }) -Daten $msiZeilen
    }
}
