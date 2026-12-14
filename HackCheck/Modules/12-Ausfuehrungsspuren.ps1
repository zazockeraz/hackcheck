# Modul 12: Ausfuehrungsspuren (Execution Evidence)
# Wertet forensische Artefakte aus, die Windows ueber ausgefuehrte Programme fuehrt:
# BAM/DAM, UserAssist und Prefetch. So werden auch bereits beendete oder geloeschte
# Schadprogramme sichtbar (MITRE ATT&CK T1204, Forensik-Artefakte).

function Invoke-CheckAusfuehrungsspuren {
    $kat = 'Ausfuehrungsspuren'
    Add-Coverage $kat 'Begrenzt' 'BAM/DAM und Benutzer-UserAssist; Prefetch nur Dateimetadaten (bis 80 Detailzeilen), kein interner PF-Parser. Keine Amcache-, MFT-, USN- oder RAM-Auswertung.'
    $stichtag = (Get-Date).AddDays(-30)

    # ---------------------------------------------------------------- BAM/DAM (Background Activity Moderator)
    # Fuehrt pro Benutzer-SID die zuletzt ausgefuehrten Programme samt Zeitstempel.
    $bamBasis = @('HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
                  'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings',
                  'HKLM:\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings')
    $bamFunde = @()
    foreach ($basis in $bamBasis) {
        if (-not (Test-Path $basis)) { continue }
        foreach ($sid in (Get-ChildItem $basis -ErrorAction SilentlyContinue)) {
            $props = Get-ItemProperty $sid.PSPath -ErrorAction SilentlyContinue
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider','Version','SequenceNumber')) { continue }
                if ($p.Value -isnot [byte[]] -or $p.Value.Length -lt 8) { continue }
                try {
                    $ticks = [BitConverter]::ToInt64($p.Value, 0)
                    $zeit = [DateTime]::FromFileTime($ticks)
                } catch { $zeit = $null }
                if ($zeit -and $zeit -gt $stichtag) {
                    # Device-Volumes lassen sich nicht pauschal Laufwerk C: zuordnen.
                    $pfad = $p.Name
                    $verd = Test-VerdaechtigerPfad $pfad
                    $bamFunde += [pscustomobject]@{ Programm = $pfad; BenutzerSID = $sid.PSChildName; Quelle = $sid.PSPath; ZuletztAusgefuehrtUTC = $zeit.ToUniversalTime().ToString('o'); Auffaellig = if ($verd) { 'JA' } else { '' } }
                    if ($verd) {
                        Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Kuerzlich ausgefuehrtes Programm aus verdaechtigem Pfad (BAM): $([System.IO.Path]::GetFileName($pfad))" `
                            -Detail ("Vollpfad: {0}`nZuletzt ausgefuehrt: {1}" -f $pfad, $zeit) `
                            -ManuellePruefung 'BAM protokolliert tatsaechlich gestartete Programme. Eine Ausfuehrung aus Temp/AppData/Downloads sollte einer bewussten Aktion zuordenbar sein. Datei (falls noch vorhanden) per Hash bei VirusTotal pruefen.'
                    }
                }
            }
        }
    }
    if ($bamFunde.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Zuletzt ausgefuehrte Programme laut BAM (30 Tage, $($bamFunde.Count))" `
            -ManuellePruefung 'Chronik tatsaechlicher Programmstarts. Mit eigener Nutzung abgleichen - unbekannte Programme, v.a. zu ungewoehnlichen Zeiten, pruefen.' `
            -Daten ($bamFunde | Sort-Object ZuletztAusgefuehrtUTC -Descending)
    }

    # ---------------------------------------------------------------- UserAssist (ueber Explorer gestartete GUI-Programme)
    $uaBasis = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
    if (Test-Path $uaBasis) {
        $uaFunde = @()
        foreach ($guid in (Get-ChildItem $uaBasis -ErrorAction SilentlyContinue)) {
            $countKey = Join-Path $guid.PSPath 'Count'
            if (-not (Test-Path $countKey)) { continue }
            $props = Get-ItemProperty $countKey -ErrorAction SilentlyContinue
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                # Name ist ROT13-kodiert
                $dekodiert = -join ($p.Name.ToCharArray() | ForEach-Object {
                    $c = $_
                    if ($c -ge 'a' -and $c -le 'z') { [char](((([int]$c - 97) + 13) % 26) + 97) }
                    elseif ($c -ge 'A' -and $c -le 'Z') { [char](((([int]$c - 65) + 13) % 26) + 65) }
                    else { $c }
                })
                if ($dekodiert -match '(?i)\\(temp|appdata\\local\\temp|downloads|public|programdata)\\' -and $dekodiert -match '(?i)\.(exe|scr|bat|cmd|ps1|vbs|js)') {
                    $uaFunde += [pscustomobject]@{ Programm = $dekodiert }
                }
            }
        }
        if ($uaFunde.Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Ueber Explorer gestartete Programme aus verdaechtigen Pfaden (UserAssist, $($uaFunde.Count))" `
                -Detail 'UserAssist belegt, dass der Benutzer diese Programme per Doppelklick/Startmenue gestartet hat.' `
                -ManuellePruefung 'Einzelne Eintraege pruefen: bewusst gestartet? Programme aus Temp/Downloads deuten auf ausgefuehrte Schadsoftware (z.B. aus E-Mail-Anhang) hin.' `
                -Daten ($uaFunde | Select-Object -Unique Programm)
        }
    }

    # ---------------------------------------------------------------- Prefetch (Ausfuehrungsnachweis, nur mit Adminrechten lesbar)
    $prefetch = "$env:windir\Prefetch"
    if ($script:IstAdmin -and (Test-Path $prefetch)) {
        $pfDateien = @()
        try { $pfDateien = @([System.IO.DirectoryInfo]::new($prefetch).EnumerateFiles('*.pf') | Where-Object { $_.LastWriteTime -gt $stichtag }) } catch { }
        if ($pfDateien.Count -gt 0) {
            $verdPf = @($pfDateien | Where-Object { $_.Name -match '(?i)^(cmd|powershell|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|net|net1|whoami|nltest|psexec)' })
            $tab = $pfDateien | Sort-Object LastWriteTime -Descending | Select-Object -First 80 |
                ForEach-Object { [pscustomobject]@{ Programm = ($_.Name -replace '-[0-9A-F]{8}\.pf$',''); PrefetchDateiGeaendertUTC = $_.LastWriteTimeUtc.ToString('o') } }
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Prefetch: zuletzt ausgefuehrte Programme (30 Tage, $($pfDateien.Count))" `
                -ManuellePruefung 'Hier wird nur die Aenderungszeit der PF-Datei erfasst, nicht deren eingebettete Ausfuehrungszeiten oder Startzaehler. Fuer genaue Ausfuehrungsnachweise einen Prefetch-Parser einsetzen.' `
                -Daten $tab
            if ($verdPf.Count -ge 5) {
                Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "Haeufige Nutzung von System-/LOLBin-Tools laut Prefetch ($($verdPf.Count))" `
                    -Detail 'cmd, powershell, rundll32, certutil, bitsadmin, psexec, whoami, nltest etc. werden von Angreifern zum "Living off the Land" genutzt.' `
                    -ManuellePruefung 'Nur relevant, wenn Sie diese Tools nicht selbst nutzen. In Kombination mit anderen Befunden bewerten.' `
                    -Daten (@($verdPf) | ForEach-Object { [pscustomobject]@{ Programm = ($_.Name -replace '-[0-9A-F]{8}\.pf$',''); Zeit = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') } })
            }
        }
    } elseif (-not $script:IstAdmin) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Prefetch-Analyse uebersprungen (keine Adminrechte)' `
            -ManuellePruefung 'Scan als Administrator wiederholen, um Ausfuehrungsnachweise aus dem Prefetch-Ordner einzubeziehen.'
    }

    # ---------------------------------------------------------------- RunMRU / zuletzt getippte "Ausfuehren"-Befehle
    $runmru = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' -ErrorAction SilentlyContinue
    if ($runmru) {
        $befehle = @()
        foreach ($p in $runmru.PSObject.Properties) {
            if ($p.Name -match '^[a-z]$' -and $p.Value) { $befehle += [string]$p.Value }
        }
        $verdMru = @($befehle | Where-Object { Get-KommandoRisiko $_ })
        if ($verdMru.Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Verdaechtige Eintraege im 'Ausfuehren'-Verlauf ($($verdMru.Count))" `
                -Detail 'Ueber Windows+R eingegebene Befehle mit Angriffsmustern (kodierte PowerShell, mshta, downloads).' `
                -ManuellePruefung 'Haben Sie diese Befehle selbst eingegeben? Sonst hat evtl. jemand mit Zugriff Kommandos ausgefuehrt.' `
                -Daten $verdMru
        }
    }
}
