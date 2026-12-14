# Modul 01: Persistenz / Autostart
# Prueft alle gaengigen Persistenz-Mechanismen, mit denen sich Angreifer dauerhaft
# auf einem System einnisten (MITRE ATT&CK T1547, T1053, T1543, T1546).

function Invoke-CheckPersistenz {
    $kat = 'Persistenz / Autostart'

    # ---------------------------------------------------------------- Run-/RunOnce-Schluessel
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    $alleAutostarts = @()
    foreach ($key in $runKeys) {
        if (-not (Test-Path $key)) { continue }
        $props = Get-ItemProperty -Path $key
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $cmd  = [string]$p.Value
            $pfad = Get-PfadAusKommando $cmd
            $sig  = Get-Signatur $pfad
            $verd = Test-VerdaechtigerPfad $pfad
            $risiko = Get-KommandoRisiko $cmd
            $alleAutostarts += [pscustomobject]@{ Quelle = $key; Name = $p.Name; Befehl = $cmd; Signatur = $sig }
            if ($verd -or $risiko -or ($sig -in @('NotSigned','HashMismatch','DateiNichtGefunden'))) {
                $schwere = 'Mittel'
                if ($risiko -eq 'Hoch' -or ($verd -and $sig -ne 'Valid') -or $sig -eq 'HashMismatch') { $schwere = 'Hoch' }
                Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Auffaelliger Autostart-Eintrag: $($p.Name)" `
                    -Detail ("Quelle: {0}`nBefehl: {1}`nSignatur: {2}" -f $key, $cmd, $sig) `
                    -ManuellePruefung 'Ist das Programm bekannt und wurde es bewusst installiert? Herstellerseite pruefen, Datei bei virustotal.com hochladen (SHA256-Hash). Unbekannte Eintraege deuten auf Malware-Persistenz hin.' `
                    -ViewTyp 'Registry' -ViewZiel ("Get-ItemProperty -LiteralPath '{0}' | Select-Object '{1}'" -f $key.Replace("'","''"), $p.Name.Replace("'","''")) `
                    -FixBefehl ("Remove-ItemProperty -Path '{0}' -Name '{1}'" -f $key, $p.Name) `
                    -FixBeschreibung 'Entfernt diesen Autostart-Eintrag aus der Registry (die zugehoerige Datei bleibt bestehen - separat pruefen/entfernen).' `
                    -Daten ([pscustomobject]@{ Pfad = $pfad; Signatur = $sig; RisikoMuster = $risiko })
            }
        }
    }
    if ($alleAutostarts.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Alle Autostart-Registry-Eintraege ($($alleAutostarts.Count))" `
            -Detail 'Vollstaendige Liste aller Run-/RunOnce-Eintraege fuer die manuelle Durchsicht.' `
            -ManuellePruefung 'Jeden Eintrag pruefen: Kennen Sie das Programm? Stimmen Pfad und Signatur? Vergleich mit Sysinternals Autoruns empfohlen.' `
            -Daten $alleAutostarts
    }

    # ---------------------------------------------------------------- Winlogon (Userinit / Shell)
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) {
        $userinit = [string]$wl.Userinit
        if ($userinit -and ($userinit.TrimEnd(',').Trim() -notmatch '(?i)^[a-z]:\\windows\\system32\\userinit\.exe$')) {
            Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel 'Winlogon "Userinit" wurde manipuliert' `
                -Detail ("Aktueller Wert: {0}`nErwartet: C:\Windows\system32\userinit.exe," -f $userinit) `
                -ManuellePruefung 'Klassische Malware-Persistenz: Jedes zusaetzliche Programm hinter userinit.exe wird bei jeder Anmeldung gestartet. Zusaetzlichen Eintrag identifizieren und Datei analysieren.'
        }
        $shell = [string]$wl.Shell
        if ($shell -and $shell.Trim() -ne 'explorer.exe') {
            Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel 'Winlogon "Shell" wurde manipuliert' `
                -Detail ("Aktueller Wert: {0}`nErwartet: explorer.exe" -f $shell) `
                -ManuellePruefung 'Statt (oder zusaetzlich zu) explorer.exe wird ein fremdes Programm als Shell gestartet. Datei identifizieren und analysieren.'
        }
    }

    # ---------------------------------------------------------------- Image File Execution Options (Debugger-Hijack)
    $ifeoBasis = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    if (Test-Path $ifeoBasis) {
        foreach ($sub in (Get-ChildItem $ifeoBasis -ErrorAction SilentlyContinue)) {
            $dbg = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).Debugger
            if ($dbg) {
                $schwere = if ($dbg -match '(?i)vsjitdebugger') { 'Mittel' } else { 'Hoch' }
                Add-Finding -Kategorie $kat -Schwere $schwere -Titel "IFEO-Debugger gesetzt fuer: $($sub.PSChildName)" `
                    -Detail ("Debugger: {0}" -f $dbg) `
                    -ManuellePruefung 'IFEO-Debugger leiten den Start eines Programms auf ein anderes um (z.B. sethc.exe -> cmd.exe = Sticky-Keys-Backdoor). Pruefen, ob der Debugger legitim ist (z.B. Entwicklertools).'
            }
        }
        # SilentProcessExit-Persistenz
        $spe = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
        if (Test-Path $spe) {
            foreach ($sub in (Get-ChildItem $spe -ErrorAction SilentlyContinue)) {
                $mon = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).MonitorProcess
                if ($mon) {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "SilentProcessExit-Monitor fuer: $($sub.PSChildName)" `
                        -Detail ("MonitorProcess: {0}" -f $mon) `
                        -ManuellePruefung 'Seltene Persistenztechnik: Beim Beenden des Prozesses wird das angegebene Programm gestartet. Pruefen, ob das Monitor-Programm legitim ist.'
                }
            }
        }
    }

    # ---------------------------------------------------------------- AppInit_DLLs
    foreach ($winKey in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
                          'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
        $w = Get-ItemProperty $winKey -ErrorAction SilentlyContinue
        if ($w -and $w.AppInit_DLLs) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'AppInit_DLLs ist gesetzt (DLL-Injection in alle GUI-Prozesse)' `
                -Detail ("Schluessel: {0}`nAppInit_DLLs: {1}`nLoadAppInit_DLLs: {2}" -f $winKey, $w.AppInit_DLLs, $w.LoadAppInit_DLLs) `
                -ManuellePruefung 'Die angegebene DLL wird in nahezu jeden Prozess geladen. Herkunft der DLL pruefen (Signatur, Hersteller, VirusTotal). Auf modernen Systemen fast immer verdaechtig.'
        }
    }

    # ---------------------------------------------------------------- BootExecute
    $sm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
    if ($sm -and $sm.BootExecute) {
        $be = (@($sm.BootExecute) -join ' ').Trim()
        if ($be -ne 'autocheck autochk *') {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'BootExecute weicht vom Standard ab' `
                -Detail ("Aktuell: {0}`nStandard: autocheck autochk *" -f $be) `
                -ManuellePruefung 'Programme in BootExecute laufen sehr frueh beim Systemstart mit SYSTEM-Rechten. Zusaetzliche Eintraege identifizieren (manche Tuning-/Backup-Tools sind legitim).'
        }
    }

    # ---------------------------------------------------------------- Autostart-Ordner
    $startOrdner = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    )
    $startEintraege = @()
    foreach ($ordner in $startOrdner) {
        if (-not (Test-Path $ordner)) { continue }
        foreach ($datei in (Get-ChildItem $ordner -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $ziel = $datei.FullName; $argumente = ''
            if ($datei.Extension -eq '.lnk') {
                $lnk = Get-LnkZiel $datei.FullName
                if ($lnk) { $ziel = $lnk.Ziel; $argumente = $lnk.Argumente }
            }
            $sig = Get-Signatur $ziel
            $startEintraege += [pscustomobject]@{ Ordner = $ordner; Datei = $datei.Name; Ziel = $ziel; Argumente = $argumente; Signatur = $sig }
            $risiko = Get-KommandoRisiko ("$ziel $argumente")
            if ((Test-VerdaechtigerPfad $ziel) -or $risiko -or ($sig -in @('NotSigned','HashMismatch')) -or ($datei.Extension -in @('.vbs','.js','.bat','.cmd','.ps1','.hta'))) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Auffaelliger Eintrag im Autostart-Ordner: $($datei.Name)" `
                    -Detail ("Ziel: {0}`nArgumente: {1}`nSignatur: {2}" -f $ziel, $argumente, $sig) `
                    -ManuellePruefung 'Skripte oder unsignierte Programme im Autostart-Ordner sind ein klassischer Malware-Indikator. Dateiinhalt pruefen bzw. Hash bei VirusTotal pruefen.' `
                    -ViewTyp 'Datei' -ViewZiel $datei.FullName
            }
        }
    }
    if ($startEintraege.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Eintraege in Autostart-Ordnern ($($startEintraege.Count))" `
            -ManuellePruefung 'Alle Eintraege auf bekannte, bewusst installierte Software pruefen.' -Daten $startEintraege
    }

    # ---------------------------------------------------------------- Geplante Aufgaben
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue
    $nichtMsTasks = @()
    foreach ($t in $tasks) {
        foreach ($a in @($t.Actions)) {
            if (-not $a.Execute) { continue }
            $cmd  = ("{0} {1}" -f $a.Execute, $a.Arguments).Trim()
            $pfad = Get-PfadAusKommando $a.Execute
            $bew = Get-KommandoBewertung $cmd
            $risiko = $bew.Stufe
            $verd = (Test-VerdaechtigerPfad $pfad) -and -not ((Test-DefenderPlattformPfad $pfad) -and (Get-Signatur $pfad) -eq 'Valid')
            if ($risiko -eq 'Hoch' -or $verd) {
                $sig = Get-Signatur $pfad
                $schwere = if ($risiko -eq 'Hoch' -or ($verd -and $sig -ne 'Valid')) { 'Hoch' } else { 'Mittel' }
                Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Auffaellige geplante Aufgabe: $($t.TaskPath)$($t.TaskName)" `
                    -Detail ("Befehl: {0}`nStatus: {1}`nSignatur: {2}" -f $cmd, $t.State, $sig) `
                    -Begruendung $(if ($risiko -eq 'Hoch') { 'Aufgabenbefehl: ' + ($bew.Gruende -join '; ') } else { "Programm in benutzerbeschreibbarem Ordner, Signatur: $sig" }) `
                    -ManuellePruefung 'Aufgabenplanung oeffnen (taskschd.msc), Aufgabe suchen, Trigger und Aktion pruefen. Aufgaben mit versteckten PowerShell-Kommandos oder Programmen aus Temp/AppData sind hochverdaechtig.' `
                    -ViewTyp 'Konsole' -ViewZiel ("Get-ScheduledTask -TaskName '{0}' -TaskPath '{1}' | Select-Object -ExpandProperty Actions" -f $t.TaskName.Replace("'","''"), $t.TaskPath.Replace("'","''")) `
                    -FixBefehl ("Disable-ScheduledTask -TaskName '{0}' -TaskPath '{1}'" -f $t.TaskName, $t.TaskPath) `
                    -FixBeschreibung 'Deaktiviert die geplante Aufgabe (loescht sie nicht - so bleibt sie zur Analyse erhalten). Vollstaendig entfernen ggf. mit Unregister-ScheduledTask.'
            }
        }
        if ($t.TaskPath -notlike '\Microsoft\*') {
            $aktion = (@($t.Actions) | ForEach-Object { ("{0} {1}" -f $_.Execute, $_.Arguments).Trim() }) -join ' | '
            $nichtMsTasks += [pscustomobject]@{ Pfad = $t.TaskPath; Name = $t.TaskName; Status = [string]$t.State; Aktion = $aktion; Autor = $t.Author }
        }
    }
    if ($nichtMsTasks.Count -gt 0) {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Geplante Aufgaben ausserhalb \Microsoft\ ($($nichtMsTasks.Count))" `
            -ManuellePruefung 'Liste durchsehen: Gehoert jede Aufgabe zu bekannter Software (Updater etc.)? Unbekannte Aufgaben in taskschd.msc im Detail pruefen.' `
            -Daten $nichtMsTasks
    }

    # ---------------------------------------------------------------- Dienste
    $dienste = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue
    $auffaelligeDienste = @()
    foreach ($d in $dienste) {
        $pn = [string]$d.PathName
        if (-not $pn) { continue }
        $pfad = Get-PfadAusKommando $pn
        $imWindir = $pfad -and $pfad.StartsWith($env:windir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
        $verd = Test-VerdaechtigerPfad $pfad
        $unquoted = (-not $pn.StartsWith('"')) -and $pfad -and ($pfad -match '\s') -and (-not $imWindir)
        $sig = 'Uebersprungen'
        if (-not $imWindir) { $sig = Get-Signatur $pfad }
        # Defender-Plattform liegt regulaer unter ProgramData; nur mit gueltiger Signatur ausnehmen.
        if ($verd -and $sig -eq 'Valid' -and (Test-DefenderPlattformPfad $pfad)) { $verd = $false }
        if ($verd -or ($sig -in @('NotSigned','HashMismatch','DateiNichtGefunden'))) {
            $schwere = if ($verd -and $sig -ne 'Valid') { 'Hoch' } else { 'Mittel' }
            Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Auffaelliger Dienst: $($d.Name)" `
                -Detail ("Anzeigename: {0}`nPfad: {1}`nSignatur: {2}`nStarttyp: {3} / Status: {4}" -f $d.DisplayName, $pn, $sig, $d.StartMode, $d.State) `
                -Begruendung $(if ($verd -and $sig -ne 'Valid') { "Dienstprogramm in benutzerbeschreibbarem Ordner ohne gueltige Signatur ($sig)" } elseif ($verd) { 'Signierter Dienst in benutzerbeschreibbarem Ordner (z.B. ProgramData); meist Hersteller-Updater' } else { "Dienstprogramm ohne gueltige Signatur ($sig)" }) `
                -ManuellePruefung 'Dienst in services.msc pruefen: Hersteller/Beschreibung vorhanden? Binaerpfad plausibel? Dienste aus Temp/ProgramData/AppData oder ohne Signatur sind verdaechtig (Malware installiert sich gern als Dienst).'
            $auffaelligeDienste += $d.Name
        } elseif ($unquoted) {
            Add-Finding -Kategorie $kat -Schwere 'Niedrig' -Titel "Dienst mit unquotiertem Pfad (Rechteausweitung moeglich): $($d.Name)" `
                -Detail ("Pfad: {0}" -f $pn) `
                -ManuellePruefung 'Kein direkter Hack-Indikator, aber eine ausnutzbare Schwachstelle: Pfad mit Leerzeichen ohne Anfuehrungszeichen. Hersteller-Update pruefen.'
        }
    }

    # ---------------------------------------------------------------- WMI-Event-Subscriptions
    if ($script:IstAdmin) {
        try {
            $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventConsumer' -ErrorAction Stop
            foreach ($c in @($consumer)) {
                $klasse = $c.CimClass.CimClassName
                if ($klasse -in @('CommandLineEventConsumer','ActiveScriptEventConsumer')) {
                    $inhalt = if ($klasse -eq 'CommandLineEventConsumer') { $c.CommandLineTemplate } else { $c.ScriptText }
                    Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel "WMI-Persistenz gefunden: $($c.Name) ($klasse)" `
                        -Detail ("Ausgefuehrter Inhalt:`n{0}" -f $inhalt) `
                        -ManuellePruefung 'WMI-Consumer werden von Malware und legitimer Verwaltungssoftware genutzt. Zugehoerige Filter/Bindings, Inhalt und Herkunft pruefen; die Existenz allein beweist keinen Angriff.'
                }
            }
            $filter = @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -notmatch '(?i)^(SCM Event Log Filter|BVTFilter)$' })
            if ($filter.Count -gt 0) {
                Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Nicht-standardmaessige WMI-Event-Filter ($($filter.Count))" `
                    -ManuellePruefung 'Pruefen, welche Software die Filter angelegt hat. Verdaechtig, wenn keine Verwaltungssoftware (SCCM u.ae.) im Einsatz ist.' `
                    -Daten (@($filter) | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Abfrage = $_.Query } })
            }
        } catch {
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'WMI-Subscriptions konnten nicht gelesen werden' -Detail $_.Exception.Message
        }
    } else {
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'WMI-Persistenz-Pruefung uebersprungen (keine Adminrechte)' `
            -ManuellePruefung 'Scan als Administrator wiederholen, um WMI-Event-Subscriptions zu pruefen.'
    }

    # ---------------------------------------------------------------- PowerShell-Profile
    $profilPfade = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost) | Select-Object -Unique
    foreach ($pp in $profilPfade) {
        if ($pp -and (Test-Path -LiteralPath $pp)) {
            $inhalt = Get-Content -LiteralPath $pp -Raw -ErrorAction SilentlyContinue
            $vorschau = if ($inhalt.Length -gt 800) { $inhalt.Substring(0, 800) + ' ...' } else { $inhalt }
            $risiko = Get-KommandoRisiko $inhalt
            $schwere = if ($risiko -eq 'Hoch') { 'Hoch' } else { 'Mittel' }
            Add-Finding -Kategorie $kat -Schwere $schwere -Titel "PowerShell-Profil vorhanden: $pp" `
                -Detail 'PowerShell-Profile werden bei jedem PowerShell-Start ausgefuehrt und sind ein beliebter Persistenzort.' `
                -ManuellePruefung 'Inhalt pruefen: Selbst angelegt? Enthaelt er Downloads, kodierte Befehle oder unbekannte Funktionen?' `
                -Daten $vorschau
        }
    }

    # ---------------------------------------------------------------- COM-Hijacking (HKCU CLSID)
    $clsidBasis = 'HKCU:\Software\Classes\CLSID'
    if (Test-Path $clsidBasis) {
        $comEintraege = @()
        foreach ($clsid in (Get-ChildItem $clsidBasis -ErrorAction SilentlyContinue)) {
            foreach ($serverTyp in @('InprocServer32','LocalServer32')) {
                $srvPfad = Join-Path $clsid.PSPath $serverTyp
                if (Test-Path $srvPfad) {
                    $wert = (Get-ItemProperty $srvPfad -ErrorAction SilentlyContinue).'(default)'
                    if ($wert) { $comEintraege += [pscustomobject]@{ CLSID = $clsid.PSChildName; Typ = $serverTyp; Ziel = $wert; Signatur = (Get-Signatur (Get-PfadAusKommando $wert)) } }
                }
            }
        }
        if ($comEintraege.Count -gt 0) {
            $unsigniert = @($comEintraege | Where-Object { $_.Signatur -in @('NotSigned','HashMismatch','DateiNichtGefunden') -or (Test-VerdaechtigerPfad $_.Ziel) })
            $schwere = if ($unsigniert.Count -gt 0) { 'Hoch' } else { 'Mittel' }
            Add-Finding -Kategorie $kat -Schwere $schwere -Titel "Benutzerdefinierte COM-Server in HKCU ($($comEintraege.Count)) - moegliches COM-Hijacking" `
                -Detail 'CLSID-Eintraege unter HKCU ueberschreiben systemweite COM-Objekte fuer diesen Benutzer. Das wird von Malware fuer Persistenz genutzt, aber auch von mancher legitimer Software.' `
                -ManuellePruefung 'Jede Ziel-DLL/-EXE pruefen: Gehoert sie zu bekannter Software? Unsignierte Dateien in AppData/Temp sind hochverdaechtig.' `
                -Daten $comEintraege
        }
    }
}
