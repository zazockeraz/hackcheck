# Modul 09: Persistenz (Erweitert)
# Deckt fortgeschrittene Autostart-Ankerpunkte (ASEPs) ab, die Angreifer neben den
# klassischen Run-Keys nutzen: LSA-/SSP-Pakete, Active Setup, Accessibility-Backdoors,
# netsh-/Print-/Time-Provider-DLLs, Logon-Skripte, Screensaver, AppCertDLLs u.v.m.
# (MITRE ATT&CK T1547, T1546, T1556).

function Invoke-CheckPersistenzErweitert {
    $kat = 'Persistenz (Erweitert)'

    function Get-RegProps { param([string]$Pfad)
        if (Test-Path $Pfad) { return Get-ItemProperty $Pfad -ErrorAction SilentlyContinue }
        return $null
    }
    function Resolve-System32Dll { param([string]$Name)
        $n = $Name.Trim()
        if ($n -notmatch '\.dll$') { $n = "$n.dll" }
        if ($n -match '[\\/]') { return [Environment]::ExpandEnvironmentVariables($n) }
        return (Join-Path "$env:windir\System32" $n)
    }

    # ---------------------------------------------------------------- LSA: Security/Authentication/Notification Packages + SSP
    $lsa = Get-RegProps 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $secProv = Get-RegProps 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders'
    $paketQuellen = @(
        @{ Feld = 'Security Packages';       Werte = $lsa.'Security Packages' }
        @{ Feld = 'Authentication Packages'; Werte = $lsa.'Authentication Packages' }
        @{ Feld = 'Notification Packages';   Werte = $lsa.'Notification Packages' }
        @{ Feld = 'SecurityProviders';       Werte = ($secProv.SecurityProviders -split '\s*,\s*') }
    )
    foreach ($q in $paketQuellen) {
        foreach ($p in @($q.Werte)) {
            if ([string]::IsNullOrWhiteSpace($p) -or $p -eq '""') { continue }
            $dll = Resolve-System32Dll $p
            $sig = Get-Signatur $dll
            if ($sig -in @('NotSigned','HashMismatch') -or (Test-VerdaechtigerPfad $dll)) {
                Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel "Verdaechtiges LSA-Paket ($($q.Feld)): $p" `
                    -Detail ("Aufgeloest: {0}`nSignatur: {1}" -f $dll, $sig) `
                    -ManuellePruefung 'LSA-Pakete/Security-Support-Provider werden in den LSASS-Prozess geladen und koennen Passwoerter im Klartext abgreifen (z.B. Password-Filter-DLL). Nicht-Microsoft-signierte Eintraege hier sind hochverdaechtig. Herkunft der DLL pruefen.'
            }
        }
    }

    # ---------------------------------------------------------------- AppCertDLLs (Injection in jeden CreateProcess)
    $appcert = Get-RegProps 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    if ($appcert) {
        foreach ($p in $appcert.PSObject.Properties) {
            if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "AppCertDLL registriert: $($p.Name)" `
                -Detail ("Wert: {0}`nSignatur: {1}" -f $p.Value, (Get-Signatur (Get-PfadAusKommando ([string]$p.Value)))) `
                -ManuellePruefung 'AppCertDLLs werden in praktisch jeden neu gestarteten Prozess geladen - fast immer boesartig. Datei pruefen und Schluessel entfernen.'
        }
    }

    # ---------------------------------------------------------------- Accessibility-Backdoors (ersetzte Bedienhilfen)
    $accBins = @('sethc.exe','utilman.exe','osk.exe','magnify.exe','narrator.exe','displayswitch.exe','atbroker.exe')
    foreach ($bin in $accBins) {
        $pfad = Join-Path "$env:windir\System32" $bin
        if (-not (Test-Path $pfad)) { continue }
        $sig = Get-Signatur $pfad
        $originalName = ''
        try { $originalName = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($pfad).OriginalFilename } catch { }
        # Angreifer ersetzen die Bedienhilfe oft durch eine Kopie von cmd/powershell -
        # das verraet der OriginalFilename. Legitime MUI-Namen (utilman2.exe, SR.exe,
        # ScreenMagnifier.exe ...) NICHT als Manipulation werten.
        $ersetztDurchTool = $originalName -match '(?i)\b(cmd|powershell|pwsh|regedit|explorer|rundll32|mshta|taskmgr|wscript|cscript)\b'
        if ($sig -in @('NotSigned','HashMismatch') -or $ersetztDurchTool) {
            Add-Finding -Kategorie $kat -Schwere 'Kritisch' -Titel "Bedienhilfe moeglicherweise ersetzt: $bin" `
                -Detail ("Pfad: {0}`nSignatur: {1}`nOriginalName laut Datei: {2}" -f $pfad, $sig, $originalName) `
                -ManuellePruefung 'Klassische Backdoor: sethc.exe/utilman.exe werden durch cmd.exe ersetzt und lassen sich vom Anmeldebildschirm aus (5x Umschalt / Windows+U) als SYSTEM starten. Datei mit Original vergleichen (sfc /scannow).'
        }
    }

    # ---------------------------------------------------------------- Active Setup (StubPath laeuft je Benutzer beim ersten Logon)
    foreach ($hive in @('HKLM','HKCU')) {
        foreach ($pfad in @("${hive}:\SOFTWARE\Microsoft\Active Setup\Installed Components",
                           "${hive}:\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components")) {
            if (-not (Test-Path $pfad)) { continue }
            foreach ($sub in (Get-ChildItem $pfad -ErrorAction SilentlyContinue)) {
                $stub = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).StubPath
                if ($stub) {
                    # Viele legitime Windows-Active-Setup-Eintraege nutzen rundll32/regsvr32
                    # (z.B. mscories.dll,Install). Daher nur HOHES Risiko oder verdaechtigen
                    # Pfad melden, nicht generische System-Tools.
                    $risiko = Get-KommandoRisiko $stub
                    $verd = Test-VerdaechtigerPfad (Get-PfadAusKommando $stub)
                    if ($risiko -eq 'Hoch' -or $verd) {
                        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Verdaechtiger Active-Setup-Eintrag: $($sub.PSChildName)" `
                            -Detail ("StubPath: {0}" -f $stub) `
                            -ManuellePruefung 'Active-Setup-StubPath-Befehle laufen bei der ersten Anmeldung jedes Benutzers. Befehl pruefen; verdaechtig bei Skript-/Temp-/kodierten Kommandos.'
                    }
                }
            }
        }
    }

    # ---------------------------------------------------------------- netsh Helper-DLLs
    $netsh = Get-RegProps 'HKLM:\SOFTWARE\Microsoft\Netsh'
    if ($netsh) {
        foreach ($p in $netsh.PSObject.Properties) {
            if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $dll = Resolve-System32Dll ([string]$p.Value)
            $sig = Get-Signatur $dll
            if ($sig -in @('NotSigned','HashMismatch')) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "netsh-Helper-DLL nicht vertrauenswuerdig: $($p.Value)" `
                    -Detail ("Aufgeloest: {0}`nSignatur: {1}" -f $dll, $sig) `
                    -ManuellePruefung 'netsh laedt registrierte Helper-DLLs - ein bekannter Persistenzort. Nicht-signierte DLLs pruefen.'
            }
        }
    }

    # ---------------------------------------------------------------- Print Monitors / Processors
    foreach ($druckPfad in @('HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors',
                           'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors')) {
        if (-not (Test-Path $druckPfad)) { continue }
        foreach ($sub in (Get-ChildItem $druckPfad -ErrorAction SilentlyContinue)) {
            $drv = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).Driver
            if ($drv) {
                $dll = Resolve-System32Dll $drv
                $sig = Get-Signatur $dll
                # Print-Prozessor-DLLs liegen teils im Spool-Verzeichnis (Aufloesung dann
                # "nicht gefunden") - nur explizit unsignierte/manipulierte melden.
                if ($sig -in @('NotSigned','HashMismatch')) {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Print-Monitor/-Prozessor mit fremder DLL: $($sub.PSChildName)" `
                        -Detail ("Driver: {0}`nAufgeloest: {1}`nSignatur: {2}" -f $drv, $dll, $sig) `
                        -ManuellePruefung 'Print-Monitor-DLLs werden vom Spooler-Dienst mit SYSTEM-Rechten geladen (siehe CVE-Angriffe/PrintNightmare-Persistenz). Unbekannte DLLs pruefen.'
                }
            }
        }
    }

    # ---------------------------------------------------------------- Time Provider-DLLs
    $tpBasis = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders'
    if (Test-Path $tpBasis) {
        foreach ($sub in (Get-ChildItem $tpBasis -ErrorAction SilentlyContinue)) {
            $dllName = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).DllName
            if ($dllName) {
                $dll = [Environment]::ExpandEnvironmentVariables($dllName)
                $sig = Get-Signatur $dll
                if ($sig -in @('NotSigned','HashMismatch')) {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Time-Provider-DLL nicht vertrauenswuerdig: $($sub.PSChildName)" `
                        -Detail ("DllName: {0}`nSignatur: {1}" -f $dll, $sig) `
                        -ManuellePruefung 'Der Windows-Zeitdienst laedt registrierte Provider-DLLs mit SYSTEM-Rechten. Unbekannte DLLs pruefen.'
                }
            }
        }
    }

    # ---------------------------------------------------------------- Winlogon Notify / GinaDLL / TaskMan / weitere
    $winlogon = Get-RegProps 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    foreach ($feld in @('GinaDLL','TaskMan','AppSetup','GpNetworkStartTimeoutPolicyValue')) {
        if ($winlogon -and $winlogon.PSObject.Properties[$feld] -and $winlogon.$feld) {
            if ($feld -in @('GinaDLL','TaskMan','AppSetup')) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Winlogon-Wert gesetzt: $feld = $($winlogon.$feld)" `
                    -ManuellePruefung 'GinaDLL/TaskMan/AppSetup sind veraltete, selten legitime Winlogon-Erweiterungen und ein Persistenzort. Wert pruefen.'
            }
        }
    }
    $notify = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify'
    if (Test-Path $notify) {
        foreach ($sub in (Get-ChildItem $notify -ErrorAction SilentlyContinue)) {
            $dllName = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).DllName
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Winlogon-Notify-Paket vorhanden: $($sub.PSChildName)" `
                -Detail ("DllName: {0}" -f $dllName) `
                -ManuellePruefung 'Winlogon\Notify ist auf modernen Windows-Versionen praktisch immer boesartig (Persistenz bei Logon-Events). DLL pruefen.'
        }
    }

    # ---------------------------------------------------------------- Logon-Skripte (Userinit-Mpr + GPO)
    $envKey = Get-RegProps 'HKCU:\Environment'
    if ($envKey -and $envKey.UserInitMprLogonScript) {
        Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Logon-Skript ueber UserInitMprLogonScript gesetzt" `
            -Detail ("Wert: {0}" -f $envKey.UserInitMprLogonScript) `
            -ManuellePruefung 'Dieser Registry-Wert startet bei jeder Anmeldung ein Skript/Programm - beliebte, leicht uebersehene Persistenz. Wert pruefen und ggf. entfernen.'
    }
    foreach ($skriptTyp in @('Logon','Logoff','Startup','Shutdown')) {
        foreach ($hive in @('HKCU','HKLM')) {
            $gpBasis = "${hive}:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\$skriptTyp"
            if (-not (Test-Path $gpBasis)) { continue }
            foreach ($sub in (Get-ChildItem $gpBasis -Recurse -ErrorAction SilentlyContinue)) {
                $script = (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).Script
                if ($script) {
                    Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "GPO-$skriptTyp-Skript konfiguriert" `
                        -Detail ("Skript: {0}`nParameter: {1}" -f $script, (Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue).Parameters) `
                        -ManuellePruefung 'Auf Firmenrechnern legitim (IT). Auf Privatrechnern ohne Domaene verdaechtig - Skriptdatei pruefen.'
                }
            }
        }
    }

    # ---------------------------------------------------------------- Screensaver
    $desktop = Get-RegProps 'HKCU:\Control Panel\Desktop'
    if ($desktop -and $desktop.'SCRNSAVE.EXE') {
        $scr = [Environment]::ExpandEnvironmentVariables($desktop.'SCRNSAVE.EXE')
        if ((Test-VerdaechtigerPfad $scr) -or ($scr -notmatch '(?i)\\system32\\|\\windows\\')) {
            $sig = Get-Signatur $scr
            if ($sig -ne 'Valid') {
                Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Bildschirmschoner aus ungewoehnlichem Pfad: $scr" `
                    -Detail ("Signatur: {0}" -f $sig) `
                    -ManuellePruefung 'Ein .scr ist eine ausfuehrbare Datei und startet nach Inaktivitaet. Aus Temp/AppData stammende Screensaver sind ein Persistenzindikator.'
            }
        }
    }

    # ---------------------------------------------------------------- KnownDLLs (nur ungewoehnliche Zusatzeintraege grob melden)
    $knownDlls = Get-RegProps 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs'
    if ($knownDlls) {
        foreach ($p in $knownDlls.PSObject.Properties) {
            if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider','DllDirectory','DllDirectory32')) { continue }
            $dll = Resolve-System32Dll ([string]$p.Value)
            $sig = Get-Signatur $dll
            # Hinweis: Manche KnownDLLs (z.B. ARM-Emulation xtajit/wowarmhw) existieren nur
            # auf bestimmten Architekturen - "nicht gefunden" ist daher kein Befund.
            if ($sig -in @('NotSigned','HashMismatch')) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "KnownDLLs-Eintrag nicht vertrauenswuerdig: $($p.Name) -> $($p.Value)" `
                    -Detail ("Signatur: {0}" -f $sig) `
                    -ManuellePruefung 'KnownDLLs werden bevorzugt geladen; manipulierte Eintraege ermoeglichen DLL-Hijacking systemweit. Pruefen.'
            }
        }
    }
}
