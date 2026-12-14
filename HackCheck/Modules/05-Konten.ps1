# Modul 05: Benutzerkonten
# Sucht nach versteckten/unerwarteten Konten und verdaechtigen Gruppenmitgliedschaften
# (MITRE ATT&CK T1136, T1078).

function Invoke-CheckKonten {
    $kat = 'Benutzerkonten'

    # ---------------------------------------------------------------- Lokale Konten
    $konten = @(Get-LocalUser -ErrorAction SilentlyContinue)
    if ($konten.Count -gt 0) {
        $tab = $konten | ForEach-Object {
            [pscustomobject]@{
                Name              = $_.Name
                Aktiviert         = $_.Enabled
                LetzteAnmeldung   = if ($_.LastLogon) { $_.LastLogon.ToString('yyyy-MM-dd HH:mm') } else { 'nie' }
                PasswortGesetzt   = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('yyyy-MM-dd') } else { '-' }
                Beschreibung      = $_.Description
            }
        }
        Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Lokale Benutzerkonten ($($konten.Count))" `
            -ManuellePruefung 'Jedes aktivierte Konto muss erklaerbar sein. Unbekannte Konten mit kuerzlich gesetztem Passwort sind ein starker Indikator fuer einen Angreifer-Zugang.' `
            -Daten $tab

        foreach ($k in $konten) {
            if ($k.Name -ieq 'Gast' -or $k.Name -ieq 'Guest') {
                if ($k.Enabled) {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel 'Gast-Konto ist aktiviert' `
                        -ManuellePruefung 'Das Gast-Konto ist standardmaessig deaktiviert. Wenn nicht bewusst aktiviert: deaktivieren ("net user Gast /active:no") und klaeren, wer es aktiviert hat.'
                }
            } elseif ($k.Name -in @('DefaultAccount','WDAGUtilityAccount') -and $k.Enabled) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "System-Reservekonto ist aktiviert: $($k.Name)" `
                    -ManuellePruefung 'Diese Konten sind normalerweise deaktiviert. Aktivierung deutet auf Missbrauch als unauffaelliger Zugang hin.'
            } elseif ($k.Name.EndsWith('$')) {
                Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Konto mit '$'-Endung gefunden: $($k.Name)" `
                    -Detail 'Konten mit $-Endung werden in manchen Auflistungen (net user) versteckt - eine bekannte Angreifer-Technik.' `
                    -ManuellePruefung 'Wenn das Konto nicht zu bekannter Software gehoert: Erstellungszeitpunkt und Gruppenzugehoerigkeit pruefen (lusrmgr.msc).'
            }
        }
    }

    # ---------------------------------------------------------------- Administratoren-Gruppe (sprachunabhaengig ueber SID)
    $adminGruppe = Get-LocalGroup -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq 'S-1-5-32-544' }
    if ($adminGruppe) {
        try {
            $mitglieder = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel "Mitglieder der Administratoren-Gruppe ($($mitglieder.Count))" `
                -ManuellePruefung 'Jedes Mitglied muss erklaerbar sein. Ein unbekanntes Konto mit Adminrechten ist ein kritischer Befund - dann Erstellungszeitpunkt im Security-Eventlog (Ereignis 4720/4732) pruefen.' `
                -Daten ($mitglieder | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Typ = [string]$_.ObjectClass; Quelle = [string]$_.PrincipalSource } })

            # Lokale Admin-Mitglieder, die in der normalen Kontenliste fehlen (versteckte Konten).
            $bekannteSids = @($konten | ForEach-Object { $_.SID.Value })
            $adminSchutz = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).TypeOfAdminApprovalMode -eq 2
            foreach ($mg in $mitglieder) {
                if ([string]$mg.PrincipalSource -ne 'Local' -or [string]$mg.ObjectClass -notin @('Benutzer','User')) { continue }
                $sid = [string]$mg.SID.Value
                if (-not $sid -or $sid -in $bekannteSids) { continue }
                $kurzName = ([string]$mg.Name -split '\\')[-1]
                $basisName = if ($kurzName -match '^ADMIN_(.+)$') { $Matches[1] } else { '' }
                $profil = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue
                $profilInfo = if ($profil) { "Profil: $($profil.LocalPath), zuletzt benutzt: $($profil.LastUseTime)" } else { 'Kein Benutzerprofil vorhanden.' }
                if ($adminSchutz -and $basisName -and ($konten | Where-Object { $_.Name -ieq $basisName })) {
                    Add-Finding -Kategorie $kat -Schwere 'Info' -BefundTyp 'Beobachtung' -Titel "Systemkonto des Windows-Administratorschutzes: $kurzName" `
                        -Detail "Windows-Administratorschutz ist aktiv (TypeOfAdminApprovalMode=2). Windows fuehrt erhoehte Programme von '$basisName' unter diesem versteckten, systemverwalteten Konto aus. $profilInfo" `
                        -Begruendung 'Regulaeres, von Windows erzeugtes Schattenkonto; kein Angriffsindikator.' `
                        -ManuellePruefung 'Erhoehte Scans laufen unter diesem Konto: HKCU-, Browser- und Office-Pruefungen beziehen sich dann auf sein Profil, nicht auf das des angemeldeten Benutzers.'
                } else {
                    Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Verstecktes Administratorkonto: $kurzName" `
                        -Detail "Mitglied der Administratoren (SID $sid), erscheint aber nicht in der normalen Kontenliste. $profilInfo" `
                        -Begruendung 'Admin-Konto, das in net user/Get-LocalUser fehlt - typische Tarnung fuer Hintertuer-Zugaenge.' -Gewicht 25 `
                        -ManuellePruefung 'Pruefen, wer das Konto angelegt hat (Security-Ereignisse 4720/4732). Hinweis: Mit aktivem Windows-Administratorschutz sind Konten ADMIN_<Benutzer> normal.'
                }
            }
        } catch {
            Add-Finding -Kategorie $kat -Schwere 'Info' -Titel 'Administratoren-Gruppe konnte nicht vollstaendig gelesen werden' `
                -Detail $_.Exception.Message `
                -ManuellePruefung 'Mitglieder manuell pruefen: "net localgroup Administratoren" bzw. lusrmgr.msc.'
        }
    }

    # ---------------------------------------------------------------- Remotedesktopbenutzer
    try {
        $rdpMitglieder = @(Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction Stop)
        if ($rdpMitglieder.Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Mittel' -Titel "Mitglieder in 'Remotedesktopbenutzer' ($($rdpMitglieder.Count))" `
                -ManuellePruefung 'Diese Konten duerfen sich per RDP anmelden. Auf Privatrechnern sollte die Gruppe leer sein, wenn RDP nicht genutzt wird.' `
                -Daten ($rdpMitglieder | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Typ = [string]$_.ObjectClass } })
        }
    } catch { }

    # ---------------------------------------------------------------- Vor dem Anmeldebildschirm versteckte Konten
    $userList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    if (Test-Path $userList) {
        $versteckt = (Get-ItemProperty $userList).PSObject.Properties |
            Where-Object { $_.Name -notin @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') -and $_.Value -eq 0 } |
            ForEach-Object { $_.Name }
        if (@($versteckt).Count -gt 0) {
            Add-Finding -Kategorie $kat -Schwere 'Hoch' -Titel "Konten werden vor dem Anmeldebildschirm versteckt: $($versteckt -join ', ')" `
                -Detail 'Der Registry-Schluessel SpecialAccounts\UserList blendet Konten auf dem Anmeldebildschirm aus - eine typische Backdoor-Verschleierung.' `
                -ManuellePruefung 'Wenn nicht selbst konfiguriert: Konto und Registry-Eintrag pruefen. Angreifer verstecken so ihre Zugangs-Konten.'
        }
    }
}
