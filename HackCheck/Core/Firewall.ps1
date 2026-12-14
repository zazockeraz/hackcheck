# Ausschliesslich lokale eingehende Freigaben bearbeiten. Keine Befehle aus Berichten.
function ConvertFrom-HCFirewallRegistryRule {
    param([string]$Id, [string]$Wert, [string]$Quelle)
    $fields=@{}
    foreach ($part in ($Wert -split '\|')) {
        $pair=$part -split '=',2
        if ($pair.Count -ne 2) { continue }
        if (-not $fields.ContainsKey($pair[0])) { $fields[$pair[0]]=@() }
        $fields[$pair[0]]+= $pair[1]
    }
    if ($fields.Action -notcontains 'Allow' -or $fields.Active -notcontains 'TRUE' -or $fields.Dir -notcontains 'In') { return }
    [pscustomobject]@{
        RegelId=$Id; Regel=($fields.Name -join ', '); Quelle=$Quelle
        Programm=($fields.App -join ', '); Dienst=($fields.Svc -join ', ')
        Protokoll=($fields.Protocol -join ', '); LokalePorts=($fields.LPort -join ', ')
        RemotePorts=($fields.RPort -join ', '); RemoteAdressen=(@($fields.RA4)+@($fields.RA6) -join ', ')
        Profile=($fields.Profile -join ', '); RegistryWert=$Wert
    }
}

function Test-HCFirewallAdmin {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-HCFirewallRule {
    param([Parameter(Mandatory)][string]$Name)
    # -Name kann Wildcards auswerten. Deshalb exakt aus dem lokalen Store waehlen.
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -eq $Name })
    if ($rules.Count -ne 1) { throw 'Regel nicht eindeutig im lokalen PersistentStore vorhanden. Liste neu laden.' }
    $rule = $rules[0]
    if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Allow' -or [string]$rule.Enabled -ne 'True') {
        throw 'Die Regel ist keine aktivierte eingehende Freigabe mehr. Liste neu laden.'
    }
    $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop | Where-Object { $_.Name -eq $Name })
    if ($active.Count -ne 1 -or [string]$active[0].PolicyStoreSourceType -ne 'Local') {
        throw 'Keine eindeutige lokale Regel im ActiveStore. Gruppenrichtlinien und andere verwaltete Quellen werden nicht geaendert.'
    }
    return $rule
}

function ConvertTo-HCFirewallProperties {
    param($Objekt)
    $values = [ordered]@{}
    foreach ($p in ($Objekt.PSObject.Properties | Sort-Object Name)) {
        if ($p.Name -match '^(Cim|PS)' -or $p.Name -in @('Status','PrimaryStatus','EnforcementStatus','OperationalStatus')) { continue }
        $values[$p.Name] = $p.Value
    }
    return [pscustomobject]$values
}

function Get-HCFirewallSnapshot {
    param([Parameter(Mandatory)][string]$Name)
    $rule = Get-HCFirewallRule $Name
    $filters = [ordered]@{}
    foreach ($kind in @('Application','Port','Address','Service','Interface','InterfaceType','Security')) {
        $command = 'Get-NetFirewall' + $kind + 'Filter'
        $filters[$kind] = @(& $command -AssociatedNetFirewallRule $rule -ErrorAction Stop | ForEach-Object { ConvertTo-HCFirewallProperties $_ })
    }
    $data = [pscustomobject]@{ Regel=(ConvertTo-HCFirewallProperties $rule); Filter=[pscustomobject]$filters }
    [pscustomobject]@{ Name=$rule.Name; Daten=$data; Vergleich=(ConvertTo-Json -InputObject $data -Depth 12 -Compress); RegelObjekt=$rule }
}

function Save-HCFirewallPolicy {
    param([string]$Pfad)
    $out = & "$env:SystemRoot\System32\netsh.exe" advfirewall export $Pfad 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Pfad -PathType Leaf)) { throw "Firewall-Sicherung fehlgeschlagen: $out" }
    if ((Get-Item -LiteralPath $Pfad -ErrorAction Stop).Length -eq 0) { throw 'Firewall-Sicherung ist leer.' }
}

function Invoke-HCFirewallAction {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Snapshot,
        [Parameter(Mandatory)][ValidateSet('Deaktivieren','Loeschen')][string]$Aktion,
        [Parameter(Mandatory)][string]$Bestaetigung,
        [Parameter(Mandatory)][string]$Sicherungsordner
    )
    if (-not (Test-HCFirewallAdmin)) { throw 'Administratorrechte erforderlich.' }
    if ($Bestaetigung -cne "$Aktion $($Snapshot.Name)") { throw 'Keine passende Bestaetigung; nichts geaendert.' }
    $current = Get-HCFirewallSnapshot $Snapshot.Name
    if ($current.Vergleich -cne $Snapshot.Vergleich) { throw 'Regel seit der Detailanzeige geaendert. Erneut auswaehlen und pruefen.' }
    if (-not $PSCmdlet.ShouldProcess([string]$Snapshot.Name,$Aktion)) { return }
    $folder = Join-Path ([IO.Path]::GetFullPath($Sicherungsordner)) ((Get-Date).ToString('yyyyMMdd_HHmmss') + '_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
    Save-HCFirewallPolicy (Join-Path $folder 'Firewall-vorher.wfw')
    $current.Daten | Export-Clixml -LiteralPath (Join-Path $folder 'Regel-vorher.xml') -Depth 12 -ErrorAction Stop
    $audit = [ordered]@{
        Computer=$env:COMPUTERNAME; Benutzer="$env:USERDOMAIN\$env:USERNAME"; BeginnUTC=[datetime]::UtcNow.ToString('o')
        RegelId=$Snapshot.Name; Aktion=$Aktion; Status='Vorbereitet'; EndeUTC=$null; Fehler=$null
        SicherungSHA256=(Get-FileHash -LiteralPath (Join-Path $folder 'Firewall-vorher.wfw') -Algorithm SHA256 -ErrorAction Stop).Hash
        RegelSHA256=(Get-FileHash -LiteralPath (Join-Path $folder 'Regel-vorher.xml') -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    $journal = Join-Path $folder 'Aktion.json'
    [IO.File]::WriteAllText($journal, ($audit | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    try {
        # Nach dem Export nochmals pruefen. Keine Wildcards, Gruppen oder Remote-Ziele.
        $fresh = Get-HCFirewallSnapshot $Snapshot.Name
        if ($fresh.Vergleich -cne $Snapshot.Vergleich) { throw 'Regel waehrend der Sicherung geaendert; Abbruch.' }
        if ($Aktion -eq 'Deaktivieren') {
            Disable-NetFirewallRule -InputObject $fresh.RegelObjekt -Confirm:$false -ErrorAction Stop | Out-Null
        } else {
            Remove-NetFirewallRule -InputObject $fresh.RegelObjekt -Confirm:$false -ErrorAction Stop
        }
        $after = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -eq $Snapshot.Name })
        if ($Aktion -eq 'Loeschen' -and $after.Count -ne 0) { throw 'Regel weiterhin vorhanden; Ergebnis nicht bestaetigt.' }
        if ($Aktion -eq 'Deaktivieren' -and ($after.Count -ne 1 -or [string]$after[0].Enabled -ne 'False')) { throw 'Deaktivierung nicht bestaetigt.' }
        $effective = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop | Where-Object { $_.Name -eq $Snapshot.Name -and [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Inbound' -and [string]$_.Action -eq 'Allow' })
        if ($effective.Count) { throw 'Unter dieser ID ist weiterhin eine aktive Freigabe wirksam. Ergebnis manuell pruefen.' }
        $audit.Status='Erfolgreich'
    } catch {
        $audit.Status='Fehler oder Ergebnis unbestaetigt'; $audit.Fehler=$_.Exception.Message
        throw
    } finally {
        $audit.EndeUTC=[datetime]::UtcNow.ToString('o')
        [IO.File]::WriteAllText($journal, ($audit | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
        Write-Host "Sicherung und Aktionsprotokoll: $folder"
    }
    [pscustomobject]@{ RegelId=$Snapshot.Name; Aktion=$Aktion; Status=$audit.Status; Sicherung=$folder }
}
