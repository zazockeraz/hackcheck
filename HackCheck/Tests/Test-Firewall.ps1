#Requires -Version 5.1
# Isolierte Tests: alle Firewall-Abfragen, Exporte und Mutationen sind simuliert.
$ErrorActionPreference='Stop'
$base=Split-Path -Parent $PSScriptRoot
. (Join-Path $base 'Core\Firewall.ps1')
$out=Join-Path ([IO.Path]::GetTempPath()) ('HackCheckFirewallTest_' + [guid]::NewGuid().ToString('N'))
$script:count=0
function Assert($ok,$label) { if (-not $ok) { throw "FEHLER: $label" }; $script:count++; Write-Host "OK: $label" }
foreach ($p in @('Core\Firewall.ps1','Firewall-Verwalten.ps1','Modules\10-Fernzugriff.ps1','Invoke-HackCheck.ps1')) {
    $t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path $base $p),[ref]$t,[ref]$e)
    Assert ($e.Count -eq 0) "PS5.1 Syntax $p"
}
$script:admin=$true
function Test-HCFirewallAdmin { $script:admin }
function Reset-Fixture {
    $script:local=@(
        [pscustomobject]@{Name='rule[*]';DisplayName='Gleicher Name';Enabled='True';Direction='Inbound';Action='Allow';Profile='Any'},
        [pscustomobject]@{Name='ruleX';DisplayName='Gleicher Name';Enabled='True';Direction='Inbound';Action='Allow';Profile='Any'}
    )
    $script:source='Local';$script:port='443';$script:changes=0;$script:backupFail=$false;$script:race=$false;$script:noEffect=$false;$script:backed=$false
}
function Get-NetFirewallRule {
    [CmdletBinding()]param($PolicyStore,[switch]$TracePolicyStore)
    foreach ($r in $script:local) {
        $copy=$r | Select-Object *
        if ($PolicyStore -eq 'ActiveStore') { $copy | Add-Member -NotePropertyName PolicyStoreSourceType -NotePropertyValue $script:source }
        $copy
    }
}
foreach ($kind in @('Application','Port','Address','Service','Interface','InterfaceType','Security')) {
    Set-Item -Path ("Function:Get-NetFirewall${kind}Filter") -Value { [CmdletBinding()]param($AssociatedNetFirewallRule) [pscustomobject]@{LocalPort=$script:port;Protocol='TCP';RemoteAddress='Any'} }
}
function Save-HCFirewallPolicy {
    param($Pfad)
    if ($script:backupFail) { throw 'simulated export error' }
    [IO.File]::WriteAllText($Pfad,'simulated policy')
    $script:backed=$true
    if ($script:race) { $script:port='445' }
}
function Disable-NetFirewallRule {
    [CmdletBinding(SupportsShouldProcess)]param($InputObject)
    if (-not $script:backed) { throw 'Mutation before backup' }
    $script:changes++
    if (-not $script:noEffect) { ($script:local | Where-Object Name -eq $InputObject.Name).Enabled='False' }
}
function Remove-NetFirewallRule {
    [CmdletBinding(SupportsShouldProcess)]param($InputObject)
    if (-not $script:backed) { throw 'Mutation before backup' }
    $script:changes++
    $script:local=@($script:local | Where-Object Name -ne $InputObject.Name)
}
function Must-Reject([scriptblock]$Call,$Label) {
    $caught=$false
    try { & $Call | Out-Null } catch { $caught=$true }
    Assert $caught $Label
    Assert ($script:changes -eq 0) "$Label ohne Mutation"
}
$parsed=ConvertFrom-HCFirewallRegistryRule 'port-rule' 'v2.30|Action=Allow|Active=TRUE|Dir=In|Name=Test|Protocol=6|LPort=443|LPort=8443|RA4=10.0.0.0/8|' 'Lokal'
Assert ($parsed.RegelId -eq 'port-rule' -and $parsed.LokalePorts -eq '443, 8443' -and -not $parsed.Programm) 'Portregel ohne Programm und wiederholte Felder erfasst'
Assert ($null -eq (ConvertFrom-HCFirewallRegistryRule 'blocked' 'Action=Block|Active=TRUE|Dir=In|' 'Lokal')) 'Block-Regeln nicht als Freigabe erfasst'
Reset-Fixture
$snapshot=Get-HCFirewallSnapshot 'rule[*]'
Assert ($snapshot.Name -eq 'rule[*]') 'Regel-ID mit Wildcards wird exakt aufgeloest'
Must-Reject { Invoke-HCFirewallAction $snapshot Deaktivieren 'JA' $out } 'Unzureichende Bestaetigung abgelehnt'
$script:admin=$false
Must-Reject { Invoke-HCFirewallAction $snapshot Deaktivieren 'Deaktivieren rule[*]' $out } 'Ohne Administratorrechte abgelehnt'
$script:admin=$true;$script:source='GroupPolicy'
Must-Reject { Invoke-HCFirewallAction $snapshot Deaktivieren 'Deaktivieren rule[*]' $out } 'Gruppenrichtlinie abgelehnt'
$script:source='Local';$script:port='445'
Must-Reject { Invoke-HCFirewallAction $snapshot Deaktivieren 'Deaktivieren rule[*]' $out } 'Seit Anzeige geaenderte Filter abgelehnt'
Reset-Fixture
$snapshot=Get-HCFirewallSnapshot 'rule[*]'
$script:backupFail=$true
Must-Reject { Invoke-HCFirewallAction $snapshot Loeschen 'Loeschen rule[*]' $out } 'Fehlgeschlagene Sicherung verhindert Loeschen'
Reset-Fixture
$snapshot=Get-HCFirewallSnapshot 'rule[*]'
$script:race=$true
Must-Reject { Invoke-HCFirewallAction $snapshot Loeschen 'Loeschen rule[*]' $out } 'Aenderung waehrend Sicherung verhindert Loeschen'
Reset-Fixture
$snapshot=Get-HCFirewallSnapshot 'rule[*]'
Invoke-HCFirewallAction $snapshot Deaktivieren 'Deaktivieren rule[*]' $out -WhatIf
Assert ($script:changes -eq 0 -and -not $script:backed) 'WhatIf fuehrt weder Sicherung noch Mutation aus'
$result=Invoke-HCFirewallAction $snapshot Deaktivieren 'Deaktivieren rule[*]' $out
Assert ($result.Status -eq 'Erfolgreich' -and $script:local[0].Enabled -eq 'False' -and $script:local[1].Enabled -eq 'True') 'Nur ausgewaehlte Regel deaktiviert trotz gleichem Anzeigenamen'
$audit=Get-Content -LiteralPath (Join-Path $result.Sicherung 'Aktion.json') -Raw | ConvertFrom-Json
Assert ($audit.Status -eq 'Erfolgreich' -and $audit.SicherungSHA256.Length -eq 64 -and $audit.RegelSHA256.Length -eq 64) 'Erfolgsprotokoll und Hashes gespeichert'
Assert (Test-Path -LiteralPath (Join-Path $result.Sicherung 'Regel-vorher.xml')) 'Regelfilter separat gesichert'
Reset-Fixture
$snapshot=Get-HCFirewallSnapshot 'rule[*]'
$result=Invoke-HCFirewallAction $snapshot Loeschen 'Loeschen rule[*]' $out
Assert ($script:local.Count -eq 1 -and $script:local[0].Name -eq 'ruleX') 'Loeschen entfernt ausschliesslich ausgewaehlte Regel'
Reset-Fixture
$snapshot=Get-HCFirewallSnapshot 'rule[*]'
$script:noEffect=$true
$caught=$false
try { $null=Invoke-HCFirewallAction $snapshot Deaktivieren 'Deaktivieren rule[*]' $out } catch { $caught=$true }
Assert ($caught -and $script:changes -eq 1) 'Erfolg wird bei wirkungsloser Aenderung nicht behauptet'
$failedJournal=Get-ChildItem -LiteralPath $out -Recurse -Filter Aktion.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$failed=Get-Content -LiteralPath $failedJournal.FullName -Raw | ConvertFrom-Json
Assert ($failed.Status -eq 'Fehler oder Ergebnis unbestaetigt') 'Unbestaetigtes Ergebnis protokolliert'
Write-Host "$script:count Firewall-Tests bestanden. Keine echte Firewall-Regel veraendert."
if ((Split-Path -Leaf $out) -like 'HackCheckFirewallTest_*') { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue }
