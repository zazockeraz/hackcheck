#Requires -Version 5.1
<#
.SYNOPSIS
    Eingehende lokale Firewall-Freigaben einzeln deaktivieren oder loeschen.
.PARAMETER Berichtsordner
    Optional: Nur Regel-IDs aus FirewallRegeln.json eines HackCheck-Live-Berichts anzeigen.
.PARAMETER Sicherungsordner
    Separater Ordner fuer WFW-Sicherung und Aktionsprotokolle; nie im Beweispaket ablegen.
#>
[CmdletBinding()]
param([string]$Berichtsordner, [string]$Sicherungsordner = (Join-Path $PSScriptRoot 'Firewall-Aktionen'))
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Core\Firewall.ps1')
if (-not (Test-HCFirewallAdmin)) { throw 'Bitte Start-Firewall-Verwalten.bat starten oder dieses Skript in einer Administrator-PowerShell aufrufen.' }
$ids=$null
if ($Berichtsordner) {
    $reportRoot=(Get-Item -LiteralPath $Berichtsordner -ErrorAction Stop).FullName.TrimEnd('\')
    $backupRoot=[IO.Path]::GetFullPath($Sicherungsordner).TrimEnd('\')
    if ($backupRoot -eq $reportRoot -or $backupRoot.StartsWith($reportRoot+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Sicherungen ausserhalb des unveraenderten Beweispakets ablegen.' }
    $inventory=Get-Content -LiteralPath (Join-Path $reportRoot 'FirewallRegeln.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($inventory.Computer -ne $env:COMPUTERNAME) { throw 'Bericht stammt von einem anderen Computer. Keine Aenderung.' }
    $ids=@($inventory.Regeln | Where-Object Quelle -eq 'Lokal' | ForEach-Object { [string]$_.RegelId })
    Write-Host 'Bericht dient nur zur Auswahl der IDs. Angezeigt und geaendert wird der aktuelle lokale Zustand.' -ForegroundColor Yellow
}
Write-Host 'HackCheck - Firewall-Freigaben verwalten' -ForegroundColor Cyan
Write-Host 'Deaktivieren ist rueckgaengig machbar. Loeschen entfernt die Regel. Vor jeder Aenderung wird gesichert.'
Write-Host 'Remotezugriff (z.B. RDP), Freigaben und Anwendungen koennen unterbrochen werden.' -ForegroundColor Yellow
Write-Host 'Eine Allow-Regel ist kein Nachweis eines offenen Ports. Andere Regeln oder deaktivierte Firewall-Profile koennen Zugriff weiterhin erlauben.'
while ($true) {
    $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop | Where-Object {
        [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Inbound' -and [string]$_.Action -eq 'Allow' -and ($null -eq $ids -or $_.Name -in $ids)
    } | Sort-Object DisplayName,Name)
    if (-not $rules.Count) { Write-Host 'Keine passenden aktivierten eingehenden Freigaben vorhanden.'; break }
    $filter=Read-Host 'Suchtext fuer Name/ID (Enter = alle, q = beenden)'
    if ($filter -eq 'q') { break }
    if ($filter) { $rules=@($rules | Where-Object { ([string]$_.DisplayName).IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -ge 0 -or ([string]$_.Name).IndexOf($filter,[StringComparison]::OrdinalIgnoreCase) -ge 0 }) }
    for ($i=0; $i -lt $rules.Count; $i++) {
        Write-Host ('{0,4}  {1} | Profile: {2} | Quelle: {3} | ID: {4}' -f ($i+1),$rules[$i].DisplayName,$rules[$i].Profile,$rules[$i].PolicyStoreSourceType,$rules[$i].Name)
    }
    $choice=Read-Host 'Regelnummer (Enter = neue Suche, q = beenden)'
    if ($choice -eq 'q') { break }
    $index=0
    if (-not [int]::TryParse($choice,[ref]$index) -or $index -lt 1 -or $index -gt $rules.Count) { continue }
    try {
        $snapshot=Get-HCFirewallSnapshot ([string]$rules[$index-1].Name)
        $snapshot.Daten.Regel | Format-List | Out-Host
        foreach ($p in $snapshot.Daten.Filter.PSObject.Properties) { Write-Host $p.Name; $p.Value | Format-List | Out-Host }
        $action=Read-Host 'D = deaktivieren (empfohlen), L = loeschen, Enter = abbrechen'
        if ($action -notin @('d','l')) { continue }
        $aktion=if ($action -eq 'd') { 'Deaktivieren' } else { 'Loeschen' }
        Write-Host ('Zum Bestaetigen exakt eingeben: {0} {1}' -f $aktion,$snapshot.Name) -ForegroundColor Yellow
        $confirmation=Read-Host
        $result=Invoke-HCFirewallAction -Snapshot $snapshot -Aktion $aktion -Bestaetigung $confirmation -Sicherungsordner $Sicherungsordner
        Write-Host ("Regel erfolgreich bearbeitet: $($result.RegelId). Andere Freigaben und Erreichbarkeit separat pruefen.") -ForegroundColor Green
    } catch { Write-Host $_.Exception.Message -ForegroundColor Red }
}
