#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Berichtsordner,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ErwarteterManifestHash
)
$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath $Berichtsordner).FullName.TrimEnd('\')
$manifest = Join-Path $root 'Manifest.json'
$manifestHash = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash
if ($ErwarteterManifestHash -and $manifestHash -ne $ErwarteterManifestHash) { throw 'Manifest stimmt nicht mit dem separat verwahrten SHA256 ueberein.' }
$data = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
if ($data.SchemaVersion -ne 1 -or $data.Algorithmus -ne 'SHA256' -or -not $data.Dateien) { throw 'Ungueltiges oder leeres Manifest.' }
$gesehen = @{}
$resultate = @(foreach ($file in $data.Dateien) {
    $rel = [string]$file.Pfad
    if ([string]::IsNullOrWhiteSpace($rel) -or [IO.Path]::IsPathRooted($rel) -or $rel.Contains(':')) { throw "Ungueltiger relativer Pfad: $rel" }
    $ziel = [IO.Path]::GetFullPath((Join-Path $root $rel))
    if (-not $ziel.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw "Pfad verlaesst Berichtsordner: $rel" }
    if ($gesehen.ContainsKey($ziel)) { throw "Doppelter Manifest-Eintrag: $rel" }
    $gesehen[$ziel] = $true
    if ($file.SHA256 -notmatch '^[A-Fa-f0-9]{64}$') { throw "Ungueltiger SHA256: $rel" }
    # Keine Junctions/Symlinks aus einem fremden Beweispaket verfolgen.
    $pruefpfad = $ziel
    while ($pruefpfad -and $pruefpfad.Length -ge $root.Length) {
        if (Test-Path -LiteralPath $pruefpfad) {
            if (((Get-Item -LiteralPath $pruefpfad -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "ReparsePoint im Beweispfad: $rel" }
        }
        $pruefpfad = Split-Path -Parent $pruefpfad
    }
    $status = 'OK'
    if (-not (Test-Path -LiteralPath $ziel -PathType Leaf)) { $status = 'FEHLT' }
    elseif ((Get-Item -LiteralPath $ziel).Length -ne $file.Bytes -or (Get-FileHash -LiteralPath $ziel -Algorithm SHA256).Hash -ne $file.SHA256) { $status = 'VERAENDERT' }
    [pscustomobject]@{ Datei=$rel; Status=$status }
})
# Verzeichnisse kontrolliert traversieren, ohne ReparsePoints zu folgen.
$queue = New-Object 'System.Collections.Generic.Queue[string]'
$queue.Enqueue($root)
while ($queue.Count) {
    foreach ($item in Get-ChildItem -LiteralPath $queue.Dequeue() -Force) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "ReparsePoint im Bericht: $($item.Name)" }
        if ($item.PSIsContainer) { $queue.Enqueue($item.FullName) }
        elseif ($item.FullName -ne $manifest -and -not $gesehen.ContainsKey($item.FullName)) { $resultate += [pscustomobject]@{ Datei=$item.FullName.Substring($root.Length+1); Status='NICHT_IM_MANIFEST' } }
    }
}
$resultate
if (@($resultate | Where-Object Status -ne 'OK').Count) { throw 'Integritaetspruefung fehlgeschlagen.' }
Write-Host "Integritaet geprueft. Manifest SHA256: $manifestHash"
if (-not $ErwarteterManifestHash) { Write-Warning 'Ohne separat bekannten Manifest-Hash ist eine gemeinsame Manipulation von Dateien und Manifest nicht erkennbar.' }
