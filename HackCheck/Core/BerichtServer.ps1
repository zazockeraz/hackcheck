# Oeffnet einen fertigen Bericht im Standardbrowser.
# Bewusst ohne lokalen Webserver: keine offenen Ports, keine Ausfuehrung aus dem Browser.
function Start-HCBerichtServer {
    param([Parameter(Mandatory)][string]$Berichtsordner, [string]$Werkzeugordner)
    $html = Join-Path $Berichtsordner 'Bericht.html'
    if (-not (Test-Path -LiteralPath $html -PathType Leaf)) {
        Write-Host "  [X] Kein Bericht gefunden: $html" -ForegroundColor Red
        return
    }
    try {
        Invoke-Item -LiteralPath $html -ErrorAction Stop
    } catch {
        Write-Host "  [!] Bericht konnte nicht automatisch geoeffnet werden: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "      Bitte manuell oeffnen: $html" -ForegroundColor Yellow
    }
}
