@echo off
setlocal
set "HC_FIREWALL=%~dp0Firewall-Verwalten.ps1"
echo Firewall-Verwaltung wird gestartet. Aenderungen erfolgen erst nach Auswahl und Bestaetigung.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -NoExit -File ' + [char]34 + $env:HC_FIREWALL + [char]34)"
endlocal
