@echo off
:: HackCheck-Starter: fuehrt das Framework mit Administratorrechten aus (empfohlen).
:: Fuer einen Scan OHNE Adminrechte stattdessen ausfuehren:
::   powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-HackCheck.ps1"
setlocal
:: Skriptpfad ueber eine Umgebungsvariable uebergeben - so bleiben auch Pfade mit
:: Leerzeichen (z.B. "IT Security") und Sonderzeichen unversehrt, ohne fehleranfaellige
:: Anfuehrungszeichen-Maskierung.
set "HC_SKRIPT=%~dp0Invoke-HackCheck.ps1"
echo HackCheck wird mit Administratorrechten gestartet (UAC-Abfrage bestaetigen)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -NoExit -File ' + [char]34 + $env:HC_SKRIPT + [char]34)"
endlocal
