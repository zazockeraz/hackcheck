@echo off
:: ScanITRisk - zentraler Start. Einfach doppelklicken (auch vom USB-Stick).
:: Fordert Administratorrechte an, startet den vollstaendigen HackCheck-Scan,
:: speichert den Bericht unter ScanITRisk\HackCheck\Reports und oeffnet ihn im Browser.
if not exist "%~dp0HackCheck\Start-HackCheck.bat" (
    echo [X] Ordner HackCheck fehlt neben START.bat. Bitte den ganzen Ordner ScanITRisk kopieren.
    pause
    exit /b 1
)
call "%~dp0HackCheck\Start-HackCheck.bat"
