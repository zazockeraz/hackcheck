#Requires -Version 5.1
<#
.SYNOPSIS
    HackCheck - Forensisches Kompromittierungs-Assessment fuer Windows.

.DESCRIPTION
    Portables, REIN LESENDES Framework zur Erkennung von Kompromittierungsindikatoren
    (Indicators of Compromise, IoC) auf Windows-Systemen.

    Geprueft werden u.a.:
      - Persistenz / Autostart (Registry, Tasks, Dienste, WMI, IFEO, Winlogon, COM)
      - Laufende Prozesse (Signaturen, Masquerading, verdaechtige Pfade)
      - Netzwerk (Verbindungen, Listener, hosts-Datei, Proxy/PAC, DNS)
      - Browser-Hijacking (Erweiterungen, Suchmaschine, Startseite, Policies, LNK)
      - Benutzerkonten (versteckte Konten, Admin-Gruppe, Gast)
      - Sicherheitskonfiguration (Defender, Ausschluesse, Firewall, UAC, RDP, Zertifikate)
      - Ereignisprotokolle (geloeschte Logs, Brute-Force, neue Dienste, Defender-Funde)
      - Dateisystem (neue ausfuehrbare Dateien in Temp/AppData, Alternate Data Streams)

    Keine automatische Bereinigung oder Umkonfiguration. Live-Abfragen erzeugen
    eigene Betriebssystemspuren. HTML, JSON, Zeitleiste und SHA256-Manifest werden
    im Ausgabeordner abgelegt. EVTX-Dateien lassen sich separat auswerten.

.PARAMETER ReportVerzeichnis
    Zielordner fuer die Berichte. Standard: <Skriptordner>\Reports

.PARAMETER OhneEreignisprotokolle
    Ueberspringt die (langsamere) Auswertung der Windows-Ereignisprotokolle.

.PARAMETER KeinAutoOpen
    Oeffnet den HTML-Bericht am Ende nicht automatisch.

.PARAMETER FallId
    Freie Fallkennung fuer Bericht und Erfassungsmetadaten.
.PARAMETER Seit
    Beginn des Ereignis-Zeitfensters; Standard: vor 30 Tagen.
.PARAMETER Bis
    Ende des Ereignis-Zeitfensters; Standard: Startzeitpunkt.
.PARAMETER MaxEreignisse
    Hoechstzahl je Ereignisabfrage und Eingabedatei, Standard 2000.
.PARAMETER SichereEreignisprotokolle
    Exportiert native EVTX-Kopien der untersuchten Kanaele im Zeitfenster.
.PARAMETER EreignisDateien
    Analysiert ausschliesslich die angegebenen EVTX-Dateien, ohne Live-Module.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-HackCheck.ps1

.NOTES
    Empfohlen: Ausfuehrung mit Administratorrechten (mehr Pruefungen moeglich).
    Ohne Adminrechte laeuft das Framework trotzdem und markiert uebersprungene Checks.
#>
[CmdletBinding()]
param(
    [string]$ReportVerzeichnis,
    [switch]$OhneEreignisprotokolle,
    [switch]$KeinAutoOpen,
    [string]$FallId = '',
    [datetime]$Seit = (Get-Date).AddDays(-30),
    [datetime]$Bis = (Get-Date),
    [ValidateRange(1,100000)][int]$MaxEreignisse = 2000,
    [switch]$SichereEreignisprotokolle,
    [string[]]$EreignisDateien,
    [string]$BerichtOeffnen,
    # Externe Werkzeuge aus ScanITRisk\Tools (Autoruns, PersistenceSniper, Loki) auslassen.
    [switch]$OhneExterneTools,
    # Hoechstdauer des Loki-Scans in Minuten (0 = Loki auslassen).
    [ValidateRange(0,600)][int]$LokiMinuten = 20
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# Basisordner robust ermitteln. $PSScriptRoot kann bei manchen Aufrufarten (z.B.
# Elevation ueber eine .bat mit maskierten Anfuehrungszeichen) leer sein - dann
# ueber MyInvocation bzw. das aktuelle Verzeichnis ausweichen.
$script:BasisOrdner = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($script:BasisOrdner) -and $MyInvocation.MyCommand.Path) {
    $script:BasisOrdner = Split-Path -Parent $MyInvocation.MyCommand.Path
}
if ([string]::IsNullOrWhiteSpace($script:BasisOrdner)) { $script:BasisOrdner = (Get-Location).Path }

if ([string]::IsNullOrWhiteSpace($ReportVerzeichnis)) {
    $ReportVerzeichnis = Join-Path $script:BasisOrdner 'Reports'
}

# Markiermodus (QuickEdit) der Konsole abschalten: Ein Klick ins Fenster wuerde sonst
# den Scan anhalten, bis Esc/Enter gedrueckt wird (Fenstertitel beginnt mit "Auswaehlen").
try {
    if (-not ('HCKonsole' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HCKonsole {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetConsoleMode(IntPtr h, out uint mode);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleMode(IntPtr h, uint mode);
    public static bool QuickEditAus() {
        IntPtr h = GetStdHandle(-10);
        uint mode;
        if (!GetConsoleMode(h, out mode)) { return false; }
        return SetConsoleMode(h, (mode & ~0x0040u) | 0x0080u);
    }
}
'@
    }
    $null = [HCKonsole]::QuickEditAus()
} catch { }

# ------------------------------------------------------------------ Grundzustand
$script:Version     = '2.3.0'
$script:Start       = Get-Date
$script:Findings    = New-Object System.Collections.Generic.List[object]
$script:SigCache    = @{}
$script:ModulStatus = New-Object System.Collections.Generic.List[object]
$script:SchwereRang = @{ 'Kritisch' = 0; 'Hoch' = 1; 'Mittel' = 2; 'Niedrig' = 3; 'Info' = 4 }
$script:IstAdmin    = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ------------------------------------------------------------------ Hilfsfunktionen

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Kategorie,
        [Parameter(Mandatory)][ValidateSet('Kritisch','Hoch','Mittel','Niedrig','Info')][string]$Schwere,
        [Parameter(Mandatory)][string]$Titel,
        [string]$Detail = '',
        [string]$ManuellePruefung = '',
        [ValidateSet('','Indikator','Konfiguration','Beobachtung','Untersuchungsluecke')][string]$BefundTyp = '',
        [string]$EreignisZeitUTC = '',
        [string[]]$BelegReferenzen = @(),
        [string]$FirewallRegelId = '',
        $Daten = $null,
        # ViewTyp: 'Datei' | 'Ordner' | 'Registry' | 'Konsole' | 'Befehl' (steuert den "Ansehen"-Button)
        [ValidateSet('','Datei','Ordner','Registry','Konsole','Befehl')][string]$ViewTyp = '',
        # ViewZiel: der konkrete Pfad / Registry-Key / das Inspektionskommando
        [string]$ViewZiel = '',
        # Veraltete Parameter nur zur Kompatibilitaet mit Bestandsmodulen.
        # Reparaturbefehle werden weder gespeichert noch angezeigt/ausgefuehrt.
        [string]$FixBefehl = '',
        # FixBeschreibung: kurze Erklaerung, was der Fix bewirkt
        [string]$FixBeschreibung = '',
        # Kurzbegruendung "Warum auffaellig" fuer Zusammenfassung und Risikoeinschaetzung.
        [string]$Begruendung = '',
        # Beitrag zur Risikoeinschaetzung; -1 = aus Schwere ableiten.
        [int]$Gewicht = -1
    )
    if (-not $BefundTyp) {
        $BefundTyp = if ($Schwere -eq 'Info') { 'Beobachtung' }
            elseif ($Kategorie -eq 'Sicherheitskonfiguration' -or $Titel -match 'WDigest|LSASS-Schutz|NTLM|Klartext-Passwort|Makros ohne Warnung|VBA-Projektmodell|Vertrauenswuerdiger Speicherort|unquotiertem Pfad') { 'Konfiguration' }
            else { 'Indikator' }
    }
    if ($Gewicht -lt 0) {
        $Gewicht = if ($BefundTyp -ne 'Indikator') { 0 } else { switch ($Schwere) { 'Kritisch' { 35 } 'Hoch' { 12 } 'Mittel' { 3 } 'Niedrig' { 1 } default { 0 } } }
    }
    $script:Findings.Add([pscustomobject]@{
        Id               = ('HC-{0:D6}' -f ($script:Findings.Count + 1))
        BefundTyp        = $BefundTyp
        EreignisZeitUTC  = $EreignisZeitUTC
        BelegReferenzen  = $BelegReferenzen
        FirewallRegelId  = $FirewallRegelId
        Kategorie        = $Kategorie
        Schwere          = $Schwere
        Titel            = $Titel
        Detail           = $Detail
        ManuellePruefung = $ManuellePruefung
        Begruendung      = $Begruendung
        Gewicht          = $Gewicht
        Daten            = $Daten
        ViewTyp          = $ViewTyp
        ViewZiel         = $ViewZiel
        Zeitpunkt        = [datetime]::UtcNow.ToString('o')
    })
    if ($Schwere -in @('Kritisch','Hoch')) {
        $farbe = if ($Schwere -eq 'Kritisch') { 'Red' } else { 'DarkYellow' }
        Write-Host ("    [{0}] {1}" -f $Schwere.ToUpper(), $Titel) -ForegroundColor $farbe
    }
}

function Get-Signatur {
    # Prueft die Authenticode-Signatur einer Datei (mit Cache).
    param([string]$Pfad)
    if ([string]::IsNullOrWhiteSpace($Pfad)) { return 'Unbekannt' }
    $p = [Environment]::ExpandEnvironmentVariables($Pfad.Trim().Trim('"'))
    $key = $p.ToLower()
    if ($script:SigCache.ContainsKey($key)) { return $script:SigCache[$key] }
    $ergebnis = 'Unbekannt'
    try {
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
            $ergebnis = $sig.Status.ToString()   # Valid / NotSigned / HashMismatch / ...
        } else {
            $ergebnis = 'DateiNichtGefunden'
        }
    } catch { $ergebnis = 'Fehler' }
    $script:SigCache[$key] = $ergebnis
    return $ergebnis
}

function Invoke-HCMitZeitlimit {
    # Fuehrt einen Befehl in einem Hilfs-Runspace aus und bricht nach $Sekunden ab.
    # WMI/CIM-Anbieter (SMB, Routen, Aufgaben, Defender ...) koennen auf manchen Systemen
    # unbegrenzt blockieren; der Scan soll dann mit einer dokumentierten Luecke weiterlaufen.
    param([Parameter(Mandatory)][string]$Befehl, [System.Collections.IDictionary]$Parameter = @{}, $Aufrufer, [int]$Sekunden = 60)
    if (-not $script:HCRunspace -or $script:HCRunspace.RunspaceStateInfo.State -ne 'Opened') {
        $script:HCRunspace = [runspacefactory]::CreateRunspace()
        $script:HCRunspace.Open()
    }
    $p = @{}
    foreach ($k in @($Parameter.Keys)) {
        if ($k -notin @('OutVariable','OutBuffer','PipelineVariable','InformationVariable','WarningVariable','ErrorVariable')) { $p[$k] = $Parameter[$k] }
    }
    $ps = [powershell]::Create()
    $ps.Runspace = $script:HCRunspace
    [void]$ps.AddCommand($Befehl).AddParameters($p)
    $handle = $ps.BeginInvoke()
    # Sekundenweise warten, damit laengere Abfragen sichtbar bleiben (Konsole + Fenstertitel).
    $gewartet = 0; $fertig = $false
    while ($gewartet -lt $Sekunden) {
        if ($handle.AsyncWaitHandle.WaitOne(1000)) { $fertig = $true; break }
        $gewartet++
        if ($gewartet % 5 -eq 0) {
            $kurz = ($Befehl -split '\\')[-1]
            Write-Host ("      ... wartet auf {0} ({1} s / max. {2} s)" -f $kurz, $gewartet, $Sekunden) -ForegroundColor DarkGray
            Set-HCStatus "wartet auf $kurz ($gewartet s)"
        }
    }
    if (-not $fertig) {
        # Haengenden Runspace aufgeben; der naechste Aufruf bekommt einen neuen.
        try { [void]$ps.BeginStop($null, $null) } catch { }
        $script:HCRunspace = $null
        $text = "$Befehl hat nach $Sekunden s nicht geantwortet und wurde abgebrochen; diese Pruefung fehlt."
        Write-Host "    [!] $text" -ForegroundColor Yellow
        if ($script:Abdeckung) { Add-Coverage "Zeitlimit: $Befehl" 'Fehler' $text }
        if ([string]$p['ErrorAction'] -eq 'Stop') { throw (New-Object System.TimeoutException $text) }
        return
    }
    try {
        $ausgabe = $ps.EndInvoke($handle)
    } catch {
        $fehler = $_.Exception
        while ($fehler -is [System.Management.Automation.MethodInvocationException] -and $fehler.InnerException) { $fehler = $fehler.InnerException }
        $ps.Dispose()
        throw $fehler
    }
    if ($Aufrufer) { foreach ($e in @($ps.Streams.Error)) { $Aufrufer.WriteError($e) } }
    $ps.Dispose()
    $ausgabe
}

function Invoke-HCExternesTool {
    # Startet ein externes Programm mit Zeitlimit, Fortschrittsanzeige und umgeleiteter Ausgabe.
    # Bei Zeitueberschreitung wird der Prozessbaum beendet; bisherige Ausgabe bleibt erhalten.
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Pfad, [string[]]$Argumente = @(),
          [int]$Sekunden = 300, [Parameter(Mandatory)][string]$Ausgabedatei, [string]$Arbeitsordner,
          # Datei, deren Zeilenzahl als Fortschritt angezeigt wird (Standard: Ausgabedatei).
          [string]$Fortschrittsdatei)
    if (-not $Fortschrittsdatei) { $Fortschrittsdatei = $Ausgabedatei }
    $fehlerDatei = "$Ausgabedatei.stderr.txt"
    $start = @{ FilePath = $Pfad; PassThru = $true; NoNewWindow = $true; RedirectStandardOutput = $Ausgabedatei; RedirectStandardError = $fehlerDatei; ErrorAction = 'Stop' }
    if ($Argumente.Count) { $start.ArgumentList = $Argumente }
    if ($Arbeitsordner) { $start.WorkingDirectory = $Arbeitsordner }
    $proz = Start-Process @start
    $gewartet = 0; $abgebrochen = $false
    while (-not $proz.WaitForExit(1000)) {
        $gewartet++
        if ($gewartet % 10 -eq 0) {
            $zeilen = 0
            try {
                # Mit FileShare.ReadWrite lesen, da das Werkzeug die Datei noch beschreibt.
                $fs = New-Object IO.FileStream($Fortschrittsdatei, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                $sr = New-Object IO.StreamReader($fs)
                while ($null -ne $sr.ReadLine()) { $zeilen++ }
                $sr.Dispose()
            } catch { }
            Write-Host ("      ... {0} laeuft ({1}:{2:D2} min / max. {3} min, {4} Ausgabezeilen)" -f $Name, [int][Math]::Floor($gewartet / 60), ($gewartet % 60), [int]($Sekunden / 60), $zeilen) -ForegroundColor DarkGray
            Set-HCStatus ("{0} {1} s" -f $Name, $gewartet)
        }
        if ($gewartet -ge $Sekunden) {
            $abgebrochen = $true
            & "$env:SystemRoot\System32\taskkill.exe" /PID $proz.Id /T /F 2>&1 | Out-Null
            $null = $proz.WaitForExit(10000)
            break
        }
    }
    $code = $null
    if (-not $abgebrochen) { try { $proz.WaitForExit(); $code = $proz.ExitCode } catch { } }
    $hash = try { (Get-FileHash -LiteralPath $Pfad -Algorithm SHA256 -ErrorAction Stop).Hash } catch { 'unbekannt' }
    return [pscustomobject]@{ Name = $Name; ExitCode = $code; Zeitlimit = $abgebrochen; Sekunden = $gewartet; Ausgabe = $Ausgabedatei; Fehlerausgabe = $fehlerDatei; SHA256 = $hash }
}

function Set-HCStatus {
    # Fortschritt im Fenstertitel (bleibt sichtbar, auch wenn die Ausgabe weiterlaeuft).
    param([string]$Zusatz = '')
    try {
        $basis = if ($script:StatusText) { $script:StatusText } else { "HackCheck $script:Version" }
        $Host.UI.RawUI.WindowTitle = if ($Zusatz) { "$basis - $Zusatz" } else { $basis }
    } catch { }
}

function Install-HCZeitlimits {
    # Ersetzt potenziell blockierende System-Cmdlets im Skriptbereich durch Stellvertreter
    # mit identischen Parametern, die ueber Invoke-HCMitZeitlimit laufen. Alle Module
    # (per Dot-Sourcing im Skriptbereich) verwenden damit automatisch das Zeitlimit.
    param([int]$Sekunden = 60)
    $namen = @('Get-CimInstance','Get-WmiObject','Get-NetTCPConnection','Get-NetUDPEndpoint','Get-DnsClientCache','Get-DnsClientServerAddress',
               'Get-ScheduledTask','Get-LocalUser','Get-LocalGroupMember','Get-MpComputerStatus','Get-MpPreference','Get-NetFirewallProfile',
               'Get-SmbShare','Get-SmbShareAccess','Get-SmbSession','Get-NetRoute','Get-NetIPConfiguration')
    foreach ($name in $namen) {
        $cmd = @(Get-Command -Name $name -CommandType Cmdlet,Function -All -ErrorAction SilentlyContinue | Where-Object { $_.ModuleName }) | Select-Object -First 1
        if (-not $cmd) { continue }
        $meta = New-Object System.Management.Automation.CommandMetadata $cmd
        $bindung = [System.Management.Automation.ProxyCommand]::GetCmdletBindingAttribute($meta)
        $parameterBlock = [System.Management.Automation.ProxyCommand]::GetParamBlock($meta)
        $rumpf = "$bindung`nparam($parameterBlock)`nInvoke-HCMitZeitlimit -Befehl '$($cmd.ModuleName)\$name' -Parameter `$PSBoundParameters -Aufrufer `$PSCmdlet -Sekunden $Sekunden"
        Set-Item -Path "function:script:$name" -Value ([scriptblock]::Create($rumpf))
    }
}

function Test-VerdaechtigerPfad {
    # Liegt eine ausfuehrbare Datei an einem fuer Malware typischen Ort?
    param([string]$Pfad)
    if ([string]::IsNullOrWhiteSpace($Pfad)) { return $false }
    $l = [Environment]::ExpandEnvironmentVariables($Pfad).ToLower()
    $muster = @('\temp\', '\tmp\', '\appdata\local\temp', '\downloads\', '\users\public\',
                '\programdata\', '$recycle', '\perflogs', '\users\default\', '\appdata\roaming\microsoft\windows\start')
    foreach ($m in $muster) { if ($l -like "*$m*") { return $true } }
    return $false
}

function Get-PfadAusKommando {
    # Extrahiert den Pfad der ausfuehrbaren Datei aus einer Kommandozeile.
    param([string]$Kommando)
    if ([string]::IsNullOrWhiteSpace($Kommando)) { return $null }
    $k = [Environment]::ExpandEnvironmentVariables($Kommando.Trim())
    $k = $k -replace '^\\\?\?\\', ''
    $k = $k -replace '^\\SystemRoot(?=\\)', $env:SystemRoot
    if ($k -match '^(?i)System32\\') { $k = Join-Path $env:SystemRoot $k }
    if ($k.StartsWith('"')) {
        $i = $k.IndexOf('"', 1)
        if ($i -gt 1) { return $k.Substring(1, $i - 1) }
    }
    $m = [regex]::Match($k, '^(?<p>[A-Za-z]:\\[^"<>|]+?\.(exe|dll|sys|bat|cmd|ps1|vbs|js|scr|com|hta))(\s|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups['p'].Value }
    $erster = $k.Split(' ')[0]
    if ($erster -match '\\') { return $erster }
    foreach ($kand in @($erster, "$erster.exe")) {
        $voll = Join-Path "$env:windir\System32" $kand
        if (Test-Path -LiteralPath $voll) { return $voll }
    }
    return $erster
}

function Get-KommandoBewertung {
    # Bewertet eine Kommandozeile / einen Skripttext auf typische Angriffs-/LOLBin-Muster.
    # Rueckgabe: Objekt mit Stufe ('Hoch' | 'Mittel' | $null) und Gruenden (lesbare Treffer).
    # Einzelne, auch in legitimen Skripten haeufige Bausteine (Base64-Dekodierung,
    # dynamische Ausfuehrung, versteckte Fenster) ergeben allein nur 'Mittel'; erst
    # die Kombination typischer Angriffsschritte ergibt 'Hoch'.
    param([string]$Kommando)
    $ergebnis = [pscustomobject]@{ Stufe = $null; Gruende = @() }
    if ([string]::IsNullOrWhiteSpace($Kommando)) { return $ergebnis }
    $l = $Kommando.ToLower()
    $stark = New-Object 'System.Collections.Generic.List[string]'
    $schwach = New-Object 'System.Collections.Generic.List[string]'
    # Muster zur Laufzeit zusammensetzen, damit die Skriptdatei selbst keine
    # verdaechtigen Klartext-Signaturen enthaelt (verhindert AV-Fehlalarme auf das Tool).
    $istPs = $l -match '(powershell|pwsh)(\.exe)?'
    if ($l -match ('-encoded' + 'command') -or ($istPs -and $l -match '(^|\s)-(e|ec|en|enc|enco|encod|encode|encoded)\s+[a-z0-9+/=]{16,}') -or $l.Contains('-e ' + 'jab')) {
        $stark.Add('Kodierter PowerShell-Befehl (-EncodedCommand)')
    }
    foreach ($m in @(@(('download'+'string'),'Download und Ausfuehrung im Speicher (DownloadString)'), @(('download'+'file'),'Datei-Download per WebClient (DownloadFile)'),
                     @(('certutil'+' -urlcache'),'Download ueber certutil'), @(('certutil'+'.exe -urlcache'),'Download ueber certutil'), @('mshta http','mshta laedt Code aus dem Internet'),
                     @('mshta.exe http','mshta laedt Code aus dem Internet'), @('/i:http','regsvr32/Squiblydoo laedt Code aus dem Internet'), @('bitsadmin /transfer','Download ueber bitsadmin'))) {
        if ($l.Contains($m[0]) -and -not $stark.Contains($m[1])) { $stark.Add($m[1]) }
    }
    $dyn  = $l -match ('(^|[^a-z0-9_-])(invoke-' + 'expression|ie' + 'x)(\s|\(|$|;|\))')
    $dec  = $l.Contains('from' + 'base64string')
    $refl = $l -match ('assembly\]::(load|loadfile|loadfrom)\s*\(') -or $l.Contains('virtual' + 'alloc')
    $net  = ($l -match 'https?://') -and ($l -match ('net\.webclient|invoke-' + 'webrequest|(^|[^a-z])iwr\s|start-bitstransfer|invoke-restmethod|(^|[^a-z])irm\s|curl(\.exe)?\s|wget\s'))
    $hid  = $l -match '-(w|win|window|windowstyle)\s+(hidden|1)\b'
    if ($dec -and ($dyn -or $refl)) { $stark.Add('Base64-dekodierter Inhalt wird ausgefuehrt bzw. als Code geladen') }
    if ($net -and ($dyn -or $refl)) { $stark.Add('Inhalt aus dem Internet wird direkt ausgefuehrt') }
    if ($hid -and ($dec -or $net -or $stark.Count)) { $stark.Add('Verstecktes Fenster in Kombination mit Download/Kodierung') }
    if ($dyn)  { $schwach.Add('Dynamische Codeausfuehrung (Invoke-Expression)') }
    if ($dec)  { $schwach.Add('Base64-Dekodierung') }
    if ($refl) { $schwach.Add('Laden von Code per Reflection/Speicherzugriff') }
    if ($net)  { $schwach.Add('Netzwerkzugriff auf eine URL') }
    if ($hid)  { $schwach.Add('Verstecktes Fenster') }
    foreach ($m in @('wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'bitsadmin', 'schtasks /create', 'nc.exe', 'ncat')) {
        if ($l.Contains($m)) { $schwach.Add("Systemwerkzeug: $m") }
    }
    if ($stark.Count) {
        $ergebnis.Stufe = 'Hoch'
        $ergebnis.Gruende = @($stark) + @($schwach | Where-Object { $_ -notin $stark })
    } elseif ($schwach.Count -or $istPs) {
        $ergebnis.Stufe = 'Mittel'
        $ergebnis.Gruende = if ($schwach.Count) { @($schwach) } else { @('PowerShell-Aufruf') }
    }
    return $ergebnis
}

function Get-KommandoRisiko {
    # Kompatibilitaets-Wrapper: Rueckgabe 'Hoch', 'Mittel' oder $null.
    param([string]$Kommando)
    return (Get-KommandoBewertung $Kommando).Stufe
}

function Get-VorfahrenPids {
    # PID dieses Scans und seiner Elternprozesse (Aufrufkette) aus der Prozess-Momentaufnahme.
    param($Prozesse, [int]$StartPid = $PID)
    $nachPid = @{}
    foreach ($p in @($Prozesse)) { if ($null -ne $p.ProcessId) { $nachPid[[int]$p.ProcessId] = $p } }
    $kette = New-Object 'System.Collections.Generic.List[int]'
    $aktuell = $StartPid
    while ($nachPid.ContainsKey($aktuell) -and -not $kette.Contains($aktuell) -and $kette.Count -lt 16) {
        $kette.Add($aktuell)
        $aktuell = [int]$nachPid[$aktuell].ParentProcessId
    }
    return $kette.ToArray()
}

function Test-DefenderPlattformPfad {
    # Pfade der Defender-Plattform liegen absichtlich unter ProgramData.
    param([string]$Pfad)
    if ([string]::IsNullOrWhiteSpace($Pfad)) { return $false }
    $l = [Environment]::ExpandEnvironmentVariables($Pfad).ToLower()
    $pd = ([Environment]::GetFolderPath('CommonApplicationData')).ToLower().TrimEnd('\')
    return ($l.StartsWith("$pd\microsoft\windows defender\platform\") -or $l.StartsWith("$pd\microsoft\windows defender advanced threat protection\"))
}

function Read-JsonDatei {
    param([string]$Pfad)
    try {
        if (-not (Test-Path -LiteralPath $Pfad -PathType Leaf)) { return $null }
        $roh = [System.IO.File]::ReadAllText($Pfad, [System.Text.Encoding]::UTF8)
        return ($roh | ConvertFrom-Json -ErrorAction Stop)
    } catch { return $null }
}

function Get-LnkZiel {
    # Liest Ziel und Argumente einer .lnk-Verknuepfung (rein lesend, via COM).
    param([string]$LnkPfad)
    try {
        if (-not $script:WShell) { $script:WShell = New-Object -ComObject WScript.Shell }
        $sc = $script:WShell.CreateShortcut($LnkPfad)
        return [pscustomobject]@{ Ziel = $sc.TargetPath; Argumente = $sc.Arguments }
    } catch { return $null }
}

function HtmlText {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

# ------------------------------------------------------------------ Berichtserstellung

function Get-Gesamtbewertung {
    param($Counts)
    $indikatoren = @($script:Findings | Where-Object { $_.BefundTyp -eq 'Indikator' })
    $Counts = @{}
    foreach ($s in @('Kritisch','Hoch','Mittel','Niedrig','Info')) { $Counts[$s] = @($indikatoren | Where-Object Schwere -eq $s).Count }
    if ($Counts['Kritisch'] -gt 0) {
        return [pscustomobject]@{ Stufe = 'KRITISCHE INDIKATOREN - Sofort untersuchen'; Farbe = '#c62828'
            Text = 'Kritisch priorisierte Hinweise erfordern sofortige Pruefung und Beweissicherung. Auch Heuristiken koennen diese Prioritaet ausloesen; ein erfolgreicher Angriff ist damit nicht automatisch bewiesen. Untersuchungsluecken separat beachten.' }
    }
    if ($Counts['Hoch'] -gt 0) {
        return [pscustomobject]@{ Stufe = 'VERDAECHTIG - Manuelle Pruefung dringend empfohlen'; Farbe = '#e65100'
            Text = 'Es wurden Befunde mit hoher Relevanz gefunden. Diese koennen auf eine Kompromittierung hindeuten, haben aber teils auch legitime Ursachen. Bitte die Befunde der Stufe "Hoch" anhand der Hinweise zur manuellen Pruefung einzeln bewerten.' }
    }
    if ($Counts['Mittel'] -gt 0) {
        return [pscustomobject]@{ Stufe = 'AUFFAELLIG - Einzelne Punkte pruefen'; Farbe = '#f9a825'
            Text = 'Es wurden Auffaelligkeiten gefunden, die haeufig legitime Ursachen haben. Eine manuelle Durchsicht der Befunde der Stufe "Mittel" wird empfohlen.' }
    }
    if (@($script:Abdeckung | Where-Object { $_.Status -in @('Fehler','Begrenzt','Uebersprungen') }).Count -gt 0) {
        return [pscustomobject]@{ Stufe = 'EINGESCHRAENKT BEURTEILBAR - Untersuchungsluecken'; Farbe = '#795548'
            Text = 'Keine hoeher priorisierten Angriffsindikatoren in den erfassten Daten. Daten fehlen oder die Untersuchung ist begrenzt. Sicherheitskonfiguration und Abdeckung separat pruefen; keine Entwarnung.' }
    }
    return [pscustomobject]@{ Stufe = 'KEINE STARKEN INDIKATOREN in den erfassten Daten'; Farbe = '#455a64'
        Text = 'Es wurden keine eindeutigen Kompromittierungsindikatoren gefunden. Wichtig: Kein Werkzeug kann die Abwesenheit einer Kompromittierung beweisen (insbesondere Rootkits auf Kernel-Ebene). Bei konkretem Verdacht zusaetzlich einen Offline-Scan (Windows Defender Offline) durchfuehren.' }
}

function Get-BefundGrund {
    # Kurze, lesbare Begruendung eines Befundes fuer Zusammenfassungen.
    param($Befund)
    $text = if ($Befund.Begruendung) { [string]$Befund.Begruendung } elseif ($Befund.Detail) { [string]$Befund.Detail } else { [string]$Befund.ManuellePruefung }
    $text = ($text -replace '\s+', ' ').Trim()
    if ($text.Length -gt 220) { $text = $text.Substring(0, 217) + '...' }
    return $text
}

function Get-Risikoeinschaetzung {
    # Heuristische Einschaetzung, wie wahrscheinlich Schadsoftware bzw. eine aktive
    # Kompromittierung ist. Punkte aus Indikatoren; je Kategorie gedeckelt, damit
    # eine einzelne laute Quelle nicht alles dominiert. Kein statistisch kalibrierter Wert.
    $indikatoren = @($script:Findings | Where-Object { $_.BefundTyp -eq 'Indikator' -and $_.Gewicht -gt 0 })
    $punkte = 0
    # Deckel je Befundart (Titel ohne konkreten Namen), damit viele gleichartige Treffer
    # nicht dominieren, verschiedene Spuren derselben Kategorie aber voll zaehlen.
    $befundArt = {
        $art = ([string]$_.Titel).Split(':')[0]
        $klammer = $art.IndexOf('(')
        if ($klammer -gt 0) { $art = $art.Substring(0, $klammer) }
        [string]$_.Kategorie + '|' + $art.Trim()
    }
    # Starke Hinweise (Gewicht >= 10) zaehlen voll; schwache (meist legitime) Auffaelligkeiten
    # zusammen hoechstens 15 Punkte, damit sie allein nie mehr als "Maessig" ergeben.
    $schwach = 0
    foreach ($gruppe in @($indikatoren | Where-Object { $_.Gewicht -ge 10 } | Group-Object -Property $befundArt)) {
        $summe = ($gruppe.Group | Measure-Object -Property Gewicht -Sum).Sum
        $punkte += [Math]::Min(40, [int]$summe)
    }
    foreach ($gruppe in @($indikatoren | Where-Object { $_.Gewicht -lt 10 } | Group-Object -Property $befundArt)) {
        $schwach += [Math]::Min(6, [int](($gruppe.Group | Measure-Object -Property Gewicht -Sum).Sum))
    }
    $punkte += [Math]::Min(15, $schwach)
    $starkeKategorien = @($indikatoren | Where-Object { $_.Schwere -in @('Kritisch','Hoch') } | ForEach-Object { $_.Kategorie } | Select-Object -Unique)
    if ($starkeKategorien.Count -ge 3) { $punkte += 10 }
    $kritisch = @($indikatoren | Where-Object Schwere -eq 'Kritisch').Count
    if ($kritisch -gt 0 -and $punkte -lt 25) { $punkte = 25 }

    $stufe = if ($punkte -ge 60) { @('Hoch', 'ueber 60 %', '#c62828') }
        elseif ($punkte -ge 25) { @('Erhoeht', 'ca. 30-60 %', '#e65100') }
        elseif ($punkte -ge 8) { @('Maessig', 'ca. 10-30 %', '#f9a825') }
        else { @('Gering', 'unter 10 %', '#2e7d32') }

    $luecken = @($script:Abdeckung | Where-Object { $_.Status -in @('Fehler','Uebersprungen') }).Count
    $aussage = 'normal'
    $hinweise = New-Object 'System.Collections.Generic.List[string]'
    if (-not $script:IstAdmin -and -not $EreignisDateien) { $aussage = 'eingeschraenkt'; $hinweise.Add('Ohne Administratorrechte gescannt: Security-Log, fremde Prozesse und WMI fehlen.') }
    if ($EreignisDateien) { $aussage = 'eingeschraenkt'; $hinweise.Add('Nur Ereignisdateien ausgewertet, kein Live-System.') }
    if ($luecken -gt 0) { $hinweise.Add("$luecken Datenquellen fehlerhaft oder uebersprungen (siehe Abdeckung).") }

    $gruende = @($indikatoren | Sort-Object @{ Expression = { $_.Gewicht }; Descending = $true }, @{ Expression = { $script:SchwereRang[$_.Schwere] } } |
        Select-Object -First 10 | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; Schwere = $_.Schwere; Kategorie = $_.Kategorie; Titel = $_.Titel; Grund = (Get-BefundGrund $_); Punkte = $_.Gewicht }
        })
    $text = switch ($stufe[0]) {
        'Hoch'    { 'Mehrere starke, voneinander unabhaengige Angriffsspuren. System isolieren, Beweise sichern und Befunde unten sofort pruefen.' }
        'Erhoeht' { 'Es gibt deutliche Hinweise, die zu Schadsoftware passen. Die genannten Befunde gezielt pruefen, bevor das System weiter normal genutzt wird.' }
        'Maessig' { 'Einzelne Auffaelligkeiten, die meist legitime Ursachen haben. Die genannten Punkte kurz pruefen.' }
        default   { 'Keine nennenswerten Angriffsspuren in den erfassten Daten. Das ist kein Beweis fuer ein sauberes System.' }
    }
    return [pscustomobject]@{
        Stufe = $stufe[0]; Wahrscheinlichkeit = $stufe[1]; Farbe = $stufe[2]; Punkte = $punkte
        Aussagekraft = $aussage; Text = $text; Hinweise = @($hinweise); Gruende = $gruende
        Methode = 'Heuristik: Indikator-Gewichte (Kritisch 35, Hoch 12, Mittel 3, Niedrig 1; Sonderfaelle abweichend), starke Hinweise je Befundart max. 40 Punkte, schwache Hinweise zusammen max. 15 Punkte, +10 bei starken Treffern in >= 3 Kategorien. Grenzen: <8 Gering, <25 Maessig, <60 Erhoeht, sonst Hoch. Nicht statistisch kalibriert.'
    }
}

function ConvertTo-DatenHtml {
    param($Daten)
    if ($null -eq $Daten) { return '' }
    if ($Daten -is [string]) { return '<pre>' + (HtmlText $Daten) + '</pre>' }
    $items = @($Daten)
    if ($items.Count -eq 0) { return '' }
    if ($items[0] -is [string]) {
        return '<pre>' + (HtmlText ($items -join [Environment]::NewLine)) + '</pre>'
    }
    $props = @($items[0].PSObject.Properties | ForEach-Object { $_.Name })
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="tabelle-wrap"><table><thead><tr>')
    foreach ($p in $props) { [void]$sb.Append('<th>' + (HtmlText $p) + '</th>') }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($item in $items) {
        [void]$sb.Append('<tr>')
        foreach ($p in $props) {
            $wert = $item.PSObject.Properties[$p].Value
            [void]$sb.Append('<td>' + (HtmlText ([string]$wert)) + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    return $sb.ToString()
}

function New-Berichte {
    param([string]$Zielordner)

    $ende  = Get-Date
    $dauer = [math]::Round(($ende - $script:Start).TotalSeconds, 1)
    $counts = @{}
    foreach ($s in @('Kritisch','Hoch','Mittel','Niedrig','Info')) {
        $counts[$s] = @($script:Findings | Where-Object { $_.Schwere -eq $s }).Count
    }
    $bewertung = Get-Gesamtbewertung -Counts $counts
    $risiko = Get-Risikoeinschaetzung
    $os = $null
    if (-not $EreignisDateien) { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue }
    $meta = [pscustomobject]@{
        Werkzeug        = "HackCheck $script:Version"
        SchemaVersion   = 2
        UntersuchungsId = $script:UntersuchungsId
        FallId          = $FallId
        Modus           = $(if ($EreignisDateien) { 'EVTX-Analyse; Computer/Benutzer bezeichnen den Analyserechner' } else { 'Live-Triage' })
        Computer        = $env:COMPUTERNAME
        Benutzer        = "$env:USERDOMAIN\$env:USERNAME"
        Betriebssystem  = ("{0} (Build {1})" -f $os.Caption, $os.BuildNumber)
        AlsAdministrator = $script:IstAdmin
        Beginn          = $script:Start.ToString('yyyy-MM-dd HH:mm:ss')
        SeitUTC         = $Seit.ToUniversalTime().ToString('o')
        BisUTC          = $Bis.ToUniversalTime().ToString('o')
        EndeUTC         = $ende.ToUniversalTime().ToString('o')
        Untersuchungsluecken = @($script:Abdeckung | Where-Object { $_.Status -in @('Fehler','Begrenzt','Uebersprungen') }).Count
        DauerSekunden   = $dauer
        Gesamtbewertung = $bewertung.Stufe
        Schadsoftware_Wahrscheinlichkeit = ("{0} ({1}, {2} Punkte, Aussagekraft {3})" -f $risiko.Stufe, $risiko.Wahrscheinlichkeit, $risiko.Punkte, $risiko.Aussagekraft)
    }

    # ---------- JSON (Rohdaten fuer eigene Auswertung / Archivierung)
    $jsonPfad = Join-Path $Zielordner 'Befunde.json'
    $jsonObjekt = [pscustomobject]@{ Meta = $meta; Risiko = $risiko; ModulStatus = $script:ModulStatus; Abdeckung = $script:Abdeckung; Befunde = $script:Findings }
    [System.IO.File]::WriteAllText($jsonPfad, ($jsonObjekt | ConvertTo-Json -Depth 8), [System.Text.Encoding]::UTF8)

    # ---------- HTML-Bericht
    $css = @'
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", Arial, sans-serif; margin: 0; background: #f4f5f7; color: #1c1e21; }
.kopf { background: #1a237e; color: #fff; padding: 24px 32px; }
.kopf h1 { margin: 0 0 4px 0; font-size: 24px; }
.kopf .sub { opacity: .85; font-size: 13px; }
.banner { padding: 18px 32px; color: #fff; font-size: 18px; font-weight: 600; }
.banner .erklaerung { font-size: 13px; font-weight: 400; margin-top: 6px; opacity: .95; }
.inhalt { max-width: 1200px; margin: 0 auto; padding: 24px 32px 64px 32px; }
.karten { display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0 24px 0; }
.karte { background: #fff; border-radius: 8px; padding: 14px 20px; min-width: 130px; box-shadow: 0 1px 3px rgba(0,0,0,.12); border-top: 4px solid #999; }
.karte .zahl { font-size: 26px; font-weight: 700; }
.karte .label { font-size: 12px; color: #555; text-transform: uppercase; letter-spacing: .5px; }
.k-kritisch { border-color: #c62828; } .k-hoch { border-color: #e65100; }
.k-mittel { border-color: #f9a825; } .k-niedrig { border-color: #558b2f; } .k-info { border-color: #607d8b; }
.meta { background: #fff; border-radius: 8px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,.12); font-size: 13px; margin-bottom: 24px; }
.meta table td { padding: 2px 16px 2px 0; vertical-align: top; }
.filter { margin: 16px 0; }
.fbtn { border: 1px solid #bbb; background: #fff; padding: 6px 14px; border-radius: 16px; cursor: pointer; margin-right: 6px; font-size: 13px; }
.fbtn.aktiv { background: #1a237e; color: #fff; border-color: #1a237e; }
h2.kat { margin: 32px 0 12px 0; font-size: 18px; border-bottom: 2px solid #ccd; padding-bottom: 6px; }
.befund { background: #fff; border-radius: 8px; padding: 14px 18px; margin-bottom: 12px; box-shadow: 0 1px 3px rgba(0,0,0,.10); border-left: 5px solid #999; }
.befund.sev-Kritisch { border-left-color: #c62828; } .befund.sev-Hoch { border-left-color: #e65100; }
.befund.sev-Mittel { border-left-color: #f9a825; } .befund.sev-Niedrig { border-left-color: #558b2f; }
.befund.sev-Info { border-left-color: #607d8b; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 10px; color: #fff; font-size: 11px; font-weight: 700; margin-right: 10px; vertical-align: middle; }
.badge.Kritisch { background: #c62828; } .badge.Hoch { background: #e65100; }
.badge.Mittel { background: #f9a825; color: #333; } .badge.Niedrig { background: #558b2f; } .badge.Info { background: #607d8b; }
.btitel { font-weight: 600; font-size: 15px; vertical-align: middle; }
.bdetail { margin: 8px 0 0 0; font-size: 13.5px; color: #333; white-space: pre-wrap; }
.manuell { margin-top: 8px; font-size: 13px; background: #eef2ff; border-radius: 6px; padding: 8px 12px; }
.manuell b { color: #1a237e; }
.aktionen { margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap; }
.abtn { border: 1px solid #1a237e; background: #fff; color: #1a237e; padding: 5px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; }
.abtn:hover { background: #1a237e; color: #fff; }
.abtn.fix { border-color: #b71c1c; color: #b71c1c; }
.abtn.fix:hover { background: #b71c1c; color: #fff; }
.panel { margin-top: 8px; border-radius: 6px; padding: 10px 12px; font-size: 13px; display: none; }
.panel.offen { display: block; }
.panel.view-panel { background: #e8f5e9; border: 1px solid #a5d6a7; }
.panel.fix-panel { background: #fff3e0; border: 1px solid #ffcc80; }
.panel .label { font-weight: 600; display: block; margin-bottom: 4px; }
.panel .warnung { color: #b71c1c; font-size: 12px; margin-top: 6px; }
.cmd { display: flex; align-items: stretch; gap: 6px; margin-top: 4px; }
.cmd code { flex: 1; background: #263238; color: #eceff1; padding: 8px 10px; border-radius: 4px; font-size: 12px; white-space: pre-wrap; word-break: break-all; font-family: Consolas, monospace; }
.copybtn { border: 1px solid #90a4ae; background: #fff; border-radius: 4px; cursor: pointer; padding: 0 10px; font-size: 12px; white-space: nowrap; }
.copybtn:hover { background: #eceff1; }
.filelink { display: inline-block; margin-top: 6px; color: #1a237e; font-size: 12px; }
.hinweisbox { background: #fffde7; border: 1px solid #fff59d; border-radius: 8px; padding: 12px 16px; font-size: 13px; margin: 0 0 20px 0; }
.hinweisbox b { color: #f57f17; }
details { margin-top: 8px; font-size: 13px; }
summary { cursor: pointer; color: #1a237e; }
pre { background: #f0f0f4; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
.tabelle-wrap { overflow-x: auto; margin-top: 6px; }
table { border-collapse: collapse; font-size: 12px; width: 100%; }
th, td { border: 1px solid #ddd; padding: 4px 8px; text-align: left; word-break: break-word; }
th { background: #e8eaf6; }
.fussnote { margin-top: 40px; font-size: 12px; color: #666; }
.risiko { background: #fff; border-radius: 8px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,.12); margin: 16px 0 24px 0; border-left: 8px solid #999; }
.risiko .stufe { font-size: 20px; font-weight: 700; }
.risiko ol { margin: 8px 0 0 0; padding-left: 22px; font-size: 13.5px; }
.risiko li { margin-bottom: 4px; }
.risiko .methode { font-size: 12px; color: #666; margin-top: 8px; }
.grund { margin-top: 8px; font-size: 13.5px; background: #fff8e1; border-radius: 6px; padding: 6px 12px; }
a.sprung { color: #1a237e; }
'@

    $js = @'
function filterSchwere(sev, btn) {
  document.querySelectorAll('.befund').forEach(function (e) {
    e.style.display = (sev === 'alle' || e.dataset.schwere === sev) ? '' : 'none';
  });
  document.querySelectorAll('h2.kat').forEach(function (h) {
    var sichtbar = false, n = h.nextElementSibling;
    while (n && !n.matches('h2.kat')) {
      if (n.classList && n.classList.contains('befund') && n.style.display !== 'none') { sichtbar = true; }
      n = n.nextElementSibling;
    }
    h.style.display = sichtbar ? '' : 'none';
  });
  document.querySelectorAll('.fbtn').forEach(function (b) { b.classList.remove('aktiv'); });
  btn.classList.add('aktiv');
}
function togglePanel(id) {
  var p = document.getElementById(id);
  if (p) { p.classList.toggle('offen'); }
}
function kopiere(btn, id) {
  var el = document.getElementById(id);
  if (!el) { return; }
  var txt = el.innerText || el.textContent;
  var fertig = function () { var alt = btn.textContent; btn.textContent = 'Kopiert!'; setTimeout(function () { btn.textContent = alt; }, 1500); };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(fertig, function () { fallbackKopie(txt, fertig); });
  } else { fallbackKopie(txt, fertig); }
}
function fallbackKopie(txt, cb) {
  var ta = document.createElement('textarea');
  ta.value = txt; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); } catch (e) {}
  document.body.removeChild(ta); if (cb) { cb(); }
}
'@

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">')
    [void]$sb.Append('<title>HackCheck-Bericht ' + (HtmlText $env:COMPUTERNAME) + '</title>')
    [void]$sb.Append('<style>' + $css + '</style></head><body>')
    [void]$sb.Append('<div class="kopf"><h1>HackCheck &ndash; Kompromittierungs-Assessment</h1>')
    [void]$sb.Append('<div class="sub">' + (HtmlText ("{0} | Benutzer: {1} | {2} | Version {3}" -f $env:COMPUTERNAME, "$env:USERDOMAIN\$env:USERNAME", $script:Start.ToString('dd.MM.yyyy HH:mm'), $script:Version)) + '</div></div>')

    [void]$sb.Append('<div class="banner" style="background:' + $bewertung.Farbe + '">Gesamtbewertung: ' + (HtmlText $bewertung.Stufe))
    [void]$sb.Append('<div class="erklaerung">' + (HtmlText $bewertung.Text) + '</div></div>')

    [void]$sb.Append('<div class="inhalt">')

    # Wahrscheinlichkeit fuer Schadsoftware / Kompromittierung mit Begruendung
    [void]$sb.Append('<div class="risiko" style="border-left-color:' + $risiko.Farbe + '">')
    [void]$sb.Append('<div class="stufe" style="color:' + $risiko.Farbe + '">Wahrscheinlichkeit f&uuml;r Schadsoftware / Angriff: ' + (HtmlText ("{0} ({1})" -f $risiko.Stufe, $risiko.Wahrscheinlichkeit)) + '</div>')
    [void]$sb.Append('<div class="bdetail">' + (HtmlText ("{0} Punkte. {1} Aussagekraft: {2}." -f $risiko.Punkte, $risiko.Text, $risiko.Aussagekraft)) + '</div>')
    foreach ($h in $risiko.Hinweise) { [void]$sb.Append('<div class="bdetail">&#9888; ' + (HtmlText $h) + '</div>') }
    if ($risiko.Gruende.Count) {
        [void]$sb.Append('<b>Woran ist das zu erkennen?</b><ol>')
        foreach ($g in $risiko.Gruende) {
            [void]$sb.Append('<li><span class="badge ' + $g.Schwere + '">' + $g.Schwere + '</span><a class="sprung" href="#' + $g.Id + '">' + (HtmlText $g.Titel) + '</a> &ndash; ' + (HtmlText $g.Grund) + ' <i>(' + $g.Punkte + ' P.)</i></li>')
        }
        [void]$sb.Append('</ol>')
    } else {
        [void]$sb.Append('<div class="bdetail">Keine Angriffsindikatoren mit Gewicht gefunden.</div>')
    }
    [void]$sb.Append('<div class="methode">' + (HtmlText $risiko.Methode) + '</div></div>')

    # Zaehler-Karten
    [void]$sb.Append('<div class="karten">')
    foreach ($s in @('Kritisch','Hoch','Mittel','Niedrig','Info')) {
        [void]$sb.Append('<div class="karte k-' + $s.ToLower() + '"><div class="zahl">' + $counts[$s] + '</div><div class="label">' + $s + '</div></div>')
    }
    [void]$sb.Append('</div>')

    # Metadaten + Modulstatus
    [void]$sb.Append('<div class="meta"><b>Systeminformationen</b><table>')
    foreach ($p in $meta.PSObject.Properties) {
        [void]$sb.Append('<tr><td><b>' + (HtmlText $p.Name) + '</b></td><td>' + (HtmlText ([string]$p.Value)) + '</td></tr>')
    }
    [void]$sb.Append('</table><br><b>Modulstatus</b><table><tr><th>Modul</th><th>Status</th><th>Dauer (s)</th><th>Befunde</th></tr>')
    foreach ($m in $script:ModulStatus) {
        [void]$sb.Append('<tr><td>' + (HtmlText $m.Modul) + '</td><td>' + (HtmlText $m.Status) + '</td><td>' + $m.Dauer + '</td><td>' + $m.Befunde + '</td></tr>')
    }
    [void]$sb.Append('</table></div>')

    [void]$sb.Append('<div class="hinweisbox"><b>Forensische Einordnung:</b> Schweregrad bezeichnet die Pruefprioritaet. Konfigurationsrisiken sind kein Nachweis eines Angriffs. Vor Bereinigung Beweise sichern. Live-Erfassung erzeugt eigene Systemspuren; HKCU-Pruefungen gelten fuer das ausfuehrende Konto. Befunddaten koennen vertrauliche Inhalte enthalten.</div>')
    [void]$sb.Append('<div class="meta"><b>Beweise &amp; Zeitleiste</b><p><a href="Zeitleiste.csv">Zeitleiste (CSV)</a> | <a href="Zeitleiste.json">Zeitleiste (JSON)</a> | <a href="Ereignisse.jsonl">Originalereignisse</a> | <a href="Untersuchung.json">Erfassungsmetadaten</a> | <a href="Manifest.json">SHA-256-Manifest</a></p><b>Abdeckung und Grenzen</b>')
    [void]$sb.Append((ConvertTo-DatenHtml $script:Abdeckung.ToArray()))
    [void]$sb.Append('</div>')

    if (Test-Path -LiteralPath (Join-Path $Zielordner 'FirewallRegeln.json')) {
        $fwScript = (Join-Path $script:BasisOrdner 'Firewall-Verwalten.ps1').Replace("'","''")
        $fwReport = $Zielordner.Replace("'","''")
        $fwCommand = "& '$fwScript' -Berichtsordner '$fwReport'"
        [void]$sb.Append('<div class="hinweisbox"><b>Firewall-Freigaben deaktivieren oder loeschen</b><p>Start-Firewall-Verwalten.bat im Werkzeugordner starten oder diesen Befehl in einer Administrator-PowerShell verwenden. Details und Bestaetigung erfolgen dort; der Browser aendert keine Regeln. Sicherung vor jeder Aenderung. Fernzugriff kann unterbrochen werden.</p><div class="cmd"><code id="firewall_cmd">' + (HtmlText $fwCommand) + '</code><button class="copybtn" onclick="kopiere(this, ''firewall_cmd'')">Verwaltungsbefehl kopieren</button></div><p><a href="FirewallRegeln.json">Erfasste Regeln (JSON)</a></p></div>')
    }
    # Uebersicht aller auffaelligen Befunde (Indikatoren ab Mittel) mit Sprunglinks
    $auffaellig = @($script:Findings | Where-Object { $_.BefundTyp -eq 'Indikator' -and $_.Schwere -in @('Kritisch','Hoch','Mittel') } |
        Sort-Object @{ Expression = { $script:SchwereRang[$_.Schwere] } }, @{ Expression = { $_.Gewicht }; Descending = $true }, Kategorie, Titel)
    [void]$sb.Append('<div class="meta"><b>Auff&auml;lligkeiten im &Uuml;berblick (' + $auffaellig.Count + ')</b>')
    if ($auffaellig.Count) {
        [void]$sb.Append('<div class="tabelle-wrap"><table><thead><tr><th>Schwere</th><th>Kategorie</th><th>Befund</th><th>Warum auff&auml;llig</th></tr></thead><tbody>')
        foreach ($f in $auffaellig) {
            [void]$sb.Append('<tr><td><span class="badge ' + $f.Schwere + '">' + $f.Schwere + '</span></td><td>' + (HtmlText $f.Kategorie) + '</td><td><a class="sprung" href="#' + $f.Id + '">' + (HtmlText $f.Titel) + '</a></td><td>' + (HtmlText (Get-BefundGrund $f)) + '</td></tr>')
        }
        [void]$sb.Append('</tbody></table></div>')
    } else {
        [void]$sb.Append('<p>Keine Angriffsindikatoren ab Stufe Mittel. Konfigurationsrisiken und Beobachtungen stehen weiter unten.</p>')
    }
    [void]$sb.Append('</div>')

    # Zuletzt installierte Programme (aus Modul 'Installierte Software'), neueste zuerst
    $zuletzt = @($script:Findings | Where-Object { $_.Kategorie -eq 'Installierte Software' -and $_.Titel -like 'Zuletzt installierte Programme*' }) | Select-Object -First 1
    if ($zuletzt) {
        $zeilen = @($zuletzt.Daten)
        [void]$sb.Append('<div class="meta"><b>' + (HtmlText $zuletzt.Titel) + '</b> &ndash; <a class="sprung" href="#' + $zuletzt.Id + '">Details</a>')
        if ($zeilen.Count) {
            [void]$sb.Append((ConvertTo-DatenHtml @($zeilen | Select-Object -First 25 | Select-Object Installiert, Programm, Version, Hersteller, Bereich, Hinweis)))
            if ($zeilen.Count -gt 25) { [void]$sb.Append('<p>Weitere ' + ($zeilen.Count - 25) + ' Eintraege in den Details.</p>') }
        } else {
            [void]$sb.Append('<p>Im Untersuchungszeitraum wurden keine Programme mit Installationsdatum gefunden.</p>')
        }
        [void]$sb.Append('</div>')
    }

    # Filterleiste
    [void]$sb.Append('<div class="filter"><b>Filter:</b> ')
    [void]$sb.Append('<button class="fbtn aktiv" onclick="filterSchwere(''alle'', this)">Alle</button>')
    foreach ($s in @('Kritisch','Hoch','Mittel','Niedrig','Info')) {
        [void]$sb.Append('<button class="fbtn" onclick="filterSchwere(''' + $s + ''', this)">' + $s + ' (' + $counts[$s] + ')</button>')
    }
    [void]$sb.Append('</div>')

    # Befunde nach Kategorie
    $kategorien = $script:Findings | ForEach-Object { $_.Kategorie } | Select-Object -Unique
    $fidx = 0
    foreach ($kat in $kategorien) {
        [void]$sb.Append('<h2 class="kat">' + (HtmlText $kat) + '</h2>')
        $eintraege = $script:Findings | Where-Object { $_.Kategorie -eq $kat } |
            Sort-Object @{ Expression = { $script:SchwereRang[$_.Schwere] } }, Titel
        foreach ($f in $eintraege) {
            $fidx++
            [void]$sb.Append('<div class="befund sev-' + $f.Schwere + '" id="' + (HtmlText $f.Id) + '" data-schwere="' + $f.Schwere + '">')
            [void]$sb.Append('<span class="badge ' + $f.Schwere + '">' + $f.Schwere + '</span>')
            [void]$sb.Append('<span class="btitel">' + (HtmlText $f.Titel) + '</span>')
            [void]$sb.Append('<div class="bdetail">' + (HtmlText ("{0} | {1} | Ereigniszeit UTC: {2}" -f $f.Id,$f.BefundTyp,$f.EreignisZeitUTC)) + '</div>')
            if ($f.BelegReferenzen.Count) { [void]$sb.Append('<details><summary>Belegreferenzen (Ereignisse.jsonl)</summary><pre>' + (HtmlText ($f.BelegReferenzen -join ', ')) + '</pre></details>') }
            if ($f.Begruendung) { [void]$sb.Append('<div class="grund"><b>Warum auff&auml;llig:</b> ' + (HtmlText $f.Begruendung) + '</div>') }
            if ($f.Detail) { [void]$sb.Append('<div class="bdetail">' + (HtmlText $f.Detail) + '</div>') }
            if ($f.ManuellePruefung) {
                [void]$sb.Append('<div class="manuell"><b>Manuelle Pruefung:</b> ' + (HtmlText $f.ManuellePruefung) + '</div>')
            }
            $datenHtml = ConvertTo-DatenHtml -Daten $f.Daten
            if ($datenHtml) {
                [void]$sb.Append('<details><summary>Detaildaten anzeigen</summary>' + $datenHtml + '</details>')
            }

            # ----- Aktionsleiste: manuelle Inspektion
            $viewId = "view$fidx"
            [void]$sb.Append('<div class="aktionen">')
            [void]$sb.Append('<button class="abtn" onclick="togglePanel(''' + $viewId + ''')">&#128269; Ansehen</button>')
            [void]$sb.Append('</div>')

            # ----- Ansehen-Panel
            [void]$sb.Append('<div class="panel view-panel" id="' + $viewId + '">')
            [void]$sb.Append('<span class="label">&#128269; Wo wurde das erkannt / wo pruefen?</span>')
            if ($f.ViewZiel) {
                # Fremde Dateipfade ausschliesslich als Text anzeigen.
                if ($f.ViewTyp -in @('Datei','Ordner')) {
                    [void]$sb.Append('<div>' + (HtmlText $f.ViewZiel) + '</div>')
                    [void]$sb.Append('<div>Dateipfad nur als Text: Verdaechtige Dateien nicht ausfuehren.</div>')
                } else {
                    $typLabel = switch ($f.ViewTyp) { 'Registry' { 'Registry-Pfad / Befehl (in Admin-PowerShell ausfuehren):' } 'Konsole' { 'Verwaltungskonsole / Befehl:' } default { 'Befehl zum Ansehen (Admin-PowerShell):' } }
                    [void]$sb.Append('<div>' + (HtmlText $typLabel) + '</div>')
                    [void]$sb.Append('<div class="cmd"><code id="' + $viewId + '_cmd">' + (HtmlText $f.ViewZiel) + '</code><button class="copybtn" onclick="kopiere(this, ''' + $viewId + '_cmd'')">Kopieren</button></div>')
                }
            } else {
                $hinweis = if ($f.ManuellePruefung) { $f.ManuellePruefung } else { 'Kein spezifischer Ort hinterlegt &ndash; siehe Detaildaten und Titel dieses Befundes.' }
                [void]$sb.Append('<div>' + (HtmlText $hinweis) + '</div>')
            }
            [void]$sb.Append('</div>')

            [void]$sb.Append('</div>')
        }
    }

    [void]$sb.Append('<div class="fussnote">Erstellt mit HackCheck ' + $script:Version + ' &ndash; rein lesendes Kompromittierungs-Assessment. ')
    [void]$sb.Append('Dieser Bericht ersetzt keine professionelle forensische Analyse. Bei kritischen Befunden: System vom Netz trennen, Beweise sichern, Incident-Response einleiten.</div>')
    [void]$sb.Append('</div><script>' + $js + '</script></body></html>')

    $htmlPfad = Join-Path $Zielordner 'Bericht.html'
    [System.IO.File]::WriteAllText($htmlPfad, $sb.ToString(), [System.Text.Encoding]::UTF8)

    return [pscustomobject]@{ Html = $htmlPfad; Json = $jsonPfad; Bewertung = $bewertung; Counts = $counts; Risiko = $risiko }
}

# ------------------------------------------------------------------ Hauptablauf

foreach ($kern in @('Core\Forensik.ps1', 'Core\Firewall.ps1', 'Core\BerichtServer.ps1')) {
    $kernPfad = Join-Path $script:BasisOrdner $kern
    if (-not (Test-Path -LiteralPath $kernPfad -PathType Leaf)) {
        Write-Host "  [X] Werkzeugdatei fehlt: $kernPfad - HackCheck vollstaendig neu kopieren." -ForegroundColor Red
        exit 2
    }
    . $kernPfad
}
if ($BerichtOeffnen) {
    Start-HCBerichtServer -Berichtsordner $BerichtOeffnen -Werkzeugordner $script:BasisOrdner
    return
}
if ($Seit -ge $Bis) { throw '-Seit muss vor -Bis liegen.' }
if ($EreignisDateien -and ($OhneEreignisprotokolle -or $SichereEreignisprotokolle)) { throw 'EVTX-Analyse kann nicht mit -OhneEreignisprotokolle oder -SichereEreignisprotokolle kombiniert werden.' }
if ($OhneEreignisprotokolle -and $SichereEreignisprotokolle) { throw 'Loganalyse darf beim EVTX-Export nicht uebersprungen werden.' }
if ($EreignisDateien) {
    $EreignisDateien = @(foreach ($datei in $EreignisDateien) {
        $item = Get-Item -LiteralPath $datei -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Extension -ne '.evtx') { throw "Keine EVTX-Datei: $datei" }
        $item.FullName
    })
    $EreignisDateien = @($EreignisDateien | Select-Object -Unique)
}
Install-HCZeitlimits -Sekunden 60
Initialize-Forensik
# Konsolenprotokoll im Fallordner: macht abgebrochene oder fehlerhafte Laeufe nachvollziehbar.
$script:Transkript = $false
try { Start-Transcript -LiteralPath (Join-Path $script:FallOrdner 'Konsole.log') -ErrorAction Stop | Out-Null; $script:Transkript = $true } catch { }
if ($EreignisDateien) {
    $eingaben = @(foreach ($datei in $EreignisDateien) {
        $hash = Get-FileHash -LiteralPath $datei -Algorithm SHA256 -ErrorAction Stop
        [pscustomobject]@{ Pfad=$datei; SHA256Vorher=$hash.Hash; Bytes=(Get-Item -LiteralPath $datei).Length }
    })
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Eingaben.json') $eingaben
    Add-Coverage 'EVTX-Analyse' 'Begrenzt' 'Nur die angegebenen Ereignisdateien; kein Live-System, keine Registry-, Datei- oder Speicheranalyse. Originale separat aufbewahren.'
} else {
    Save-VolatileEvidence
    if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) { Add-Coverage 'PowerShell' 'Begrenzt' '32-Bit-Prozess: Registry-/Dateisystemumleitung kann Pruefungen einschraenken. 64-Bit-PowerShell verwenden.' }
    if (-not $script:IstAdmin) { Add-Coverage 'Berechtigungen' 'Begrenzt' 'Ohne Administratorrechte sind u.a. Security-Log, fremde Prozesse und WMI eingeschraenkt.' }
    # Laeuft der Scan unter einem anderen Konto als der angemeldete Benutzer (getrenntes
    # Admin-Konto oder Windows-Administratorschutz ADMIN_<Benutzer>)?
    try {
        $ich = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        $angemeldet = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop | ForEach-Object {
            $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($o -and $o.User) { "$($o.Domain)\$($o.User)" }
        } | Select-Object -Unique)
        $fremd = @($angemeldet | Where-Object { $_ -ine $ich })
        if ($fremd.Count) {
            Add-Coverage 'Benutzerprofil' 'Begrenzt' "Scan laeuft als $ich, angemeldet ist $($fremd -join ', '). HKCU-, Browser-, Office- und Ausfuehrungsspuren beziehen sich auf $ich."
            Add-Finding -Kategorie 'Allgemein' -Schwere 'Info' -BefundTyp 'Untersuchungsluecke' -Titel "Scan-Konto ($ich) ist nicht der angemeldete Benutzer ($($fremd -join ', '))" `
                -Detail 'Erhoehte Rechte laufen hier unter einem anderen Konto (getrenntes Admin-Konto oder Windows-Administratorschutz). Benutzerbezogene Pruefungen (Browser, HKCU-Autostarts, Office, UserAssist) sehen dann nicht das Profil des angemeldeten Benutzers.' `
                -ManuellePruefung 'Benutzerbezogene Befunde mit Vorsicht lesen; zusaetzlich einen Scan ohne Erhoehung im Konto des Benutzers ausfuehren.'
        }
    } catch { }
}

Write-Host ''
Write-Host '  ==============================================' -ForegroundColor Cyan
Write-Host ("   HackCheck v{0} - Kompromittierungs-Assessment" -f $script:Version) -ForegroundColor Cyan
Write-Host '   Lesende Untersuchung - Live-Erfassung erzeugt eigene Betriebssystemspuren.' -ForegroundColor Cyan
Write-Host '  ==============================================' -ForegroundColor Cyan
Write-Host ''

if (-not $script:IstAdmin -and -not $EreignisDateien) {
    Write-Host '  [!] HINWEIS: Ohne Administratorrechte gestartet.' -ForegroundColor Yellow
    Write-Host '      Einige Pruefungen (WMI-Persistenz, Security-Eventlog, alle Prozesse) sind eingeschraenkt.' -ForegroundColor Yellow
    Write-Host '      Fuer ein vollstaendiges Ergebnis: Start-HackCheck.bat als Administrator ausfuehren.' -ForegroundColor Yellow
    Write-Host ''
    Add-Finding -Kategorie 'Allgemein' -Schwere 'Info' -Titel 'Scan ohne Administratorrechte ausgefuehrt' `
        -Detail 'Einige Pruefungen (WMI-Subscriptions, Security-Ereignisprotokoll, Pfade fremder Prozesse) waren nur eingeschraenkt moeglich.' `
        -ManuellePruefung 'Scan erneut mit Administratorrechten ausfuehren (Start-HackCheck.bat).'
}

# Module laden
$modulOrdner = Join-Path $script:BasisOrdner 'Modules'
if (-not (Test-Path $modulOrdner)) {
    Write-Host "  [X] Modulordner nicht gefunden: $modulOrdner" -ForegroundColor Red
    exit 1
}
$modulDateien = @(Get-ChildItem -LiteralPath $modulOrdner -Filter '*.ps1' -ErrorAction Stop | Sort-Object Name)
foreach ($modulDatei in $modulDateien) { . $modulDatei.FullName }

$module = @(
    @{ Name = 'Persistenz / Autostart';      Funktion = 'Invoke-CheckPersistenz' }
    @{ Name = 'Persistenz (Erweitert)';      Funktion = 'Invoke-CheckPersistenzErweitert' }
    @{ Name = 'Laufende Prozesse';           Funktion = 'Invoke-CheckProzesse' }
    @{ Name = 'Netzwerk';                    Funktion = 'Invoke-CheckNetzwerk' }
    @{ Name = 'Fernzugriff & Lateral Movement'; Funktion = 'Invoke-CheckFernzugriff' }
    @{ Name = 'Browser-Hijacking';           Funktion = 'Invoke-CheckBrowser' }
    @{ Name = 'Benutzerkonten';              Funktion = 'Invoke-CheckKonten' }
    @{ Name = 'Anmeldedaten';                Funktion = 'Invoke-CheckAnmeldedaten' }
    @{ Name = 'Sicherheitskonfiguration';    Funktion = 'Invoke-CheckSicherheitskonfig' }
    @{ Name = 'Ereignisprotokolle';          Funktion = 'Invoke-CheckEreignisse' }
    @{ Name = 'Ausfuehrungsspuren';          Funktion = 'Invoke-CheckAusfuehrungsspuren' }
    @{ Name = 'Dateisystem';                 Funktion = 'Invoke-CheckDateisystem' }
    @{ Name = 'Treiber & Systemintegritaet'; Funktion = 'Invoke-CheckSystemintegritaet' }
    @{ Name = 'Office & Outlook';            Funktion = 'Invoke-CheckOfficeOutlook' }
    @{ Name = 'Installierte Software';       Funktion = 'Invoke-CheckSoftware' }
    @{ Name = 'Signatur-Scan';               Funktion = 'Invoke-CheckSignaturscan' }
    @{ Name = 'Externe Werkzeuge (Autoruns, PersistenceSniper, Loki)'; Funktion = 'Invoke-CheckExterneTools' }
)

if ($EreignisDateien) { $module = @($module | Where-Object Funktion -eq 'Invoke-CheckEreignisse') }

$modulNr = 0
foreach ($m in $module) {
    $modulNr++
    $vorher = $script:Findings.Count
    $t0 = Get-Date
    $prozent = [int][Math]::Floor(($modulNr - 1) * 100 / $module.Count)
    $laufzeit = [int]((Get-Date) - $script:Start).TotalSeconds
    $script:StatusText = "HackCheck [{0}/{1}] {2} % - {3}" -f $modulNr, $module.Count, $prozent, $m.Name
    Set-HCStatus
    Write-Host ("  [{0,2}/{1}] {2,3} %  Pruefe: {3} ...   (Laufzeit {4}:{5:D2} min)" -f $modulNr, $module.Count, $prozent, $m.Name, [int][Math]::Floor($laufzeit / 60), ($laufzeit % 60)) -ForegroundColor White
    $status = 'Durchlaufen'
    $letzterFehler = if ($Error.Count) { $Error[0] } else { $null }
    $abdeckungVorher = $script:Abdeckung.Count
    try {
        & $m.Funktion
    } catch {
        $status = "Fehler: $($_.Exception.Message)"
        Add-Coverage $m.Name 'Fehler' $_.Exception.Message
        Add-Finding -Kategorie $m.Name -Schwere 'Info' -BefundTyp 'Untersuchungsluecke' -Titel "Modul '$($m.Name)' teilweise fehlgeschlagen" -Detail $_.Exception.Message
    }
    # Auch unterdrueckte PowerShell-Fehler der Bestandsmodule sichtbar machen.
    $neueFehler = @(foreach ($fehler in $Error) {
        if ([object]::ReferenceEquals($fehler,$letzterFehler)) { break }
        if ($fehler.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' -and $fehler.CategoryInfo.Category -ne 'ObjectNotFound') { $fehler }
    })
    if ($neueFehler.Count -and $m.Funktion -ne 'Invoke-CheckEreignisse') {
        Add-Coverage $m.Name 'Begrenzt' ("Mindestens {0} PowerShell-Fehler (einschliesslich intern behandelter Fehler). Beispiel: {1}" -f $neueFehler.Count,$neueFehler[0].Exception.Message)
    }
    $neueLuecken = @($script:Abdeckung | Select-Object -Skip $abdeckungVorher | Where-Object { $_.Status -in @('Fehler','Begrenzt','Uebersprungen') })
    if ($status -eq 'Durchlaufen' -and $neueLuecken.Count) { $status = 'Eingeschraenkt (siehe Abdeckung)' }
    $script:ModulStatus.Add([pscustomobject]@{
        Modul   = $m.Name
        Status  = $status
        Dauer   = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
        Befunde = ($script:Findings.Count - $vorher)
    })
}

# Erfassungsdateien abschliessen, danach Berichte und Integritaetsmanifest schreiben.
Export-EventEvidence
if ($EreignisDateien) {
    foreach ($eingabe in $eingaben) {
        $nachher = (Get-FileHash -LiteralPath $eingabe.Pfad -Algorithm SHA256 -ErrorAction Stop).Hash
        $eingabe | Add-Member -NotePropertyName SHA256Nachher -NotePropertyValue $nachher
        if ($nachher -ne $eingabe.SHA256Vorher) { Add-Coverage $eingabe.Pfad 'Fehler' 'EVTX-Eingabe hat sich waehrend der Analyse geaendert; Befunde nicht reproduzierbar.' }
    }
    Write-JsonArtifact (Join-Path $script:FallOrdner 'Eingaben.json') $eingaben
}
$script:StatusText = "HackCheck [{0}/{0}] 100 % - Bericht wird erstellt" -f $module.Count
Set-HCStatus
Write-Host ("  [{0}/{0}] 100 %  Alle Pruefungen beendet - Bericht und Beweismanifest werden erstellt ..." -f $module.Count) -ForegroundColor Green
Complete-ForensicArtifacts
$ergebnis = New-Berichte -Zielordner $script:FallOrdner
$r = $ergebnis.Risiko
$rFarbe = switch ($r.Stufe) { 'Hoch' { 'Red' } 'Erhoeht' { 'DarkYellow' } 'Maessig' { 'Yellow' } default { 'Green' } }
Write-Host ''
Write-Host ("   Wahrscheinlichkeit Schadsoftware/Angriff: {0} ({1}) - {2} Punkte, Aussagekraft {3}" -f $r.Stufe, $r.Wahrscheinlichkeit, $r.Punkte, $r.Aussagekraft) -ForegroundColor $rFarbe
foreach ($h in $r.Hinweise) { Write-Host "     ! $h" -ForegroundColor Yellow }
if ($r.Gruende.Count) {
    Write-Host '   Woran erkennbar (staerkste Hinweise):' -ForegroundColor White
    foreach ($g in @($r.Gruende | Select-Object -First 5)) { Write-Host ("     - [{0}] {1}: {2}" -f $g.Schwere, $g.Titel, $g.Grund) }
}
if ($script:Transkript) { try { Stop-Transcript | Out-Null } catch { } ; $script:Transkript = $false }
Write-EvidenceManifest $script:FallOrdner
Write-Host ('   Manifest SHA256 (separat verwahren): ' + (Get-FileHash -LiteralPath (Join-Path $script:FallOrdner 'Manifest.json') -Algorithm SHA256 -ErrorAction Stop).Hash) -ForegroundColor Cyan

Write-Host ''
Write-Host '  ==============================================' -ForegroundColor Cyan
Write-Host ("   Gesamtbewertung: {0}" -f $ergebnis.Bewertung.Stufe) -ForegroundColor Yellow
Write-Host ("   Befunde: Kritisch={0}  Hoch={1}  Mittel={2}  Niedrig={3}  Info={4}" -f `
    $ergebnis.Counts['Kritisch'], $ergebnis.Counts['Hoch'], $ergebnis.Counts['Mittel'], $ergebnis.Counts['Niedrig'], $ergebnis.Counts['Info']) -ForegroundColor White
Write-Host ("   HTML-Bericht: {0}" -f $ergebnis.Html) -ForegroundColor Green
Write-Host ("   JSON-Rohdaten: {0}" -f $ergebnis.Json) -ForegroundColor Green
Write-Host '  ==============================================' -ForegroundColor Cyan
Write-Host ''

$script:StatusText = "HackCheck fertig - Wahrscheinlichkeit: $($ergebnis.Risiko.Stufe)"
Set-HCStatus
if (-not $KeinAutoOpen) { Start-HCBerichtServer -Berichtsordner $script:FallOrdner -Werkzeugordner $script:BasisOrdner }
