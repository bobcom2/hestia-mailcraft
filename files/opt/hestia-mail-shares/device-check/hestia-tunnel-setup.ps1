# HestiaCP: the always-on tunnel to the domain controller (WireGuard), set up once on a PC by an
# administrator, with the one-time code from v-manage-tunnel add (BezearOps: Directory, Tunnel).
# Run it as a file (powershell -File), not piped into iex: it keeps a copy of itself for the daily task.
#
# What it does, as an administrator of this PC:
#  1. installs WireGuard from download.wireguard.com if it is not there (the installer is checked to
#     be signed by WireGuard LLC before it runs);
#  2. makes this PC's own key (the private half never leaves this PC) and sends the public half,
#     with the code, to __SERVER__; the answer is the tunnel's configuration;
#  3. keeps the configuration in %ProgramData%\HestiaTunnel (readable by SYSTEM and administrators
#     only) and starts the tunnel as a Windows service that starts with Windows, before anyone
#     signs in;
#  4. adds a task (Task Scheduler, "Hestia tunnel", as SYSTEM) that fetches the configuration again
#     every day, so the pre-shared key changes every 7 days.
# Only the domain controller is reached through the tunnel; everything else goes as before.
# To take it away: run it with -Remove (or delete the service "WireGuardTunnel$wg-dc", the task and
# the folder), and remove the PC under Directory, Tunnel.
param([string]$Code = '__CODE__', [switch]$Refresh, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$Server = '__SERVER__'
$Name = 'wg-dc'
$Dir = Join-Path $env:ProgramData 'HestiaTunnel'
$Conf = Join-Path $Dir "$Name.conf"
$State = Join-Path $Dir 'state.json'
$Copy = Join-Path $Dir 'hestia-tunnel-setup.ps1'
$Task = 'Hestia tunnel'
$WG = Join-Path $env:ProgramFiles 'WireGuard'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-Admin {
	$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
	return $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log([string]$text) {
	try { Write-EventLog -LogName Application -Source 'HestiaTunnel' -EventId 1 -Message $text } catch { }
	if (-not $Refresh) { Write-Host $text }
}

function Set-Private([string]$path) {
	# SYSTEM and administrators only, nothing inherited
	$acl = New-Object Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
		$who = New-Object Security.Principal.SecurityIdentifier $sid
		$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
	}
	Set-Acl -Path $path -AclObject $acl
}

function Install-WireGuard {
	if (Test-Path (Join-Path $WG 'wireguard.exe')) { return }
	Write-Log 'Installing WireGuard...'
	$exe = Join-Path $env:TEMP ('wireguard-installer-' + [guid]::NewGuid() + '.exe')
	Invoke-WebRequest -UseBasicParsing -Uri 'https://download.wireguard.com/windows-client/wireguard-installer.exe' -OutFile $exe
	$sig = Get-AuthenticodeSignature $exe
	if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O="?WireGuard LLC') {
		Remove-Item $exe -Force
		throw 'The WireGuard installer is not signed by WireGuard LLC: not run.'
	}
	Start-Process -FilePath $exe -Wait
	Remove-Item $exe -Force -ErrorAction SilentlyContinue
	# the installer opens WireGuard's window; the tunnel does not need it
	Get-Process wireguard -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -ne 0 } | Stop-Process -Force -ErrorAction SilentlyContinue
	if (-not (Test-Path (Join-Path $WG 'wireguard.exe'))) { throw 'WireGuard did not install.' }
}

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/tunnel/" -ContentType 'application/json' -Body ($body | ConvertTo-Json -Compress)
	} catch {
		$text = $_.ErrorDetails.Message
		try { $text = ($text | ConvertFrom-Json).error } catch { }
		throw ('The server said: ' + ($(if ($text) { $text } else { $_.Exception.Message })))
	}
}

function Set-Tunnel([string]$conf, [string]$private) {
	$text = $conf.Replace('__PRIVATE_KEY__', $private)
	$old = if (Test-Path $Conf) { Get-Content -Raw $Conf } else { '' }
	if ($old -eq $text) { return $false }
	[IO.File]::WriteAllText($Conf, $text, (New-Object Text.UTF8Encoding $false))
	& (Join-Path $WG 'wireguard.exe') /uninstalltunnelservice $Name 2>$null | Out-Null
	Start-Sleep -Seconds 2
	& (Join-Path $WG 'wireguard.exe') /installtunnelservice $Conf | Out-Null
	return $true
}

function Get-Private {
	foreach ($line in (Get-Content $Conf)) {
		if ($line -match '^\s*PrivateKey\s*=\s*(\S+)\s*$') { return $Matches[1] }
	}
	throw 'This PC has lost its tunnel key: set it up again with a new code.'
}

if (-not (Test-Admin)) { throw 'Run this as an administrator of this PC.' }
if (-not $PSCommandPath) { throw 'Save this script and run it with powershell -File, not through iex.' }
try { New-EventLog -LogName Application -Source 'HestiaTunnel' -ErrorAction Stop } catch { }

if ($Remove) {
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	if (Test-Path (Join-Path $WG 'wireguard.exe')) { & (Join-Path $WG 'wireguard.exe') /uninstalltunnelservice $Name 2>$null | Out-Null }
	Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
	Write-Host 'The tunnel is taken away from this PC. Remove it under Directory, Tunnel too.'
	exit 0
}

if ($Refresh) {
	$s = Get-Content -Raw $State | ConvertFrom-Json
	$r = Send @{ action = 'conf'; device = $s.device; secret = $s.secret }
	if (Set-Tunnel $r.CONF (Get-Private)) { Write-Log 'The tunnel to the domain controller took a new configuration.' }
	exit 0
}

if ($Code -eq '' -or $Code -eq ('__' + 'CODE__')) { $Code = Read-Host 'Setup code (from Directory, Tunnel)' }
Install-WireGuard
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Set-Private $Dir
$wgexe = Join-Path $WG 'wg.exe'
$private = (& $wgexe genkey).Trim()
$public = ($private | & $wgexe pubkey).Trim()
$r = Send @{ action = 'setup'; code = $Code.Trim(); public_key = $public }
@{ device = $r.DEVICE; secret = $r.SECRET; name = $r.NAME; server = $Server } | ConvertTo-Json | Set-Content -Path $State -Encoding UTF8
Set-Tunnel $r.CONF $private | Out-Null
$private = $null

# the daily fetch, as SYSTEM, from a copy only administrators can change
Copy-Item -Force $PSCommandPath $Copy
$run = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Copy`" -Refresh"
$at = @((New-ScheduledTaskTrigger -Daily -At ('{0:00}:{1:00}' -f (Get-Random -Minimum 7 -Maximum 19), (Get-Random -Maximum 60))),
	(New-ScheduledTaskTrigger -AtStartup))
$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $Task -Action $run -Trigger $at -Settings $how -Principal $who -Description "Fetches the tunnel's configuration from $Server (a new key every 7 days)." -Force | Out-Null

Start-Sleep -Seconds 3
$svc = Get-Service "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue
Write-Host ("Tunnel for {0}: {1}." -f $r.NAME, $(if ($svc -and $svc.Status -eq 'Running') { 'up' } else { 'installed, not up yet' }))
