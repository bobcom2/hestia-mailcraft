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
#
# As a module of the agent on a PC of the organization (-Agent, run by the agent as Windows itself,
# after it checked the server's signature on this file) no code is needed: the agent's own proof
# gives this PC its place in the tunnel, and the daily fetch goes the same way. WireGuard is then
# installed without a window, from the package for this kind of PC on download.wireguard.com,
# checked to be signed by WireGuard LLC. A tunnel that was set up by hand before is kept as it is.
param([string]$Code = '__CODE__', [switch]$Refresh, [switch]$Remove, [switch]$Agent)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Version = '3'
$AgentState = Join-Path (Join-Path $env:ProgramFiles 'Hestia Agent') 'state.json'
$Name = 'wg-dc'
$Dir = Join-Path $env:ProgramData 'HestiaTunnel'
$Conf = Join-Path $Dir "$Name.conf"
$State = Join-Path $Dir 'state.json'
$Copy = Join-Path $Dir 'hestia-tunnel-setup.ps1'
$Task = 'Hestia tunnel'
$WG = Join-Path $env:ProgramFiles 'WireGuard'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# as the agent's module, what went wrong is the last thing said: the agent tells the server that line
trap {
	if (-not $Agent) { break }
	Write-Output ("It stopped at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, "$($_.Exception.Message)".Trim())
	exit 1
}

function Test-Admin {
	$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
	return $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log([string]$text) {
	try { Write-EventLog -LogName Application -Source 'HestiaTunnel' -EventId 1 -Message $text } catch { }
	if (-not $Refresh -and -not $Agent) { Write-Host $text }
}

# WireGuard's own program, run to its end: what it answered. (Not called with & and 2>$null: Windows
# PowerShell takes anything such a program writes as an error for a failure, and stops the script.)
function Invoke-WireGuard([string]$arguments) {
	$p = Start-Process -FilePath (Join-Path $WG 'wireguard.exe') -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
	return [int]$p.ExitCode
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

# the same without a window, for the agent: the package itself, which the installer above would pick
function Install-WireGuardQuietly {
	if (Test-Path (Join-Path $WG 'wireguard.exe')) { return }
	Write-Log 'Installing WireGuard...'
	$kind = "$env:PROCESSOR_ARCHITEW6432"
	if (-not $kind) { $kind = "$env:PROCESSOR_ARCHITECTURE" }
	$kind = $(if ($kind -eq 'ARM64') { 'arm64' } elseif ($kind -eq 'x86') { 'x86' } else { 'amd64' })
	$from = 'https://download.wireguard.com/windows-client/'
	$list = "$((Invoke-WebRequest -UseBasicParsing -Uri $from).Content)"
	$found = @([regex]::Matches($list, "wireguard-$kind-(\d+(\.\d+){1,3})\.msi") | ForEach-Object { $_.Groups[1].Value } | Sort-Object { [version]$_ } -Unique)
	if (-not $found.Count) { throw 'The list of WireGuard packages could not be read.' }
	$msi = Join-Path $env:TEMP ('wireguard-' + [guid]::NewGuid() + '.msi')
	Invoke-WebRequest -UseBasicParsing -Uri ($from + "wireguard-$kind-$($found[-1]).msi") -OutFile $msi
	$sig = Get-AuthenticodeSignature $msi
	if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O="?WireGuard LLC') {
		Remove-Item $msi -Force
		throw 'The WireGuard package is not signed by WireGuard LLC: not installed.'
	}
	$p = Start-Process -FilePath (Join-Path $env:windir 'System32\msiexec.exe') -ArgumentList "/i `"$msi`" DO_NOT_LAUNCH=1 /qn /norestart" -Wait -PassThru
	Remove-Item $msi -Force -ErrorAction SilentlyContinue
	if (-not (Test-Path (Join-Path $WG 'wireguard.exe'))) { throw "WireGuard did not install (Windows Installer said $($p.ExitCode))." }
}

function Post([string]$to, [hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/$to/" -ContentType 'application/json' -Body ($body | ConvertTo-Json -Compress)
	} catch {
		$text = $_.ErrorDetails.Message
		try { $text = ($text | ConvertFrom-Json).error } catch { }
		throw ('The server said: ' + ($(if ($text) { $text } else { $_.Exception.Message })))
	}
}

function Send([hashtable]$body) { return Post 'tunnel' $body }

# as the agent's module: the agent's proof, at the address the agent itself calls
function Send-AsAgent([string]$what, [hashtable]$more) {
	$me = $null
	try { $me = Get-Content -LiteralPath $AgentState -Raw | ConvertFrom-Json } catch { }
	if (-not $me -or -not "$($me.id)" -or -not "$($me.secret)") { throw 'The agent is not set up on this PC.' }
	return Post 'device-check' (@{ action = "agent-tunnel-$what"; id = "$($me.id)"; secret = "$($me.secret)" } + $more)
}

# this PC's own key pair: the private half stays here
function New-Keys {
	$wgexe = Join-Path $WG 'wg.exe'
	$private = (& $wgexe genkey).Trim()
	return @($private, ($private | & $wgexe pubkey).Trim())
}

function Set-DailyTask {
	# the daily fetch, as SYSTEM, from a copy only administrators can change
	if ($PSCommandPath -ne $Copy) { Copy-Item -Force $PSCommandPath $Copy }
	$run = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Copy`" -Refresh" + $(if ($Agent) { ' -Agent' } else { '' }))
	$at = @((New-ScheduledTaskTrigger -Daily -At ('{0:00}:{1:00}' -f (Get-Random -Minimum 7 -Maximum 19), (Get-Random -Maximum 60))),
		(New-ScheduledTaskTrigger -AtStartup))
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskName $Task -Action $run -Trigger $at -Settings $how -Principal $who -Description "Fetches the tunnel's configuration from $Server (a new key every 7 days)." -Force | Out-Null
}

# (the configuration as the server gave it; not named $conf, which is $Conf, the file's path, to PowerShell)
function Set-Tunnel([string]$given, [string]$private) {
	$text = $given.Replace('__PRIVATE_KEY__', $private)
	$old = if (Test-Path $Conf) { Get-Content -Raw $Conf } else { '' }
	# (the same configuration is left alone only where its service is there: a setup that stopped
	# half way has the file and no tunnel)
	if ($old -eq $text -and (Get-Service "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue)) { return $false }
	[IO.File]::WriteAllText($Conf, $text, (New-Object Text.UTF8Encoding $false))
	if (Get-Service "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue) {
		Invoke-WireGuard "/uninstalltunnelservice $Name" | Out-Null
		Start-Sleep -Seconds 2
	}
	$said = Invoke-WireGuard "/installtunnelservice `"$Conf`""
	if ($said -ne 0) { throw "WireGuard did not take the tunnel (it answered $said)." }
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
	if (Test-Path (Join-Path $WG 'wireguard.exe')) { Invoke-WireGuard "/uninstalltunnelservice $Name" | Out-Null }
	Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue
	Write-Output $(if ($Agent) { 'The tunnel is taken away from this PC.' } else { 'The tunnel is taken away from this PC. Remove it under Directory, Tunnel too.' })
	exit 0
}

if ($Refresh) {
	$s = Get-Content -Raw $State | ConvertFrom-Json
	$anew = $false
	try {
		$r = $(if ($Agent) { Send-AsAgent 'conf' @{ proof = "$($s.secret)" } } else { Send @{ action = 'conf'; device = $s.device; secret = $s.secret } })
	} catch {
		# as the agent's module, a PC whose place was taken away while its tunnel stayed switched on
		# sets its end up anew (the server gives a place only while the module is on for this PC)
		if (-not $Agent -or "$($_.Exception.Message)" -notmatch 'no place in the tunnel') { throw }
		$anew = $true
	}
	if (-not $anew) {
		if (Set-Tunnel $r.CONF (Get-Private)) { Write-Log 'The tunnel to the domain controller took a new configuration.' }
		exit 0
	}
	Write-Log "This PC's place in the tunnel was taken away: setting its end up anew."
}

# as the agent's module, a tunnel this PC has already (set up by hand, or by an earlier version) stays
$known = $false
if ($Agent -and -not $Refresh) {
	try { $known = [bool]"$((Get-Content -Raw $State | ConvertFrom-Json).secret)" -and (Test-Path $Conf) -and [bool](Get-Service "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue) } catch { }
}
if ($known) {
	Set-DailyTask
	Write-Output 'The tunnel this PC had is kept; the agent looks after it from now on.'
	exit 0
}

if (-not $Agent -and ($Code -eq '' -or $Code -eq ('__' + 'CODE__'))) { $Code = Read-Host 'Setup code (from Directory, Tunnel)' }
if ($Agent) { Install-WireGuardQuietly } else { Install-WireGuard }
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Set-Private $Dir
$pair = New-Keys
$r = $(if ($Agent) { Send-AsAgent 'setup' @{ public_key = $pair[1] } } else { Send @{ action = 'setup'; code = $Code.Trim(); public_key = $pair[1] } })
@{ device = $r.DEVICE; secret = $r.SECRET; name = $r.NAME; server = $Server } | ConvertTo-Json | Set-Content -Path $State -Encoding UTF8
Set-Tunnel $r.CONF $pair[0] | Out-Null
$pair = $null
if (-not $Refresh) { Set-DailyTask }

Start-Sleep -Seconds 3
$svc = Get-Service "WireGuardTunnel`$$Name" -ErrorAction SilentlyContinue
Write-Output ("Tunnel for {0}: {1}." -f $r.NAME, $(if ($svc -and $svc.Status -eq 'Running') { 'up' } else { 'installed, not up yet' }))
