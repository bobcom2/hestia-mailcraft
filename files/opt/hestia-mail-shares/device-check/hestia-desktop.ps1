# HestiaCP: remote desktop to a Windows PC that belongs to the organization. Set up once by an
# administrator of the PC, with the one-time command from the security dashboard (Devices, the PC,
# Remote desktop).
#
# What setting it up does:
#  1. keeps a copy of this script in %ProgramFiles%\Hestia Remote Desktop, which only administrators and
#     Windows itself can open;
#  2. turns Windows' own Remote Desktop on if it is off, asking for the sign-in before the desktop
#     (NLA). It does not open Windows' firewall for it: only this script, on the PC itself, needs it;
#  3. builds the small program that shares the screen (hestia-screen.cs, whose beginning says what it
#     does) with the compiler that comes with Windows, in %ProgramFiles%\Hestia Screen Sharing;
#  4. adds a task (Task Scheduler, "Hestia remote desktop", as Windows' system account) that runs from
#     the moment the PC starts.
# What the task does: it keeps one connection open to __SERVER__. When an administrator opens a session
# in the dashboard, it does one of two things:
#  - Remote Desktop: it joins the session to this PC's own Remote Desktop port (on 127.0.0.1, never
#    another computer or port). Windows asks for a user name and password of this PC, as always, and
#    locks its own screen while someone is connected.
#  - Share the screen: it starts the program above, which asks for a user name and password of this PC
#    too and has Windows check them. Then the administrator and the person at the PC use the same screen,
#    under a bar that says who is connected and has a button that ends it.
# It takes no other order: it never runs commands it is sent, and never updates itself (where the Hestia
# agent is set up, that puts a newer version of this script in place, after checking the server's
# signature on it: -Agent, and -SetupCode the first time). Without a session
# nothing looks at the screen.
# To take it away: run the copy with -Remove as an administrator, or let the PC go in the dashboard.
param([switch]$Run, [switch]$Remove, [switch]$Agent, [string]$SetupCode)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Code = '__CODE__'
if ($SetupCode) { $Code = $SetupCode }
$Version = '5'
$Dir = Join-Path $env:ProgramFiles 'Hestia Remote Desktop'
$Copy = Join-Path $Dir 'hestia-desktop.ps1'
$State = Join-Path $Dir 'state.json'
$Log = Join-Path $Dir 'log.txt'
$ShareDir = Join-Path $env:ProgramFiles 'Hestia Screen Sharing'
$Screen = Join-Path $ShareDir 'hestia-screen.exe'
$Task = 'Hestia remote desktop'
$Terminal = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$GONE = 9
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Test-Admin {
	$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
	return $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log([string]$text) {
	try {
		$old = @(if (Test-Path -LiteralPath $Log) { Get-Content -LiteralPath $Log -Tail 300 })
		[IO.File]::WriteAllLines($Log, [string[]]($old + "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $text"))
	} catch { }
}

function Set-Private([string]$path, [switch]$Readable) {
	# Windows itself and administrators only, nothing inherited (and with -Readable, everyone else may read)
	$acl = New-Object Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
		$who = New-Object Security.Principal.SecurityIdentifier $sid
		$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
	}
	if ($Readable) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')) }
	Set-Acl -LiteralPath $path -AclObject $acl
}

function Get-Serial {
	$junk = '^(|0+|Default string|To be filled by O\.E\.M\.|System Serial Number|None)$'
	$s = "$((Get-CimInstance Win32_BIOS).SerialNumber)".Trim()
	if ($s -match $junk) { $s = "$((Get-CimInstance Win32_BaseBoard).SerialNumber)".Trim() }
	return $(if ($s -match $junk) { '' } else { $s })
}

function Get-Value([string]$path, [string]$name) {
	try { return (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}

# ---- this PC's Remote Desktop
function Get-Port {
	$p = Get-Value "$Terminal\WinStations\RDP-Tcp" 'PortNumber'
	return $(if ($p) { [int]$p } else { 3389 })
}

# whether it can be connected to, and if not, why: '' (yes), edition, policy, off or silent
function Get-Why {
	# the Home editions of Windows
	if ((Get-CimInstance Win32_OperatingSystem).OperatingSystemSKU -in 98, 99, 100, 101) { return 'edition' }
	if ((Get-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDenyTSConnections') -eq 1) { return 'policy' }
	if ((Get-Value $Terminal 'fDenyTSConnections') -ne 0) { return 'off' }
	$port = Get-Port
	if (-not @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq $port }).Count) { return 'silent' }
	return ''
}

# ---- the program that shares the screen
function Stop-Screen {
	Get-Process -Name 'hestia-screen' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Screen } | Stop-Process -Force -ErrorAction SilentlyContinue
}

# Built here from its source, by the compiler of .NET Framework, which every Windows 10 and 11 has
function Build-Screen {
	$csc = @('FrameworkArm64', 'Framework64', 'Framework' | ForEach-Object { Join-Path $env:windir "Microsoft.NET\$_\v4.0.30319\csc.exe" } | Where-Object { Test-Path -LiteralPath $_ })[0]
	if (-not $csc) { throw 'this Windows has no compiler (.NET Framework 4)' }
	$source = Join-Path $Dir 'hestia-screen.cs'
	# (from the agent: the source it checked, which lies beside this script)
	if ($Agent) { Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $PSCommandPath) 'hestia-screen.cs') -Destination $source -Force } else { Invoke-WebRequest -UseBasicParsing -Uri "$Server/device-check/?script=desktop-screen" -OutFile $source }
	Stop-Screen
	New-Item -ItemType Directory -Force -Path $ShareDir | Out-Null
	Set-Private $ShareDir -Readable
	Remove-Item -LiteralPath $Screen -Force -ErrorAction SilentlyContinue
	$said = & $csc /nologo /noconfig /target:winexe /optimize+ /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Numerics.dll /r:System.Windows.Forms.dll "/out:$Screen" $source
	if ($LASTEXITCODE -ne 0) { throw "$(@($said)[0])" }
	if (-not (Test-Path -LiteralPath $Screen)) { throw 'it is gone again right after it was made (an antivirus?)' }
}

# whether the screen can be shared: yes or no
function Get-Share { return $(if (Test-Path -LiteralPath $Screen) { 'yes' } else { 'no' }) }

# ---- setting it up (an administrator, once), and taking it away
function Remove-All {
	try {
		# turned on by this script, so turned off with it
		if ((Get-Content -LiteralPath $State -Raw | ConvertFrom-Json).turned_on) { Set-ItemProperty -LiteralPath $Terminal -Name 'fDenyTSConnections' -Value 1 }
	} catch { }
	Stop-Screen
	if ((Split-Path -Leaf $ShareDir) -eq 'Hestia Screen Sharing') { Remove-Item -LiteralPath $ShareDir -Recurse -Force -ErrorAction SilentlyContinue }
	if ((Split-Path -Leaf $Dir) -eq 'Hestia Remote Desktop') { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
}

function Install-Task {
	$do = New-ScheduledTaskAction -Execute (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Run"
	# from the start of the PC, and looked after every ten minutes: one that still runs is left alone
	$start = New-ScheduledTaskTrigger -AtStartup
	$again = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskName $Task -Action $do -Trigger $start, $again -Settings $how -Principal $who -Description "Lets administrators reach this computer's Remote Desktop through $Server." -Force | Out-Null
}

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/device-check/" -ContentType 'application/json; charset=utf-8' -TimeoutSec 60 -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Compress)))
	} catch {
		$text = "$($_.ErrorDetails.Message)"
		try { $text = ($text | ConvertFrom-Json).error } catch { }
		throw ('The server said: ' + $(if ($text) { $text } else { $_.Exception.Message }))
	}
}

function Install-All {
	if (-not (Test-Admin)) { throw 'Open PowerShell as an administrator and run the command there.' }
	# the agent bringing a newer version: this PC has signed up already, and stays who it is
	$known = $false
	if ($Agent -and -not $SetupCode) {
		try { $known = [bool]"$((Get-Content -LiteralPath $State -Raw | ConvertFrom-Json).secret)" } catch { }
		if (-not $known) { throw 'This PC has not signed up for remote desktop yet: the agent needs a code for it.' }
	} elseif ($Code -notmatch '^[A-Z0-9]{12}$') { throw 'Get the command in the security dashboard: Devices, this PC, Remote desktop.' }
	$why = Get-Why
	if ($why -eq 'edition') { Write-Host 'This PC has Windows Home, which has no Remote Desktop. Its screen can be shared.' }
	if ($why -eq 'policy') { Write-Host 'A policy on this PC keeps Remote Desktop off. Its screen can be shared.' }
	Write-Host "This PC will be reachable from $Server, with a user name and password of this PC." -ForegroundColor Cyan
	# one that is there already gives way
	Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
	$before = $false
	try { $before = [bool](Get-Content -LiteralPath $State -Raw | ConvertFrom-Json).turned_on } catch { }
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	Set-Private $Dir
	if ($Agent) { Copy-Item -LiteralPath $PSCommandPath -Destination $Copy -Force } else { Invoke-WebRequest -UseBasicParsing -Uri "$Server/device-check/?script=desktop" -OutFile $Copy }
	$r = @{ NAME = 'This PC' }
	if (-not $known) {
		$r = Send @{ action = 'desktop-setup'; code = $Code; kind = 'windows'; serial = (Get-Serial) }
		[IO.File]::WriteAllText($State, (@{ id = $r.ID; secret = $r.SECRET; turned_on = ($before -or $why -eq 'off') } | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
	}
	if ($why -eq 'off' -and -not $known) {
		Set-ItemProperty -LiteralPath "$Terminal\WinStations\RDP-Tcp" -Name 'UserAuthentication' -Value 1
		Set-ItemProperty -LiteralPath $Terminal -Name 'fDenyTSConnections' -Value 0
		Write-Host 'Remote Desktop was off: it is on now. Windows'' firewall is left as it was, so it does not open to the network.'
	}
	try { Build-Screen } catch { Write-Host "The program that shares the screen could not be built: $($_.Exception.Message). Remote Desktop works without it." -ForegroundColor Yellow }
	Remove-Item -LiteralPath $Log -Force -ErrorAction SilentlyContinue
	Install-Task
	Start-ScheduledTask -TaskName $Task
	Write-Host 'Connecting...'
	for ($i = 0; $i -lt 30; $i++) {
		Start-Sleep -Seconds 1
		if ((Test-Path -LiteralPath $Log) -and (Get-Content -LiteralPath $Log -Raw) -match 'connected') {
			Write-Host "Done: $($r.NAME) is connected. Open it in the dashboard." -ForegroundColor Green
			return
		}
	}
	Write-Host "It is set up, but has not connected yet. It keeps trying. What it says is in $Log" -ForegroundColor Yellow
}

# ---- the task
function Open-Socket([string]$path) {
	$ws = New-Object Net.WebSockets.ClientWebSocket
	$ws.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(30)
	$stop = New-Object Threading.CancellationTokenSource 30000
	$ws.ConnectAsync([Uri](($Server -replace '^http', 'ws') + "/mdm/remote/$path"), $stop.Token).GetAwaiter().GetResult() | Out-Null
	return $ws
}

function Send-Text($ws, [hashtable]$body) {
	$b = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Compress))
	$stop = New-Object Threading.CancellationTokenSource 30000
	$ws.SendAsync([ArraySegment[byte]]::new($b), 'Text', $true, $stop.Token).GetAwaiter().GetResult() | Out-Null
}

# one session: bytes between the server and this PC's own Remote Desktop, until either side ends it.
# It runs beside the main connection, in a runspace of its own.
$Join = {
	param([Uri]$uri, [string]$word, [int]$port)
	$none = [Threading.CancellationToken]::None
	$ws = New-Object Net.WebSockets.ClientWebSocket
	$tcp = New-Object Net.Sockets.TcpClient
	try {
		$ws.Options.KeepAliveInterval = [TimeSpan]::FromSeconds(30)
		$ws.Options.SetBuffer(65536, 65536)
		if (-not $ws.ConnectAsync($uri, $none).Wait(20000)) { return }
		$tcp.NoDelay = $true
		$hello = @{ pipe = $word }
		try { if (-not $tcp.ConnectAsync([Net.IPAddress]::Loopback, $port).Wait(5000)) { throw 'no answer' } } catch { $hello.failed = 'yes' }
		$b = [Text.Encoding]::UTF8.GetBytes(($hello | ConvertTo-Json -Compress))
		if (-not $ws.SendAsync([ArraySegment[byte]]::new($b), 'Text', $true, $none).Wait(20000) -or $hello.failed) { return }
		$net = $tcp.GetStream()
		$in = New-Object byte[] 65536
		$out = New-Object byte[] 65536
		$inAll = [ArraySegment[byte]]::new($in)
		# two ways at once, each either taking bytes or handing them on
		$down = $ws.ReceiveAsync($inAll, $none); $downGives = $false
		$up = $net.ReadAsync($out, 0, $out.Length); $upGives = $false
		while ($true) {
			[void][Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($down, $up))
			if ($down.IsCompleted) {
				if ($downGives) {
					$down.Wait()
					$down = $ws.ReceiveAsync($inAll, $none); $downGives = $false
				} else {
					$r = $down.Result
					if ($r.MessageType -eq 'Close') { break }
					if ($r.Count -and $r.MessageType -eq 'Binary') { $down = $net.WriteAsync($in, 0, $r.Count); $downGives = $true }
					else { $down = $ws.ReceiveAsync($inAll, $none) }
				}
			}
			if ($up.IsCompleted) {
				if ($upGives) {
					$up.Wait()
					$up = $net.ReadAsync($out, 0, $out.Length); $upGives = $false
				} else {
					$n = $up.Result
					if ($n -le 0) { break }
					$up = $ws.SendAsync([ArraySegment[byte]]::new($out, 0, $n), 'Binary', $true, $none); $upGives = $true
				}
			}
		}
	} catch { } finally {
		try { [void]$ws.CloseOutputAsync('NormalClosure', '', $none).Wait(2000) } catch { }
		$ws.Dispose()
		$tcp.Close()
	}
}

# one session that shares the screen: a program of its own, which opens its way to the server itself. What
# it is to do comes on its standard input, so that the word for it is on no command line.
function Start-Share([string]$word, [string]$who) {
	$how = New-Object Diagnostics.ProcessStartInfo $Screen, '--gate'
	$how.UseShellExecute = $false
	$how.CreateNoWindow = $true
	$how.RedirectStandardInput = $true
	$p = [Diagnostics.Process]::Start($how)
	$who = ($who -replace '[^\w .@-]', '').Trim()
	$b = [Text.Encoding]::UTF8.GetBytes((($Server -replace '^http', 'ws') + "/mdm/remote/pipe`n$word`n$($who.Substring(0, [Math]::Min(40, $who.Length)))`n"))
	$p.StandardInput.BaseStream.Write($b, 0, $b.Length)
	$p.StandardInput.BaseStream.Close()
	return $p
}

# the main connection: says this PC is there, and opens a way to its Remote Desktop or its screen when asked
function Invoke-Link($me) {
	$none = [Threading.CancellationToken]::None
	$ws = Open-Socket 'computer'
	try {
		$why = Get-Why
		Send-Text $ws @{ hello = 'computer'; id = $me.id; secret = $me.secret; version = $Version; ready = $(if ($why) { 'no' } else { 'yes' }); why = $why; share = (Get-Share) }
		$buf = New-Object byte[] 8192
		$all = [ArraySegment[byte]]::new($buf)
		$heard = [Diagnostics.Stopwatch]::StartNew()
		$said = [Diagnostics.Stopwatch]::StartNew()
		$wait = $ws.ReceiveAsync($all, $none)
		while ($true) {
			if (-not $wait.Wait(5000)) {
				if ($heard.Elapsed.TotalSeconds -gt 130) { throw 'nothing heard from the server for two minutes' }
				if ($said.Elapsed.TotalSeconds -ge 40) {
					$why = Get-Why
					Send-Text $ws @{ ready = $(if ($why) { 'no' } else { 'yes' }); why = $why; share = (Get-Share) }
					$said.Restart()
				}
				continue
			}
			$r = $wait.Result
			if ($r.MessageType -eq 'Close') { throw 'the server ended the connection' }
			if (-not $r.EndOfMessage) { throw 'more than this script knows' }
			$heard.Restart()
			$m = [Text.Encoding]::UTF8.GetString($buf, 0, $r.Count) | ConvertFrom-Json
			$wait = $ws.ReceiveAsync($all, $none)
			if ("$($m.gone)" -eq 'yes') { return $GONE }
			if ($m.error) { Write-Log "the server said: $($m.error)"; return 1 }
			if ($m.ok) { Write-Log 'connected' }
			if ("$($m.open)" -cmatch '^[A-Za-z0-9_-]{20,64}$') {
				foreach ($j in @($script:Joined | Where-Object { $_.done.IsCompleted })) { $j.shell.Dispose(); [void]$script:Joined.Remove($j) }
				foreach ($p in @($script:Shared | Where-Object { $_.HasExited })) { $p.Dispose(); [void]$script:Shared.Remove($p) }
				# one session at a time: a second one only while the first is ending
				if ("$($m.what)" -eq 'share') {
					if ($script:Shared.Count -lt 3) {
						Write-Log "the screen is asked for by $($m.who -replace '[^\w .@-]', '')"
						try { [void]$script:Shared.Add((Start-Share "$($m.open)" "$($m.who)")) } catch { Write-Log "it could not be started: $($_.Exception.Message)" }
					}
				} elseif ($script:Joined.Count -lt 3) {
					Write-Log 'a session was opened'
					$shell = [PowerShell]::Create().AddScript($Join.ToString()).AddArgument([Uri](($Server -replace '^http', 'ws') + '/mdm/remote/pipe')).AddArgument("$($m.open)").AddArgument((Get-Port))
					[void]$script:Joined.Add(@{ shell = $shell; done = $shell.BeginInvoke() })
				}
			}
		}
	} finally { $ws.Dispose() }
}

function Invoke-Helper {
	$one = New-Object Threading.Mutex($false, 'Global\HestiaRemoteDesktop')
	try { if (-not $one.WaitOne(0)) { return 0 } } catch [Threading.AbandonedMutexException] { }
	$script:Joined = New-Object Collections.ArrayList
	$script:Shared = New-Object Collections.ArrayList
	$me = Get-Content -LiteralPath $State -Raw | ConvertFrom-Json
	$pause = 5
	while ($true) {
		$t = [Diagnostics.Stopwatch]::StartNew()
		$end = 0
		try { $end = Invoke-Link $me } catch {
			$e = $_.Exception
			while ($e.InnerException) { $e = $e.InnerException }
			Write-Log "not connected: $($e.Message)"
		}
		if ($end -eq $GONE) { return $GONE }
		# again soon after a connection that held, less and less often when it does not
		if ($t.Elapsed.TotalMinutes -ge 2) { $pause = 5 } else { $pause = [Math]::Min(300, $pause * 2) }
		if ($end -eq 1) { $pause = 600 }
		Start-Sleep -Seconds ($pause + (Get-Random -Maximum 5))
	}
}

if ($Remove) {
	if (-not (Test-Admin)) { throw 'Run this as an administrator of this PC.' }
	Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
	Remove-All
	Write-Host 'Remote desktop from the dashboard is taken off this PC.'
} elseif (-not $Run) {
	Install-All
} else {
	$end = Invoke-Helper
	if ($end -eq $GONE) { Remove-All }
	exit $end
}
