# HestiaCP: a command shell on a Windows PC that belongs to the organization, opened from the security
# dashboard. A module of the Hestia agent: the agent puts this script and hestia-shell.cs on the PC,
# after checking the server's signature on both, when the module is switched on for the PC (Devices,
# the PC, Agent), and takes them off again when it is switched off.
#
# What setting it up does:
#  1. builds the shell's program from hestia-shell.cs (whose beginning says what it does) with the
#     compiler that comes with Windows, in %ProgramFiles%\Hestia Shell, which only administrators and
#     Windows itself can change;
#  2. adds a task (Task Scheduler, "Hestia shell", as Windows' system account) that runs it from the
#     moment the PC starts. It keeps one connection open to __SERVER__ and waits.
# When an administrator opens a session in the dashboard, the program asks for a user name and
# password of this PC and has Windows check them. Only then does it start Windows PowerShell, as that
# person and with their rights, and a bar on the screen says who has a shell open, with a button that
# ends it. Without a right password of this PC nothing is run. Everything typed and answered is kept
# by the server with the session.
# To take it away: switch the module off in the dashboard, or run this with -Remove as an administrator.
param([switch]$Remove, [switch]$Agent)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Version = '1'
$Dir = Join-Path $env:ProgramFiles 'Hestia Shell'
$Exe = Join-Path $Dir 'hestia-shell.exe'
$Task = 'Hestia shell'

# what went wrong is the last thing said: the agent tells the server that line
trap {
	Write-Output ("It stopped at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, "$($_.Exception.Message)".Trim())
	exit 1
}

function Test-Admin {
	$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
	return $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-Private([string]$path) {
	# Windows itself and administrators only, nothing inherited; everyone else may read and run it
	# (the bar on the screen is this program, run as whoever is signed in)
	$acl = New-Object Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
		$who = New-Object Security.Principal.SecurityIdentifier $sid
		$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
	}
	$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
	Set-Acl -LiteralPath $path -AclObject $acl
}

function Stop-Shell {
	Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
	Get-Process -Name 'hestia-shell' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe } | Stop-Process -Force -ErrorAction SilentlyContinue
	Start-Sleep -Seconds 1
}

if (-not (Test-Admin)) { throw 'Run this as an administrator of this PC.' }
if (-not $PSCommandPath) { throw 'Save this script and run it with powershell -File, not through iex.' }

if ($Remove) {
	Stop-Shell
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	if ((Split-Path -Leaf $Dir) -eq 'Hestia Shell') { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
	Write-Output 'The command shell is taken off this PC.'
	exit 0
}
if (-not $Agent) { throw 'The Hestia agent sets this up: switch Command shell on for this PC in the security dashboard (Devices, the PC, Agent).' }

# built here from its source, by the compiler of .NET Framework, which every Windows 10 and 11 has
$csc = @('FrameworkArm64', 'Framework64', 'Framework' | ForEach-Object { Join-Path $env:windir "Microsoft.NET\$_\v4.0.30319\csc.exe" } | Where-Object { Test-Path -LiteralPath $_ })[0]
if (-not $csc) { throw 'this Windows has no compiler (.NET Framework 4)' }
$source = Join-Path (Split-Path -Parent $PSCommandPath) 'hestia-shell.cs'
if (-not (Test-Path -LiteralPath $source)) { throw 'the source of the program did not come with this script' }
Stop-Shell
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
Set-Private $Dir
Remove-Item -LiteralPath $Exe -Force -ErrorAction SilentlyContinue
$said = & $csc /nologo /noconfig /target:winexe /optimize+ /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll "/out:$Exe" $source
if ($LASTEXITCODE -ne 0) { throw "the program could not be built: $(@($said)[0])" }
if (-not (Test-Path -LiteralPath $Exe)) { throw 'the program is gone again right after it was made (an antivirus?)' }
[IO.File]::WriteAllText((Join-Path $Dir 'server.txt'), $Server, (New-Object Text.UTF8Encoding $false))
Remove-Item -LiteralPath (Join-Path $Dir 'log.txt') -Force -ErrorAction SilentlyContinue

# from the start of the PC, and looked after every ten minutes: one that still runs is left alone
$do = New-ScheduledTaskAction -Execute $Exe -Argument '--run'
$start = New-ScheduledTaskTrigger -AtStartup
$again = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)
$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $Task -Action $do -Trigger $start, $again -Settings $how -Principal $who -Description "A command shell for administrators through $Server, after a user name and password of this PC." -Force | Out-Null
Start-ScheduledTask -TaskName $Task

$log = Join-Path $Dir 'log.txt'
for ($i = 0; $i -lt 20; $i++) {
	Start-Sleep -Seconds 1
	if ((Test-Path -LiteralPath $log) -and (Get-Content -LiteralPath $log -Raw) -match "(?m) connected\r?$") {
		Write-Output 'The command shell is set up and connected.'
		exit 0
	}
}
Write-Output 'The command shell is set up; it has not connected yet and keeps trying.'
exit 0
