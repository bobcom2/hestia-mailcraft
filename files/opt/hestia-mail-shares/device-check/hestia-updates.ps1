# HestiaCP: program updates for a Windows PC that belongs to the organization. Set up once by an
# administrator of the PC, with the one-time command from the security dashboard (Devices, the PC,
# Programs).
#
# What setting it up does:
#  1. fetches Microsoft's own update module (Microsoft.WinGet.Client 1.30.320) from
#     powershellgallery.com and checks it: the exact file this script knows, signed files only;
#  2. keeps it with a copy of this script in %ProgramFiles%\Hestia Updates, which only administrators
#     and Windows itself can open;
#  3. adds a task (Task Scheduler, "Hestia program updates", as Windows' system account) that runs
#     every hour, and a few minutes after the PC is locked.
# What the task does: it sends __SERVER__ the names and versions of the programs on this PC that have an
# update in Microsoft's public catalog, asks which of them may go in, and puts those in. It takes
# nothing else from the server: a program that is not on this PC, or a version the catalog does not
# offer as an update, is refused here. It never runs commands it is sent, and never updates itself:
# where the Hestia agent is set up (hestia-agent.ps1), that puts a newer version of this script in
# place, after checking the server's signature on it (-Agent, and -SetupCode the first time).
# It needs PowerShell 7 (from the Microsoft Store, or: winget install Microsoft.PowerShell).
#
# Temporary admin rights (from version 2): setting it up also adds an "Ask for admin rights" shortcut to
# the Start menu and a second task ("Hestia admin rights", as Windows' system account, at start-up and
# every 5 minutes; anybody signed in may start it). Somebody who asks says why and for how long; the
# request goes to __SERVER__ and waits for the server's owner to approve it there. Approved, that one
# person (the one whose request file it is, never an administrator already) is put in this PC's
# Administrators group, and taken out again when the time is up: the time is kept here, so it also
# happens when the server can't be reached, and after a restart.
# To take it away: run the copy with -Remove as an administrator, or let the PC go in the dashboard.
param([switch]$Run, [switch]$Remove, [switch]$Admin, [switch]$Agent, [string]$SetupCode)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Code = '__CODE__'
if ($SetupCode) { $Code = $SetupCode }
$Version = '3'
$Dir = Join-Path $env:ProgramFiles 'Hestia Updates'
$Copy = Join-Path $Dir 'hestia-updates.ps1'
$State = Join-Path $Dir 'state.json'
$Log = Join-Path $Dir 'log.txt'
$Module = Join-Path $Dir 'Microsoft.WinGet.Client'
$ModuleVersion = '1.30.320'
$ModuleHash = '3SK7WDTUusFdrQDGeLAFEms6GlDis8VmLJrdwRf/pndNPOn2/zEgMcZKZdxfmoXQR+pvP2vQ+I/0KHTZQNzDaw=='
$Task = 'Hestia program updates'
$AdminTask = 'Hestia admin rights'
$Ask = Join-Path $env:ProgramData 'Hestia Admin'
$Asks = Join-Path $Ask 'requests'
$GrantFile = Join-Path $Dir 'admin.json'
$Shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Ask for admin rights.lnk'
$Admins = 'S-1-5-32-544'
$PersonSid = '^S-1-(5-21(-\d{1,10}){3}-\d{1,10}|12-1(-\d{1,10}){4})$'
# what the "Ask for admin rights" shortcut runs, as the person signed in
$AskScript = @'
# Asks for admin rights on this computer for a short time. The server's owner approves or refuses it.
$ErrorActionPreference = 'Stop'
$Asks = Join-Path $env:ProgramData 'Hestia Admin\requests'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $me.User.Value
$Host.UI.RawUI.WindowTitle = 'Ask for admin rights'
Write-Host ''
Write-Host "  Admin rights on $env:COMPUTERNAME for $($me.Name)" -ForegroundColor Cyan
Write-Host '  The owner of the server that looks after this computer approves or refuses it.'
Write-Host ''
if (@(whoami /groups /fo csv | ConvertFrom-Csv | Where-Object { $_.SID -eq 'S-1-5-32-544' }).Count) {
	Write-Host '  You are an administrator of this computer already.' -ForegroundColor Green
	Read-Host '  Press Enter to close' | Out-Null
	exit
}
do { $why = (Read-Host '  What do you need them for').Trim() } while ($why.Length -lt 4)
Write-Host '  For how long?  1) 15 minutes   2) 30 minutes   3) 1 hour   4) 2 hours'
$pick = (Read-Host '  Pick 1 to 4 (Enter: 15 minutes)').Trim()
$minutes = @{ '1' = 15; '2' = 30; '3' = 60; '4' = 120 }[$(if ($pick) { $pick } else { '1' })]
if (-not $minutes) { $minutes = 15 }
$status = Join-Path $Asks "$sid.status.json"
$started = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
[IO.File]::WriteAllText((Join-Path $Asks "$sid.json"), (@{ sid = $sid; reason = $why; minutes = $minutes } | ConvertTo-Json -Compress))
try { Start-ScheduledTask -TaskName 'Hestia admin rights' } catch { Write-Host '  (The computer sends it within 5 minutes.)' }
Write-Host ''
Write-Host '  Sent. Waiting for an answer; you can leave this window open.' -NoNewline
$last = ''
for ($i = 0; $i -lt 480; $i++) {
	Start-Sleep -Seconds 5
	$s = $null
	try { $s = Get-Content -LiteralPath $status -Raw -ErrorAction Stop | ConvertFrom-Json } catch { Write-Host '.' -NoNewline; continue }
	if ([int64]$s.at -lt $started -or "$($s.state)" -eq $last) { continue }
	$last = "$($s.state)"
	Write-Host ''
	Write-Host "  $($s.say)" -ForegroundColor $(if ($last -eq 'granted') { 'Green' } elseif ($last -in 'waiting', 'approved') { 'Gray' } else { 'Yellow' })
	if ($last -notin 'waiting', 'approved') { break }
}
Write-Host ''
Read-Host '  Press Enter to close' | Out-Null
'@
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

function Set-Private([string]$path) {
	# Windows itself and administrators only, nothing inherited
	$acl = New-Object Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
		$who = New-Object Security.Principal.SecurityIdentifier $sid
		$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
	}
	Set-Acl -LiteralPath $path -AclObject $acl
}

function Test-Microsoft([string]$file) {
	$s = Get-AuthenticodeSignature -LiteralPath $file
	return $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match '(^|, )O=Microsoft Corporation(,|$)'
}

# PowerShell 7 where Windows keeps it: Microsoft's own, in a place only administrators can change
function Get-Pwsh {
	$at = @(Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe')
	try {
		$at += @(Get-AppxPackage -AllUsers -Name 'Microsoft.PowerShell' -ErrorAction Stop | Sort-Object { [version]$_.Version } -Descending | ForEach-Object { Join-Path $_.InstallLocation 'pwsh.exe' })
	} catch { }
	foreach ($f in $at) {
		if ($f -like "$env:ProgramFiles\*" -and (Test-Path -LiteralPath $f) -and (Test-Microsoft $f)) { return $f }
	}
	return ''
}

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/device-check/" -ContentType 'application/json; charset=utf-8' -TimeoutSec 60 -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 6 -Compress)))
	} catch {
		$text = "$($_.ErrorDetails.Message)"
		try { $text = ($text | ConvertFrom-Json).error } catch { }
		throw ('The server said: ' + $(if ($text) { $text } else { $_.Exception.Message }))
	}
}

function Get-Serial {
	$junk = '^(|0+|Default string|To be filled by O\.E\.M\.|System Serial Number|None)$'
	$s = "$((Get-CimInstance Win32_BIOS).SerialNumber)".Trim()
	if ($s -match $junk) { $s = "$((Get-CimInstance Win32_BaseBoard).SerialNumber)".Trim() }
	return $(if ($s -match $junk) { '' } else { $s })
}

function Remove-All {
	# whoever has admin rights from here loses them first
	foreach ($g in @(Get-Grants)) { try { Remove-Admin $g.sid } catch { } }
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	Unregister-ScheduledTask -TaskName $AdminTask -Confirm:$false -ErrorAction SilentlyContinue
	Remove-Item -LiteralPath $Shortcut -Force -ErrorAction SilentlyContinue
	if ((Split-Path -Leaf $Ask) -eq 'Hestia Admin') { Remove-Item -LiteralPath $Ask -Recurse -Force -ErrorAction SilentlyContinue }
	if ((Split-Path -Leaf $Dir) -eq 'Hestia Updates') { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---- setting it up (an administrator, once)
function Install-Module2 {
	$zip = Join-Path $Dir 'module.zip'
	Invoke-WebRequest -UseBasicParsing -Uri "https://www.powershellgallery.com/api/v2/package/Microsoft.WinGet.Client/$ModuleVersion" -OutFile $zip
	$sha = [Security.Cryptography.SHA512]::Create()
	$have = [Convert]::ToBase64String($sha.ComputeHash([IO.File]::ReadAllBytes($zip)))
	if ($have -cne $ModuleHash) { throw 'What came from powershellgallery.com is not the module this script knows: not used.' }
	if (Test-Path -LiteralPath $Module) { Remove-Item -LiteralPath $Module -Recurse -Force }
	Expand-Archive -LiteralPath $zip -DestinationPath $Module -Force
	Remove-Item -LiteralPath $zip -Force
	# the half for the older PowerShell is not used
	Remove-Item -LiteralPath (Join-Path $Module 'net48') -Recurse -Force -ErrorAction SilentlyContinue
	$bad = @(Get-ChildItem -LiteralPath $Module -Recurse -File | Where-Object { $_.Extension -in '.dll', '.exe', '.psd1', '.psm1', '.ps1', '.ps1xml' } | Where-Object { (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status -ne 'Valid' })
	if ($bad.Count) { throw "A file of the module is not signed ($($bad[0].Name)): not used." }
}

function Install-Task {
	$do = New-ScheduledTaskAction -Execute (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Run"
	$hourly = New-ScheduledTaskTrigger -Once -At ((Get-Date).Date.AddMinutes((Get-Random -Maximum 60))) -RepetitionInterval (New-TimeSpan -Hours 1)
	# 7: the PC was locked
	$locked = New-CimInstance -ClientOnly -CimClass (Get-CimClass -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClassName 'MSFT_TaskSessionStateChangeTrigger') -Property @{ Enabled = $true; StateChange = [uint32]7; Delay = 'PT3M' }
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskName $Task -Action $do -Trigger $hourly, $locked -Settings $how -Principal $who -Description "Updates this computer's programs, as $Server allows." -Force | Out-Null
}

function Install-All {
	if (-not (Test-Admin)) { throw 'Open PowerShell as an administrator and run the command there.' }
	# the agent bringing a newer version: this PC has signed up already, and stays who it is
	$known = $false
	if ($Agent -and -not $SetupCode) {
		try { $known = [bool]"$((Get-Content -LiteralPath $State -Raw | ConvertFrom-Json).secret)" } catch { }
		if (-not $known) { throw 'This PC has not signed up for program updates yet: the agent needs a code for it.' }
	} elseif ($Code -notmatch '^[A-Z0-9]{12}$') { throw 'Get the command in the security dashboard: Devices, this PC, Programs.' }
	if (-not (Get-Pwsh)) { throw 'PowerShell 7 is needed first: winget install Microsoft.PowerShell. Then run the command again.' }
	Write-Host "This PC will take program updates from $Server." -ForegroundColor Cyan
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	Set-Private $Dir
	if (-not $known -or -not (Test-Path -LiteralPath $Module)) {
		Write-Host 'Fetching and checking Microsoft''s update module...'
		Install-Module2
	}
	# (from the agent: the file it checked, which is this one)
	if ($Agent) { Copy-Item -LiteralPath $PSCommandPath -Destination $Copy -Force } else { Invoke-WebRequest -UseBasicParsing -Uri "$Server/device-check/?script=updates" -OutFile $Copy }
	$name = 'This PC'
	if (-not $known) {
		$r = Send @{ action = 'updates-setup'; code = $Code; serial = (Get-Serial) }
		[IO.File]::WriteAllText($State, (@{ id = $r.ID; secret = $r.SECRET } | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
		$name = "$($r.NAME)"
	}
	Install-Task
	Install-AdminParts
	Start-ScheduledTask -TaskName $Task
	Write-Host "Done: $name is set up. Its list shows in the dashboard in a minute." -ForegroundColor Green
}

# ---- temporary admin rights
# the Administrators group, by its SID (its name differs by language). ADSI: it also takes Entra ID people
function Get-AdminGroup { return [ADSI]("WinNT://./" + (New-Object Security.Principal.SecurityIdentifier $Admins).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1] + ",group") }

function Test-InAdmins([string]$sid) {
	foreach ($m in @((Get-AdminGroup).Invoke('Members'))) {
		try { if ((New-Object Security.Principal.SecurityIdentifier($m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null), 0)).Value -eq $sid) { return $true } } catch { }
	}
	return $false
}

function Add-Admin([string]$sid) { (Get-AdminGroup).Add("WinNT://$sid") }
function Remove-Admin([string]$sid) { if (Test-InAdmins $sid) { (Get-AdminGroup).Remove("WinNT://$sid") } }

function Get-Grants {
	# (Windows PowerShell gives a list read back as one item: each is let out of it)
	try { $all = Get-Content -LiteralPath $GrantFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return @() }
	return @($all | ForEach-Object { $_ } | Where-Object { $_ -and $_.sid })
}
function Save-Grants($list) { [IO.File]::WriteAllText($GrantFile, (ConvertTo-Json @($list) -Depth 4), (New-Object Text.UTF8Encoding $false)) }

function Get-Now { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

# what the person who asked sees: a file only they (and Windows, and administrators) can read
function Write-Status([string]$sid, [hashtable]$what) {
	$f = Join-Path $Asks "$sid.status.json"
	Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
	[IO.File]::WriteAllText($f, ($what + @{ at = (Get-Now) } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding $false))
	$acl = New-Object Security.AccessControl.FileSecurity
	$acl.SetAccessRuleProtection($true, $false)
	# (the writer: Windows' system account when it runs as the task)
	foreach ($s in 'S-1-5-18', $Admins, [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $s), 'FullControl', 'Allow')) }
	$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $sid), 'Read', 'Allow'))
	Set-Acl -LiteralPath $f -AclObject $acl
}

function Install-AdminParts {
	# the folder: everybody may read the asking script; in requests anybody may make a file, which is theirs alone
	New-Item -ItemType Directory -Force -Path $Asks | Out-Null
	$acl = New-Object Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($s in 'S-1-5-18', $Admins) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $s), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')) }
	$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
	Set-Acl -LiteralPath $Ask -AclObject $acl
	$acl = New-Object Security.AccessControl.DirectorySecurity
	$acl.SetAccessRuleProtection($true, $false)
	foreach ($s in 'S-1-5-18', $Admins) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier $s), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')) }
	$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier 'S-1-5-11'), 'CreateFiles, Synchronize', 'None', 'None', 'Allow'))
	$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (New-Object Security.Principal.SecurityIdentifier 'S-1-3-0'), 'Modify', 'ObjectInherit', 'InheritOnly', 'Allow'))
	Set-Acl -LiteralPath $Asks -AclObject $acl
	[IO.File]::WriteAllText((Join-Path $Ask 'ask.ps1'), $AskScript, (New-Object Text.UTF8Encoding $true))
	$ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
	$l = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
	$l.TargetPath = $ps
	$l.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Ask 'ask.ps1')`""
	$l.Description = 'Ask for admin rights on this computer for a short time'
	$l.IconLocation = "$env:windir\System32\imageres.dll,73"
	$l.Save()
	# the task: at start-up, every 5 minutes, and whenever somebody signed in starts it (read and run, nothing else)
	$do = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Admin"
	$boot = New-ScheduledTaskTrigger -AtStartup
	$often = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 5)
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 3)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	$t = Register-ScheduledTask -TaskName $AdminTask -Action $do -Trigger $boot, $often -Settings $how -Principal $who -Description "Gives admin rights for a short time when $Server approves it, and takes them back." -Force
	$svc = New-Object -ComObject Schedule.Service
	$svc.Connect()
	# 6: make or change; 5: the system account
	$svc.GetFolder('\').RegisterTask($AdminTask, ($t | Export-ScheduledTask), 6, 'NT AUTHORITY\SYSTEM', $null, 5, 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)') | Out-Null
}

# one look: new requests sent, answers acted on, what is over taken back. Goes on while something is open
function Invoke-Admin {
	$one = New-Object Threading.Mutex($false, 'Global\HestiaAdminRights')
	try { if (-not $one.WaitOne(0)) { return 0 } } catch [Threading.AbandonedMutexException] { }
	try {
		$me = Get-Content -LiteralPath $State -Raw | ConvertFrom-Json
		$say = @{ id = $me.id; secret = $me.secret }
		$waits = @{}
		$stop = (Get-Now) + 40 * 60
		$talked = 0
		do {
			$grants = @(Get-Grants)
			# what is over, by this PC's own clock
			foreach ($g in @($grants | Where-Object { [int64]$_.until -le (Get-Now) })) {
				try { Remove-Admin $g.sid; Write-Log "admin rights over for $($g.sid)" } catch { Write-Log "could not take back admin rights from $($g.sid): $($_.Exception.Message)"; continue }
				$grants = @($grants | Where-Object { $_.request -ne $g.request }); Save-Grants $grants
				Write-Status $g.sid @{ state = 'expired'; say = 'Your admin rights have ended.' }
				try { Send ($say + @{ action = 'admin-done'; request = $g.request; what = 'removed' }) | Out-Null } catch { }
			}
			# new requests: only a file its owner wrote about themselves
			foreach ($f in @(Get-ChildItem -LiteralPath $Asks -Filter '*.json' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike '*.status.json' })) {
				$q = $null; $owner = ''
				try { $owner = (Get-Acl -LiteralPath $f.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value; $q = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json } catch { }
				Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
				if (-not $q -or "$($q.sid)" -ne $owner -or $owner -notmatch $PersonSid -or $f.BaseName -ne $owner -or $f.Length -gt 4096) { Write-Log "a request that is not its writer's own was left: $($f.Name), written by $owner"; continue }
				if (Test-InAdmins $owner) { Write-Status $owner @{ state = 'already'; say = 'You are an administrator of this computer already.' }; continue }
				$person = $owner
				try { $person = (New-Object Security.Principal.SecurityIdentifier $owner).Translate([Security.Principal.NTAccount]).Value } catch { }
				try {
					$r = Send ($say + @{ action = 'admin-ask'; sid = $owner; person = $person; reason = "$($q.reason)"; minutes = [int]$q.minutes; admin = 'no' })
					if ("$($r.GONE)" -eq 'yes') { return $GONE }
					$waits[$owner] = $r.ID
					Write-Status $owner @{ state = "$($r.STATE)"; say = "Your request $($r.SAY)." }
				} catch { Write-Status $owner @{ state = 'error'; say = "$($_.Exception.Message)" } }
			}
			# the answers
			if ($waits.Count -or $grants.Count) {
				$r = $null
				try { $r = Send ($say + @{ action = 'admin-check' }); $talked = Get-Now } catch { Write-Log "admin rights: $($_.Exception.Message)" }
				foreach ($a in @($r.ADMIN | Where-Object { $_ })) {
					$sid = "$($a.SID)"
					if ($sid -notmatch $PersonSid) { continue }
					$mine = @($grants | Where-Object { $_.request -eq $a.ID })
					if ($a.DO -eq 'grant' -and -not $mine) {
						if (Test-InAdmins $sid) {
							Send ($say + @{ action = 'admin-done'; request = $a.ID; what = 'failed'; note = 'an administrator already' }) | Out-Null
						} else {
							try {
								Add-Admin $sid
								$grants += [pscustomobject]@{ request = $a.ID; sid = $sid; until = (Get-Now) + 60 * [int]$a.MINUTES }
								Save-Grants $grants
								Write-Log "admin rights for $sid until $((Get-Now) + 60 * [int]$a.MINUTES)"
								Send ($say + @{ action = 'admin-done'; request = $a.ID; what = 'granted' }) | Out-Null
								Write-Status $sid @{ state = 'granted'; until = (Get-Now) + 60 * [int]$a.MINUTES; say = "You have admin rights until $((Get-Date).AddMinutes([int]$a.MINUTES).ToString('t')). When Windows asks for an administrator, type your own name and password." }
							} catch {
								Send ($say + @{ action = 'admin-done'; request = $a.ID; what = 'failed'; note = "$($_.Exception.Message)" }) | Out-Null
								Write-Status $sid @{ state = 'failed'; say = 'This computer could not give admin rights.' }
							}
						}
						$waits.Remove($sid)
					} elseif ($a.DO -eq 'remove') {
						foreach ($g in $mine) {
							try { Remove-Admin $g.sid } catch { continue }
							$grants = @($grants | Where-Object { $_.request -ne $g.request }); Save-Grants $grants
							Send ($say + @{ action = 'admin-done'; request = $g.request; what = 'removed' }) | Out-Null
							Write-Status $g.sid @{ state = 'ended'; say = 'Your admin rights were taken back.' }
						}
					} elseif ($a.DO -eq 'forget' -and $waits.ContainsKey($sid) -and $waits[$sid] -eq $a.ID) {
						$waits.Remove($sid)
						Write-Status $sid @{ state = "$($a.STATE)"; say = "Your request was $($a.SAY)." }
					}
				}
				if ("$($r.GONE)" -eq 'yes') { return $GONE }
			}
			$grants = @(Get-Grants)
			if (-not $waits.Count -and -not $grants.Count) { break }
			# while somebody waits for an answer: every 15 seconds; while somebody has admin rights: until the end, asking each minute whether it was ended
			$next = if ($waits.Count) { 15 } else { [Math]::Max(1, [Math]::Min(60, ([int64]($grants | Measure-Object -Property until -Minimum).Minimum) - (Get-Now))) }
			Start-Sleep -Seconds $next
		} while ((Get-Now) -lt $stop -or @(Get-Grants).Count)
		return 0
	} catch {
		Write-Log "admin rights: $($_.Exception.Message)"
		return 1
	} finally { try { $one.ReleaseMutex() } catch { } }
}

# ---- the task, in PowerShell 7
# whether someone is at the PC: a desktop that is not locked
function Test-InUse {
	$locked = @(Get-Process -Name LogonUI -ErrorAction SilentlyContinue | ForEach-Object { $_.SessionId })
	return [bool]@(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $locked -notcontains $_.SessionId }).Count
}

function Get-Late {
	return @(Get-WinGetPackage -Source winget | Where-Object { $_ -and $_.IsUpdateAvailable })
}

function Update-One($d, $late) {
	$out = @{ run = [int]$d.RUN; status = ''; code = ''; reboot = $false; now = '' }
	$p = @($late | Where-Object { $_.Id -ceq "$($d.ID)" })
	# only what this PC has, and only a version the catalog offers it as an update
	if ($p.Count -ne 1 -or @($p[0].AvailableVersions) -cnotcontains "$($d.VERSION)" -or "$($p[0].CompareToVersion("$($d.VERSION)"))" -ne 'Lesser') {
		$out.status = 'refused by the PC: not an update of a program it has'
		return $out
	}
	if ("$($d.WHEN)" -ne 'now' -and (Test-InUse)) { $out.status = 'later'; return $out }
	try {
		$r = Update-WinGetPackage -Id $p[0].Id -MatchOption Equals -Source winget -Version "$($d.VERSION)" -Mode Silent -Scope SystemOrUnknown -Confirm:$false
		$out.status = $(if ($r) { "$($r.Status)" } else { 'no update found' })
		$out.reboot = [bool]$r.RebootRequired
		if ($r.InstallerErrorCode) { $out.code = "installer $($r.InstallerErrorCode)" }
		elseif ($r.ExtendedErrorCode) { $out.code = '0x{0:X8}' -f $r.ExtendedErrorCode.HResult }
	} catch {
		$out.status = "$($_.Exception.Message)"
		$out.code = '0x{0:X8}' -f $_.Exception.HResult
	}
	try { $out.now = "$(@(Get-WinGetPackage -Id $p[0].Id -MatchOption Equals -Source winget)[0].InstalledVersion)" } catch { }
	return $out
}

function Invoke-Updates {
	$one = New-Object Threading.Mutex($false, 'Global\HestiaProgramUpdates')
	try { if (-not $one.WaitOne(0)) { return 0 } } catch [Threading.AbandonedMutexException] { }
	try {
		$me = Get-Content -LiteralPath $State -Raw | ConvertFrom-Json
		$say = @{ id = $me.id; secret = $me.secret }
		$late = @(); $fault = ''
		try {
			Import-Module (Join-Path $Module 'Microsoft.WinGet.Client.psd1') -Force
			$late = @(Get-Late)
		} catch { $fault = "$($_.Exception.Message)"; Write-Log "could not read the programs: $fault" }
		$list = @($late | ForEach-Object { @{ id = "$($_.Id)"; name = "$($_.Name)"; have = "$($_.InstalledVersion)"; offers = @($_.AvailableVersions | Select-Object -First 20 | ForEach-Object { "$_" }) } })
		$boot = [DateTimeOffset]::new((Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUnixTimeSeconds()
		$r = Send ($say + @{ action = 'updates-list'; version = $Version; runs_on = "PowerShell $($PSVersionTable.PSVersion)"; busy = $(if (Test-InUse) { 'yes' } else { 'no' }); booted = $boot; error = $fault; packages = $list })
		if ("$($r.GONE)" -eq 'yes') { return $GONE }
		foreach ($d in @($r.DO | Where-Object { $_ })) {
			$o = Update-One $d $late
			Write-Log "$($d.ID) to $($d.VERSION): $($o.status) $($o.code)"
			$a = Send ($say + @{ action = 'updates-done' } + $o)
			if ("$($a.GONE)" -eq 'yes') { return $GONE }
		}
		return 0
	} catch {
		Write-Log "$($_.Exception.Message)"
		return 1
	} finally { try { $one.ReleaseMutex() } catch { } }
}

if ($Remove) {
	if (-not (Test-Admin)) { throw 'Run this as an administrator of this PC.' }
	Remove-All
	Write-Host 'Program updates are taken off this PC.'
} elseif ($Admin) {
	$c = Invoke-Admin
	if ($c -eq $GONE) { Remove-All }
	exit $c
} elseif (-not $Run) {
	Install-All
} elseif ($PSVersionTable.PSEdition -ne 'Core') {
	# the task starts here, in the PowerShell every Windows has, and goes on in PowerShell 7
	$pwsh = Get-Pwsh
	if (-not $pwsh) { Write-Log 'PowerShell 7 is not on this PC any more.'; exit 1 }
	& $pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Copy -Run
	if ($LASTEXITCODE -eq $GONE) { Remove-All }
	exit $LASTEXITCODE
} else {
	exit (Invoke-Updates)
}
