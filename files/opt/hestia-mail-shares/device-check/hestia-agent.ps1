# HestiaCP: the agent for a Windows PC that belongs to the organization. Set up once by an
# administrator of the PC, with the one-time command from the security dashboard (Devices, the PC,
# Agent). It takes the place of setting up each piece by hand: the computer check, program updates
# with admin rights, remote desktop and the tunnel to the domain controller are its modules.
#
# What setting it up does:
#  1. keeps a copy of this script in %ProgramFiles%\Hestia Agent, which only administrators and
#     Windows itself can open;
#  2. adds a task (Task Scheduler, "Hestia agent", as Windows' system account) that runs when the PC
#     starts and every half hour.
# What the task does: it tells __SERVER__ which version of itself and of each module this PC has. The
# answer names the modules this PC is to have, and the current version of each. What is missing or
# older here it fetches and sets up; a module that was switched off it takes away; and it brings
# itself up to date the same way.
# What it trusts: every file it takes must be signed with __SERVER__'s key, whose public half is in
# this script from the moment it was set up. The signature covers the server's address, the file's
# name, its version and its SHA-256: a file that is not signed, is signed for another name, or is
# older than the one here is refused. It runs nothing else it is sent.
# To take it away: run the copy with -Remove as an administrator, or let the PC go in the dashboard.
param([switch]$Run, [switch]$Remove, [switch]$SelfTest)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Code = '__CODE__'
$Key = '__KEY__'
$Version = '2'
$Dir = Join-Path $env:ProgramFiles 'Hestia Agent'
$Copy = Join-Path $Dir 'hestia-agent.ps1'
$State = Join-Path $Dir 'state.json'
$Log = Join-Path $Dir 'log.txt'
$Mods = Join-Path $Dir 'modules'
$Task = 'Hestia agent'
$Shell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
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

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/device-check/" -ContentType 'application/json; charset=utf-8' -TimeoutSec 120 -Body ([Text.Encoding]::UTF8.GetBytes((($body + @{ server = $Server }) | ConvertTo-Json -Depth 6 -Compress)))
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

# ---- what this PC has: {id, secret, modules: {name: {version, file}}, errors: {name: text}}
function Read-State {
	$s = @{ id = ''; secret = ''; modules = @{}; errors = @{} }
	try { $j = Get-Content -LiteralPath $State -Raw | ConvertFrom-Json } catch { return $s }
	$s.id = "$($j.id)"; $s.secret = "$($j.secret)"
	if ($j.modules) { foreach ($p in $j.modules.PSObject.Properties) { $s.modules[$p.Name] = @{ version = "$($p.Value.version)"; file = "$($p.Value.file)" } } }
	if ($j.errors) { foreach ($p in $j.errors.PSObject.Properties) { $s.errors[$p.Name] = "$($p.Value)" } }
	return $s
}

function Save-State($s) { [IO.File]::WriteAllText($State, ($s | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false)) }

# ---- the server's signature on a file: its address, the file's name, version and SHA-256
function Test-Signed([string]$name, [string]$version, [string]$sha, [string]$sig) {
	if ($name -notmatch '^[a-z]{2,20}(:hestia-[a-z-]{1,40}\.(ps1|cs))?$' -or $version -notmatch '^\d{1,6}$' -or $sha -cnotmatch '^[0-9a-f]{64}$') { return $false }
	try {
		$p = New-Object Security.Cryptography.RSAParameters
		$p.Modulus = [Convert]::FromBase64String($Key)
		$p.Exponent = [byte[]](1, 0, 1)
		$rsa = New-Object Security.Cryptography.RSACng
		$rsa.ImportParameters($p)
		if ($rsa.KeySize -lt 3072) { return $false }
		$said = [Text.Encoding]::ASCII.GetBytes("hestia-agent-v1`n$Server`n$name`n$version`n$sha`n")
		return $rsa.VerifyData($said, [Convert]::FromBase64String($sig), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
	} catch { return $false }
}

# one file the server offers ({NAME, FILE, VERSION, SHA256, SIG}): fetched, and refused unless it is what was signed
function Get-Signed($me, $offer) {
	$name = "$($offer.NAME)"; $version = "$($offer.VERSION)"; $sha = "$($offer.SHA256)"
	if ("$($offer.FILE)" -notmatch '^hestia-[a-z-]{1,40}\.(ps1|cs)$') { throw "an unexpected file name ($name)" }
	if (-not (Test-Signed $name $version $sha "$($offer.SIG)")) { throw "$name is not signed by $Server`: not taken" }
	$r = Send @{ action = 'agent-file'; id = $me.id; secret = $me.secret; name = $name }
	$bytes = [Convert]::FromBase64String("$($r.DATA)")
	$have = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
	if ($have -cne $sha) { throw "$name is not the file that was signed: not taken" }
	return , $bytes
}

# a script of ours, run to its end: @{code; said}
function Invoke-Script([string]$file, [string]$more, [int]$minutes) {
	$out = Join-Path $Dir ('run-' + [guid]::NewGuid().ToString('N') + '.txt')
	try {
		$p = Start-Process -FilePath $Shell -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$file`" $more" -WindowStyle Hidden -PassThru -RedirectStandardOutput $out -RedirectStandardError "$out.err"
		$null = $p.Handle
		if (-not $p.WaitForExit($minutes * 60000)) { try { $p.Kill() } catch { }; return @{ code = -1; said = "it did not end in $minutes minutes" } }
		$said = ''
		try { $said = (@(Get-Content -LiteralPath $out -Tail 3) -join ' ').Trim() } catch { }
		# (what went wrong is often only in what it wrote as an error)
		if (-not $said -and $p.ExitCode -ne 0) { try { $said = (@(Get-Content -LiteralPath "$out.err" | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' ').Trim() } catch { } }
		if ($said.Length -gt 240) { $said = $said.Substring(0, 240) }
		return @{ code = $p.ExitCode; said = $said }
	} finally { Remove-Item -LiteralPath $out, "$out.err" -Force -ErrorAction SilentlyContinue }
}

# ---- itself: a newer version, checked to be a script that starts before it takes this one's place
function Update-Self($me, $offer) {
	if ("$($offer.NAME)" -ne 'agent' -or [int]"$($offer.VERSION)" -le [int]$Version) { return }
	$bytes = Get-Signed $me $offer
	# (a name Windows PowerShell will run)
	$new = Join-Path $Dir 'hestia-agent.new.ps1'
	[IO.File]::WriteAllBytes($new, $bytes)
	$tokens = $null; $wrong = $null
	[void][Management.Automation.Language.Parser]::ParseFile($new, [ref]$tokens, [ref]$wrong)
	$try = if ($wrong.Count) { @{ code = 1; said = "$($wrong[0].Message)" } } else { Invoke-Script $new '-SelfTest' 2 }
	if ($try.code -ne 0 -or $try.said -ne "ok $($offer.VERSION)") {
		Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
		throw "version $($offer.VERSION) does not start here ($($try.said)): this one stays"
	}
	Copy-Item -LiteralPath $Copy -Destination (Join-Path $Dir 'hestia-agent.old.ps1') -Force
	Move-Item -LiteralPath $new -Destination $Copy -Force
	Write-Log "the agent is version $($offer.VERSION) from its next run (was $Version)"
}

# ---- a module: its files fetched and checked, then set up by its own script
function Install-Part($me, $m) {
	$name = "$($m.NAME)"
	$files = @($m) + @($m.PARTS | Where-Object { $_ })
	$got = @{}
	foreach ($f in $files) {
		if ("$($f.VERSION)" -ne "$($m.VERSION)" -or ("$($f.NAME)" -ne $name -and "$($f.NAME)" -ne "$name`:$($f.FILE)")) { throw "an unexpected file with $name" }
		$got["$($f.FILE)"] = Get-Signed $me $f
	}
	$at = Join-Path $Mods $name
	if (Test-Path -LiteralPath $at) { Remove-Item -LiteralPath $at -Recurse -Force }
	New-Item -ItemType Directory -Force -Path $at | Out-Null
	foreach ($f in $got.Keys) { [IO.File]::WriteAllBytes((Join-Path $at $f), $got[$f]) }
	$more = '-Agent'
	if ("$($m.CODE)" -match '^[A-Z0-9]{12}$') { $more += " -SetupCode $($m.CODE)" }
	$r = Invoke-Script (Join-Path $at "$($m.FILE)") $more 20
	if ($r.code -ne 0) { throw "version $($m.VERSION) could not be set up: $($r.said)" }
	Write-Log "$name is version $($m.VERSION)"
}

function Remove-Part([string]$name, $have) {
	$file = Join-Path (Join-Path $Mods $name) "$($have.file)"
	if ($name -match '^[a-z]{2,20}$' -and (Test-Path -LiteralPath $file)) {
		$r = Invoke-Script $file '-Remove' 10
		if ($r.code -ne 0) { throw "could not be taken off: $($r.said)" }
		Remove-Item -LiteralPath (Join-Path $Mods $name) -Recurse -Force -ErrorAction SilentlyContinue
	}
	Write-Log "$name was taken off"
}

function Remove-All {
	$s = Read-State
	foreach ($name in @($s.modules.Keys)) { try { Remove-Part $name $s.modules[$name] } catch { } }
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	if ((Split-Path -Leaf $Dir) -eq 'Hestia Agent') { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---- setting it up (an administrator, once)
function Install-Task {
	$do = New-ScheduledTaskAction -Execute $Shell -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Run"
	$start = New-ScheduledTaskTrigger -AtStartup
	$often = New-ScheduledTaskTrigger -Once -At ((Get-Date).Date.AddMinutes((Get-Random -Maximum 30))) -RepetitionInterval (New-TimeSpan -Minutes 30)
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskName $Task -Action $do -Trigger $start, $often -Settings $how -Principal $who -Description "Keeps this computer's Hestia modules set up and up to date, as $Server says." -Force | Out-Null
}

function Install-All {
	if (-not (Test-Admin)) { throw 'Open PowerShell as an administrator and run the command there.' }
	if ($Code -notmatch '^[A-Z0-9]{12}$') { throw 'Get the command in the security dashboard: Devices, this PC, Agent.' }
	Write-Host "This PC will be looked after from $Server." -ForegroundColor Cyan
	Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	Set-Private $Dir
	New-Item -ItemType Directory -Force -Path $Mods | Out-Null
	$r = Send @{ action = 'agent-setup'; code = $Code; serial = (Get-Serial) }
	$s = Read-State
	$s.id = "$($r.ID)"; $s.secret = "$($r.SECRET)"; $s.errors = @{}
	Save-State $s
	# the copy that stays: the signed one, without the code
	$mine = Send @{ action = 'agent-file'; id = $s.id; secret = $s.secret; name = 'agent' }
	[IO.File]::WriteAllBytes($Copy, (Get-Signed $s $mine))
	Install-Task
	Start-ScheduledTask -TaskName $Task
	Write-Host "Done: $($r.NAME) has the agent. It sets its modules up now; the dashboard shows them in a few minutes." -ForegroundColor Green
}

# ---- one run
function Invoke-Agent {
	$one = New-Object Threading.Mutex($false, 'Global\HestiaAgent')
	try { if (-not $one.WaitOne(0)) { return 0 } } catch [Threading.AbandonedMutexException] { }
	try {
		$s = Read-State
		if (-not $s.id) { Write-Log 'not set up'; return 1 }
		$has = @{}
		foreach ($n in @($s.modules.Keys)) { $has[$n] = $s.modules[$n].version }
		try { $r = Send @{ action = 'agent-hello'; id = $s.id; secret = $s.secret; version = $Version; modules = $has; errors = $s.errors } } catch { Write-Log "$($_.Exception.Message)"; return 1 }
		if ("$($r.GONE)" -eq 'yes') { Write-Log 'let go by the server'; return $GONE }
		$s.errors = @{}
		if ($r.AGENT) { try { Update-Self $s $r.AGENT } catch { $s.errors['agent'] = "$($_.Exception.Message)"; Write-Log "itself: $($_.Exception.Message)" } }
		foreach ($m in @($r.MODULES | Where-Object { $_ })) {
			$name = "$($m.NAME)"
			if ($name -notmatch '^[a-z]{2,20}$') { continue }
			$have = $s.modules[$name]
			try {
				if ("$($m.ON)" -ne 'yes') {
					if ($have) { Remove-Part $name $have; $s.modules.Remove($name) }
				} elseif ("$($m.VERSION)" -match '^\d{1,6}$' -and (-not $have -or [int]"$($m.VERSION)" -gt [int]$have.version)) {
					Install-Part $s $m
					$s.modules[$name] = @{ version = "$($m.VERSION)"; file = "$($m.FILE)" }
				}
			} catch { $s.errors[$name] = "$($_.Exception.Message)"; Write-Log "$name`: $($_.Exception.Message)" }
			Save-State $s
		}
		Save-State $s
		# how it went, for the dashboard
		$has = @{}
		foreach ($n in @($s.modules.Keys)) { $has[$n] = $s.modules[$n].version }
		try { Send @{ action = 'agent-hello'; after = 'yes'; id = $s.id; secret = $s.secret; version = $Version; modules = $has; errors = $s.errors } | Out-Null } catch { }
		return 0
	} finally { try { $one.ReleaseMutex() } catch { } }
}

if ($SelfTest) {
	Write-Output "ok $Version"
	exit 0
} elseif ($Remove) {
	if (-not (Test-Admin)) { throw 'Run this as an administrator of this PC.' }
	Remove-All
	Write-Host 'The agent and its modules are taken off this PC.'
} elseif (-not $Run) {
	Install-All
} else {
	$end = Invoke-Agent
	if ($end -eq $GONE) { Remove-All }
	exit $end
}
