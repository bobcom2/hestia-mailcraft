# HestiaCP: the antivirus of a Windows PC that belongs to the organization, told to __SERVER__.
# A module of the Hestia agent: the agent sets it up (-Agent, as Windows itself, after it checked
# the server's signature on this file) and takes it off again (-Remove).
#
# What setting it up does:
#  1. keeps a copy of this script in %ProgramFiles%\Hestia Antivirus;
#  2. adds a task (Task Scheduler, "Hestia antivirus", as Windows' system account) that runs it
#     every quarter of an hour, and at once when Microsoft Defender finds something or one of its
#     settings is changed.
# What the task reads and sends, with the agent's own proof:
#  - which antivirus products this PC has, which of them runs, and whether it is up to date;
#  - how Microsoft Defender stands: its definitions, its last scans, tamper protection;
#  - what Defender found (the threat's name, the file, what was done about it);
#  - what Defender is told to skip (its exclusions).
# It changes no setting, and reads no file of anybody's but one: a file Defender itself flagged, when it
# is still there, to take its fingerprint (SHA-256). The file's content is never sent. What the server may ask of it, and nothing
# else: a quick scan, a full scan, or to fetch new definitions. Those are Defender's own, started
# with Defender's own program.
param([switch]$Agent, [switch]$Report, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Version = '2'
$AgentState = Join-Path (Join-Path $env:ProgramFiles 'Hestia Agent') 'state.json'
$Dir = Join-Path $env:ProgramFiles 'Hestia Antivirus'
$Copy = Join-Path $Dir 'hestia-antivirus.ps1'
$Log = Join-Path $Dir 'log.txt'
$Task = 'Hestia antivirus'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# what went wrong is the last thing said: the agent tells the server that line
trap {
	Write-Output ("It stopped at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, "$($_.Exception.Message)".Trim())
	exit 1
}

function Test-Admin {
	$id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
	return $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log([string]$text) {
	try {
		$old = @(if (Test-Path -LiteralPath $Log) { Get-Content -LiteralPath $Log -Tail 200 })
		[IO.File]::WriteAllLines($Log, [string[]]($old + "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $text"))
	} catch { }
}

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/device-check/" -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 6 -Compress)))
	} catch {
		$msg = $_.ErrorDetails.Message
		if (-not $msg -and $_.Exception.Response) {
			try { $msg = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch { }
		}
		try { $msg = ($msg | ConvertFrom-Json).error } catch { }
		if (-not $msg) { $msg = "$($_.Exception.Message)" }
		throw "The server refused it: $msg"
	}
}

# seconds since 1970, or 0 for no date
function Get-Seconds($when) {
	try {
		if (-not $when) { return 0 }
		$d = [datetime]$when
		if ($d.Year -lt 2000) { return 0 }
		return [int64][Math]::Floor(($d.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds)
	} catch { return 0 }
}

function Get-Short([string]$text, [int]$most) {
	$t = "$text".Trim()
	if ($t.Length -gt $most) { $t = $t.Substring(0, $most) }
	return $t
}

# every antivirus Windows knows of (Windows Security's own list; a server has none)
function Get-Products {
	$out = @()
	try {
		foreach ($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)) {
			$state = [int]$p.productState
			$out += @{ name = (Get-Short "$($p.displayName)" 80); on = (($state -band 0x1000) -ne 0); current = (($state -band 0x10) -eq 0) }
		}
	} catch { }
	return , $out
}

function Get-Defender {
	try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { return $null }
	$d = @{
		on = [bool]$s.AntivirusEnabled; mode = "$($s.AMRunningMode)"; realtime = [bool]$s.RealTimeProtectionEnabled
		behavior = [bool]$s.BehaviorMonitorEnabled; tamper = [bool]$s.IsTamperProtected; reboot = [bool]$s.RebootRequired
		stale = [bool]$s.DefenderSignaturesOutOfDate; signatures = "$($s.AntivirusSignatureVersion)"; engine = "$($s.AMEngineVersion)"
		product = "$($s.AMProductVersion)"; updated = (Get-Seconds $s.AntivirusSignatureLastUpdated)
		quick = (Get-Seconds $s.QuickScanEndTime); full = (Get-Seconds $s.FullScanEndTime)
	}
	try {
		$p = Get-MpPreference -ErrorAction Stop
		$d.cloud = ([int]$p.MAPSReporting -ne 0)
		$d.unwanted = ([int]$p.PUAProtection -eq 1)
		$d.network = ([int]$p.EnableNetworkProtection -eq 1)
		$d.folders = ([int]$p.EnableControlledFolderAccess -eq 1)
	} catch { }
	return $d
}

# what Defender found: each detection it still lists, with what the threat is called
# the fingerprint of a file Defender flagged, when it is still there to read ($null otherwise:
# removed, in quarantine, inside an archive, or kept from being read)
function Get-Print([string]$resource) {
	if ($resource -notmatch '^(?:file|containerfile):_(.+)$') { return $null }
	$path = $Matches[1]
	try {
		$item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
		if ($item.PSIsContainer -or $item.Length -eq 0 -or $item.Length -gt 200MB) { return $null }
		$hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
		if (-not $hash) { return $null }
		return @{ path = (Get-Short $path 300); sha256 = $hash.ToLower(); size = [long]$item.Length }
	} catch { return $null }
}

function Get-Threats {
	try { $found = @(Get-MpThreatDetection -ErrorAction Stop) } catch { return $null }
	$known = @{}
	try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $known["$($t.ThreatID)"] = $t } } catch { }
	$out = @()
	$printed = 0
	foreach ($f in @($found | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50)) {
		$t = $known["$($f.ThreatID)"]
		$files = @()
		$prints = @()
		foreach ($r in @($f.Resources | Select-Object -First 4)) {
			$files += (Get-Short "$r" 300)
			if ($printed -lt 8) { $p = Get-Print "$r"; if ($p) { $prints += $p; $printed++ } }
		}
		$out += @{
			id = "$($f.DetectionID)"; threat = "$($f.ThreatID)"; name = $(if ($t) { Get-Short "$($t.ThreatName)" 120 } else { '' })
			severity = $(if ($t) { [int]$t.SeverityID } else { 0 }); category = $(if ($t) { [int]$t.CategoryID } else { 0 })
			first = (Get-Seconds $f.InitialDetectionTime); status = [int]$f.ThreatStatusID; files = $files; hashes = $prints
			who = (Get-Short "$($f.DomainUser)" 80); program = (Get-Short "$($f.ProcessName)" 200)
			ran = $(if ($t) { [bool]$t.DidThreatExecute } else { $false }); active = $(if ($t) { [bool]$t.IsActive } else { $false })
		}
	}
	return , $out
}

# what Defender is told to skip. A PC that hides the list even from administrators tells nothing.
function Get-Exclusions {
	try { $p = Get-MpPreference -ErrorAction Stop } catch { return $null }
	$out = @{}
	foreach ($pair in @(@('path', 'ExclusionPath'), @('process', 'ExclusionProcess'), @('extension', 'ExclusionExtension'), @('ip', 'ExclusionIpAddress'))) {
		$list = @()
		foreach ($v in @($p.($pair[1]) | Where-Object { $_ } | Select-Object -First 100)) {
			if ("$v" -like 'N/A:*') { return $null }
			$list += (Get-Short "$v" 300)
		}
		$out[$pair[0]] = $list
	}
	return $out
}

function Get-DefenderProgram {
	$newest = @(Get-ChildItem -Path (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform\*\MpCmdRun.exe') -ErrorAction SilentlyContinue | Sort-Object { $_.Directory.Name } -Descending)
	if ($newest.Count) { return $newest[0].FullName }
	$old = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
	if (Test-Path -LiteralPath $old) { return $old }
	return ''
}

# what the server asked for: started here, and told how it began
function Start-Job2($job) {
	$what = "$($job.WHAT)"
	try {
		if ($what -eq 'update') {
			Update-MpSignature -ErrorAction Stop
			return @{ id = [int]$job.ID; state = 'done'; said = '' }
		}
		if ($what -ne 'quick' -and $what -ne 'full') { return @{ id = [int]$job.ID; state = 'failed'; said = 'not something this PC does' } }
		$program = Get-DefenderProgram
		if (-not $program) { throw 'Microsoft Defender is not on this PC' }
		$kind = $(if ($what -eq 'full') { 2 } else { 1 })
		# (it goes on by itself after this script has ended)
		Start-Process -FilePath $program -ArgumentList "-Scan -ScanType $kind" -WindowStyle Hidden | Out-Null
		Write-Log "a $what scan was started for the server"
		return @{ id = [int]$job.ID; state = 'started'; said = '' }
	} catch {
		Write-Log "$what`: $($_.Exception.Message)"
		return @{ id = [int]$job.ID; state = 'failed'; said = (Get-Short "$($_.Exception.Message)" 200) }
	}
}

function Get-Me {
	$me = $null
	try { $me = Get-Content -LiteralPath $AgentState -Raw | ConvertFrom-Json } catch { }
	if (-not $me -or -not "$($me.id)" -or -not "$($me.secret)") { throw 'The agent is not set up on this PC.' }
	return $me
}

function Send-Report($jobs) {
	$me = Get-Me
	$body = @{ action = 'agent-antivirus'; id = "$($me.id)"; secret = "$($me.secret)"; version = $Version
		products = (Get-Products); defender = (Get-Defender); jobs = @($jobs) }
	$threats = Get-Threats
	if ($null -ne $threats) { $body.threats = @($threats) }
	$skips = Get-Exclusions
	if ($null -ne $skips) { $body.exclusions = $skips }
	return Send $body
}

function Invoke-Report {
	$r = Send-Report @()
	$did = @()
	foreach ($job in @($r.JOBS | Where-Object { $_ } | Select-Object -First 5)) { $did += (Start-Job2 $job) }
	if ($did.Count) { Send-Report $did | Out-Null }
}

function Set-Task {
	$shell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
	$run = New-ScheduledTaskAction -Execute $shell -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Report"
	$start = New-ScheduledTaskTrigger -AtStartup
	$start.Delay = 'PT2M'
	$often = New-ScheduledTaskTrigger -Once -At ((Get-Date).Date.AddMinutes((Get-Random -Maximum 15))) -RepetitionInterval (New-TimeSpan -Minutes 15)
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	$says = "Tells $Server how this computer's antivirus stands and what it found (the agent's module)."
	# at once when Defender finds something, acts on it, or has a setting changed
	$found = $null
	try {
		$class = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler -ErrorAction Stop
		$found = New-CimInstance -CimClass $class -ClientOnly
		$found.Enabled = $true
		$found.Delay = 'PT20S'
		$found.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-Windows Defender/Operational"><Select Path="Microsoft-Windows-Windows Defender/Operational">*[System[(EventID=1006 or EventID=1007 or EventID=1008 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5007)]]</Select></Query></QueryList>'
	} catch { $found = $null }
	if ($found) {
		try {
			Register-ScheduledTask -TaskName $Task -Action $run -Trigger $start, $often, $found -Settings $how -Principal $who -Description $says -Force | Out-Null
			return 'at once'
		} catch { Write-Log "without the trigger on a find: $($_.Exception.Message)" }
	}
	Register-ScheduledTask -TaskName $Task -Action $run -Trigger $start, $often -Settings $how -Principal $who -Description $says -Force | Out-Null
	return 'within a quarter of an hour'
}

if ($Report) {
	# the task: nothing is shown; what went wrong is in its log
	try { Invoke-Report; exit 0 } catch { Write-Log "$($_.Exception.Message)"; exit 1 }
}
if (-not (Test-Admin)) { throw 'Run this as an administrator of this PC.' }
if (-not $PSCommandPath) { throw 'Save this script and run it with powershell -File, not through iex.' }
if ($Remove) {
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	if ((Split-Path -Leaf $Dir) -eq 'Hestia Antivirus') { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
	Write-Output 'The antivirus module is taken off this PC.'
	exit 0
}
if (-not $Agent) { throw 'The Hestia agent sets this up: switch Antivirus on for this PC in the security dashboard (Devices, the PC, Agent).' }

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
if ($PSCommandPath -ne $Copy) { Copy-Item -LiteralPath $PSCommandPath -Destination $Copy -Force }
$speed = Set-Task
try {
	Invoke-Report
	Write-Output "The antivirus is read; a find is told $speed."
} catch {
	Write-Log "$($_.Exception.Message)"
	Write-Output "The antivirus module is set up; its first word did not get through and it tries again ($("$($_.Exception.Message)".Trim()))."
}
exit 0
