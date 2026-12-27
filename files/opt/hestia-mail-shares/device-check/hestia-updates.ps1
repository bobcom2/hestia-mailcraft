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
# offer as an update, is refused here. It never runs commands it is sent, and never updates itself.
# It needs PowerShell 7 (from the Microsoft Store, or: winget install Microsoft.PowerShell).
# To take it away: run the copy with -Remove as an administrator, or let the PC go in the dashboard.
param([switch]$Run, [switch]$Remove)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Server = '__SERVER__'
$Code = '__CODE__'
$Version = '1'
$Dir = Join-Path $env:ProgramFiles 'Hestia Updates'
$Copy = Join-Path $Dir 'hestia-updates.ps1'
$State = Join-Path $Dir 'state.json'
$Log = Join-Path $Dir 'log.txt'
$Module = Join-Path $Dir 'Microsoft.WinGet.Client'
$ModuleVersion = '1.30.320'
$ModuleHash = '3SK7WDTUusFdrQDGeLAFEms6GlDis8VmLJrdwRf/pndNPOn2/zEgMcZKZdxfmoXQR+pvP2vQ+I/0KHTZQNzDaw=='
$Task = 'Hestia program updates'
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
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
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
	if ($Code -notmatch '^[A-Z0-9]{12}$') { throw 'Get the command in the security dashboard: Devices, this PC, Programs.' }
	if (-not (Get-Pwsh)) { throw 'PowerShell 7 is needed first: winget install Microsoft.PowerShell. Then run the command again.' }
	Write-Host "This PC will take program updates from $Server." -ForegroundColor Cyan
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	Set-Private $Dir
	Write-Host 'Fetching and checking Microsoft''s update module...'
	Install-Module2
	Invoke-WebRequest -UseBasicParsing -Uri "$Server/device-check/?script=updates" -OutFile $Copy
	$r = Send @{ action = 'updates-setup'; code = $Code; serial = (Get-Serial) }
	[IO.File]::WriteAllText($State, (@{ id = $r.ID; secret = $r.SECRET } | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
	Install-Task
	Start-ScheduledTask -TaskName $Task
	Write-Host "Done: $($r.NAME) is set up. Its list shows in the dashboard in a minute." -ForegroundColor Green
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
