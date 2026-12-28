# HestiaCP computer check (Windows). Reads this computer's name, maker, model, serial number,
# Windows version, what it is made of (processor, memory, disks, graphics, motherboard, firmware,
# security chip), the hardware (MAC) addresses of its network adapters and how it is protected
# (disk encryption, sign-in, firewall, antivirus, updates, Secure Boot), shows them, and with
# your consent registers the computer to your account on __SERVER__ (or checks it in again).
# From a computer that belongs to the organization it also sends the names and versions of the
# programs, Store apps and browser extensions on it, and which USB drives, phones and cameras were
# plugged into it (names and serial numbers, never what is on them); from a personal computer it
# never does.
# Nothing is installed and nothing runs in the background unless you answer yes to "check in by
# itself every day": then a copy of this script is kept in %LOCALAPPDATA%\HestiaComputerCheck and
# a task named "Hestia computer check" (Task Scheduler) runs it once a day as you. The secret that
# lets this computer check in again is kept in that folder too, encrypted for your Windows account.
# Run again at any time to check in or to stop the daily check; delete that folder and the task
# to forget the registration.
#
# As a module of the agent on a PC of the organization (-Agent, run by the agent as Windows itself,
# after it checked the server's signature on this file) nothing is asked: a copy is kept in
# %ProgramFiles%\Hestia Computer Check, the task runs it as Windows itself once a day and when
# somebody signs in, and it checks in with the agent's own proof. What one account could read is
# then read for everybody who has a profile on the PC. -Remove takes the copy and the task away.
$ErrorActionPreference = 'Stop'
$Server = '__SERVER__'
$Code = '__CODE__'
$ForUser = '__USER__'
$Version = '6'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Dir = Join-Path $env:LOCALAPPDATA 'HestiaComputerCheck'
$State = Join-Path $Dir (($Server -replace '^https://', '' -replace '[^A-Za-z0-9.-]', '_') + '.json')
$Task = 'Hestia computer check'
$Copy = Join-Path $Dir 'hestia-computer-check.ps1'
# the daily task runs the kept copy with -Auto: nothing is asked and nothing is shown
$Auto = $args -contains '-Auto'
$Agent = $args -contains '-Agent'
$Remove = $args -contains '-Remove'
if ($Agent -or $Remove) {
	$Dir = Join-Path $env:ProgramFiles 'Hestia Computer Check'
	$Copy = Join-Path $Dir 'hestia-computer-check.ps1'
}
$AgentState = Join-Path (Join-Path $env:ProgramFiles 'Hestia Agent') 'state.json'
$People = @()
$Partial = $false

# everybody who has a profile on this PC: their folder, and their registry while they are signed in
function Get-People {
	$out = @()
	foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
		$sid = $k.PSChildName
		if ($sid -notmatch '^S-1-(5-21|12-1)-') { continue }
		$folder = "$($k.GetValue('ProfileImagePath'))"
		if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }
		$hive = "Registry::HKEY_USERS\$sid"
		$out += @{ sid = $sid; folder = $folder; hive = $(if (Test-Path -LiteralPath $hive) { $hive } else { '' }) }
	}
	return , $out
}

# the agent's module: the task as Windows itself, once a day and a little after somebody signs in
function Set-AgentTask {
	$shell = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
	$run = New-ScheduledTaskAction -Execute $shell -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Auto -Agent"
	$daily = New-ScheduledTaskTrigger -Daily -At ('{0:00}:{1:00}' -f (Get-Random -Minimum 9 -Maximum 18), (Get-Random -Maximum 60))
	$signin = New-ScheduledTaskTrigger -AtLogOn
	$signin.Delay = 'PT3M'
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 20)
	$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskName $Task -Action $run -Trigger $daily, $signin -Settings $how -Principal $who -Description "Sends this computer's check to $Server once a day (the agent's module)." -Force | Out-Null
}

function Test-Scheduled {
	try { return [bool](Get-ScheduledTask -TaskName $Task -ErrorAction Stop) } catch { return $false }
}

function Set-Scheduled {
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	Invoke-WebRequest -UseBasicParsing -Uri "$Server/device-check/?script=windows" -OutFile $Copy
	$run = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Copy`" -Auto"
	# once a day at a time of its own, and as soon as it can after a day the computer was off
	$at = New-ScheduledTaskTrigger -Daily -At ('{0:00}:{1:00}' -f (Get-Random -Minimum 9 -Maximum 18), (Get-Random -Maximum 60))
	$how = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
	Register-ScheduledTask -TaskName $Task -Action $run -Trigger $at -Settings $how -Description "Sends this computer's check to $Server once a day." -Force | Out-Null
}

function Remove-Scheduled {
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	Remove-Item $Copy -ErrorAction SilentlyContinue
}

function Format-Mac([string]$m) {
	$m = ($m -replace '[^0-9A-Fa-f]', '').ToUpper()
	if ($m.Length -ne 12) { return '' }
	return ($m -split '(..)' | Where-Object { $_ }) -join ':'
}

function Get-ComputerInfo2 {
	$cs = Get-CimInstance Win32_ComputerSystem
	$bios = Get-CimInstance Win32_BIOS
	$os = Get-CimInstance Win32_OperatingSystem
	$adapters = @()
	try {
		# hardware only: not the loopback and virtual adapters some programs add (Npcap, VPNs, VMs)
		foreach ($a in (Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.InterfaceDescription -notmatch 'Loopback|Virtual|VPN|TAP-|Hyper-V|VMware|VirtualBox' } | Sort-Object Name)) {
			$adapters += [ordered]@{ name = $a.Name; mac = (Format-Mac $a.MacAddress); permanent = (Format-Mac $a.PermanentAddress); kind = $a.InterfaceDescription }
		}
	} catch {
		foreach ($a in (Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Where-Object { $_.MACAddress })) {
			$adapters += [ordered]@{ name = $a.NetConnectionID; mac = (Format-Mac $a.MACAddress); permanent = ''; kind = $a.Name }
		}
	}
	# a computer put together from parts has no serial of its own: its motherboard's, then
	$serial = "$($bios.SerialNumber)".Trim()
	$maker = $cs.Manufacturer; $model = $cs.Model
	if ($serial -match '^(|0+|Default string|To be filled by O\.E\.M\.|System Serial Number|None)$') {
		$board = Get-CimInstance Win32_BaseBoard
		$serial = "$($board.SerialNumber)".Trim()
		if ($serial -match '^(|0+|Default string|To be filled by O\.E\.M\.|None)$') { $serial = '' }
	}
	return [ordered]@{
		host = $env:COMPUTERNAME; maker = $maker; model = $model; serial = $serial
		os = "$($os.Caption) $($os.Version)"; platform = 'windows'; agent = "ps1/$Version"; adapters = $adapters
		posture = (Get-Posture $os); hardware = (Get-Hardware $cs)
	}
}

# What this computer is made of: each part read on its own, and left out when it can't be read
function Get-Hardware($cs) {
	$h = [ordered]@{}
	$junk = '^(|0+|Default string|To be filled by O\.E\.M\.|System SKU|SKU|None|Not Specified)$'
	try {
		# the kind of case says what the computer is
		$kinds = @((Get-CimInstance Win32_SystemEnclosure -ErrorAction Stop).ChassisTypes)
		$form = ''
		foreach ($k in $kinds) {
			if ($k -in 8, 9, 10, 11, 12, 14, 18, 21, 31, 32) { $form = 'Laptop' }
			elseif ($k -eq 30) { $form = 'Tablet' }
			elseif ($k -eq 13) { $form = 'All in one' }
			elseif ($k -in 35, 36) { $form = 'Mini PC' }
			elseif ($k -in 3, 4, 5, 6, 7, 15, 16) { $form = 'Desktop' }
			elseif ($k -in 17, 23, 28) { $form = 'Server' }
			if ($form) { break }
		}
		if ($form) { $h.form = $form }
	} catch { }
	try { if ("$($cs.SystemSKUNumber)".Trim() -notmatch $junk) { $h.sku = "$($cs.SystemSKUNumber)".Trim() } } catch { }
	try {
		$c = @(Get-CimInstance Win32_Processor -ErrorAction Stop)[0]
		$h.cpu = ("$($c.Name)" -replace '\s+', ' ').Trim()
		$h.cores = "$($cs.NumberOfLogicalProcessors)"
		$arch = @{ 0 = 'x86'; 5 = 'ARM'; 9 = 'x64'; 12 = 'ARM64' }[[int]$c.Architecture]
		if ($arch) { $h.arch = $arch }
	} catch { }
	try { $h.memory = "$([Math]::Round($cs.TotalPhysicalMemory / 1GB)) GB" } catch { }
	try {
		$disks = @(Get-CimInstance Win32_DiskDrive -ErrorAction Stop | Where-Object { $_.InterfaceType -ne 'USB' -and $_.Size } | Sort-Object Index)
		if ($disks.Count) { $h.storage = (($disks | ForEach-Object { "$([Math]::Round($_.Size / 1e9)) GB " + ("$($_.Model)" -replace '\s+', ' ').Trim() }) -join '; ') }
	} catch { }
	try {
		$gpu = @(Get-CimInstance Win32_VideoController -ErrorAction Stop | Where-Object { $_.Name -notmatch 'Remote|Virtual|Basic Display|Mirror' } | ForEach-Object { "$($_.Name)".Trim() } | Select-Object -Unique)
		if ($gpu.Count) { $h.gpu = ($gpu -join '; ') }
	} catch { }
	try {
		$b = Get-CimInstance Win32_BaseBoard -ErrorAction Stop
		if ("$($b.Product)".Trim() -notmatch $junk) { $h.board = ("$($b.Manufacturer) $($b.Product)" -replace '\s+', ' ').Trim() }
	} catch { }
	try {
		$bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
		$when = $(if ($bios.ReleaseDate) { " ($($bios.ReleaseDate.ToString('yyyy-MM-dd')))" } else { '' })
		$h.firmware = ("$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)" -replace '\s+', ' ').Trim() + $when
	} catch { }
	try {
		# the security chip (TPM), as Windows lists it among its devices
		$tpm = @(Get-PnpDevice -Class SecurityDevices -ErrorAction Stop | Where-Object { $_.FriendlyName -match 'Trusted Platform Module' -and $_.Status -eq 'OK' })
		$h.tpm = $(if ($tpm.Count) { "$($tpm[0].FriendlyName)" -replace 'Trusted Platform Module', 'TPM' } else { 'None found' })
	} catch { }
	foreach ($k in @($h.Keys)) { if ("$($h[$k])".Length -gt 200) { $h[$k] = "$($h[$k])".Substring(0, 200) } }
	return $h
}

# How this computer is protected: each part read on its own, and left out when it can't be read
function Get-Posture($os) {
	$p = [ordered]@{}
	try {
		$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).UBR
		$p.os_version = "$($os.Version)" + $(if ($ubr) { ".$ubr" } else { '' })
	} catch { $p.os_version = "$($os.Version)" }
	if ($Agent) {
		# (as Windows itself there is no desktop to ask; BitLocker's own word is there for an administrator)
		try {
			$b = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
			if ("$($b.ProtectionStatus)" -eq 'On') { $p.encryption = 'yes' } elseif ("$($b.VolumeStatus)" -eq 'FullyDecrypted') { $p.encryption = 'no' } else { $p.encryption = 'partial' }
		} catch { }
	}
	if (-not $p.Contains('encryption')) {
		try {
			# BitLocker on the system drive: 1 on, 2 off, 3 to 5 being turned on or off, or paused
			$v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
			if ($v -eq 1) { $p.encryption = 'yes' } elseif ($v -eq 2) { $p.encryption = 'no' } elseif ($v -in 3, 4, 5) { $p.encryption = 'partial' }
		} catch { }
	}
	try {
		# signing in by itself at start, or an account that never had a password: no lock
		$auto = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop).AutoAdminLogon
		$lock = 'yes'
		if ("$auto" -eq '1') { $lock = 'no' }
		else {
			try {
				# (as the agent's module: the person who signed in last)
				$name = $env:USERNAME
				if ($Agent) { $name = ("$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI' -ErrorAction Stop).LastLoggedOnSAMUser)" -split '\\')[-1] }
				$me = Get-LocalUser -Name $name -ErrorAction Stop
				if (-not $me.PasswordRequired -and $null -eq $me.PasswordLastSet) { $lock = 'no' }
			} catch { }
		}
		$p.screen_lock = $lock
	} catch { }
	try {
		# locks by itself: the policy's time without use, else a screen saver that asks to sign in
		$secs = 0
		try { $secs = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).InactivityTimeoutSecs } catch { }
		if (-not $secs -and $Agent) {
			# the people signed in now: the longest any of them waits, and never if one never locks.
			# With nobody signed in it can't be read, and is left as the last check had it.
			$each = @()
			foreach ($who in @($People | Where-Object { $_.hive })) {
				$d = Get-ItemProperty "$($who.hive)\Control Panel\Desktop" -ErrorAction SilentlyContinue
				$each += $(if ($d -and "$($d.ScreenSaveActive)" -eq '1' -and "$($d.ScreenSaverIsSecure)" -eq '1') { [int]$d.ScreenSaveTimeOut } else { 0 })
			}
			if (-not $each.Count) { throw 'nobody is signed in' }
			$secs = $(if ($each -contains 0) { 0 } else { [int]($each | Measure-Object -Maximum).Maximum })
		} elseif (-not $secs) {
			$d = Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction Stop
			if ("$($d.ScreenSaveActive)" -eq '1' -and "$($d.ScreenSaverIsSecure)" -eq '1') { $secs = [int]$d.ScreenSaveTimeOut }
		}
		# 0: it never locks by itself
		$p.idle_lock = $(if ($secs -gt 0) { [int][Math]::Ceiling($secs / 60) } else { 0 })
	} catch { }
	try {
		$off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled })
		$p.firewall = $(if ($off.Count) { 'no' } else { 'yes' })
	} catch { }
	try {
		$av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)
		$on = @($av | Where-Object { ([int]$_.productState -band 0x1000) -ne 0 })
		$p.antivirus = $(if ($on.Count) { 'yes' } else { 'no' })
		if ($on.Count) { $p.antivirus_name = "$($on[0].displayName)" }
	} catch { }
	try {
		$no = 0
		try { $no = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction Stop).NoAutoUpdate } catch { }
		$svc = Get-Service wuauserv -ErrorAction Stop
		$p.updates = $(if ($no -eq 1 -or $svc.StartType -eq 'Disabled') { 'off' } else { 'auto' })
	} catch { }
	try {
		$sb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop).UEFISecureBootEnabled
		$p.secure_boot = $(if ("$sb" -eq '1') { 'yes' } else { 'no' })
	} catch { }
	return $p
}

# What is installed on this computer: programs (as Settings, Apps lists them), Store apps, and the
# extensions of its browsers. Sent only when the server says this computer is the organization's.
# Of a browser only the extensions' own description files are read, never its history, passwords
# or settings.
function Get-Programs {
	$out = @()
	$roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
	# what one person installed for themself: this account's, or as the agent's module everybody's who is signed in
	if ($Agent) { foreach ($who in @($People | Where-Object { $_.hive })) { $roots += "$($who.hive)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" } }
	else { $roots += 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' }
	$seen = @{}
	foreach ($root in $roots) {
		foreach ($k in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
			try {
				$name = "$($k.GetValue('DisplayName'))".Trim()
				# parts of another program, and updates to one, are not programs of their own
				if (-not $name -or "$($k.GetValue('SystemComponent'))" -eq '1' -or $k.GetValue('ParentKeyName') -or "$($k.GetValue('ReleaseType'))" -match 'Update|Hotfix') { continue }
				# (two people with the same program: once)
				$one = "$($k.PSChildName)|$($k.GetValue('DisplayVersion'))"
				if ($Agent -and $root -like 'Registry::*') { if ($seen[$one]) { continue }; $seen[$one] = $true }
				$out += [ordered]@{ n = $name; v = "$($k.GetValue('DisplayVersion'))".Trim(); p = "$($k.GetValue('Publisher'))".Trim(); k = 'program'; r = $k.PSChildName; i = "$($k.GetValue('InstallDate'))".Trim() }
			} catch { }
		}
	}
	try {
		$apps = @($(if ($Agent) { Get-AppxPackage -AllUsers -ErrorAction Stop } else { Get-AppxPackage -ErrorAction Stop }) | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage })
		# (for everybody, a Store app may be there in more than one version: the last listed)
		if ($Agent) { $apps = @($apps | Group-Object PackageFamilyName | ForEach-Object { $_.Group[-1] }) }
		foreach ($a in $apps) {
			$by = $(if ("$($a.Publisher)" -match '^CN="?([^",]+)' -and $Matches[1] -notmatch '^[0-9A-Fa-f-]{36}$') { $Matches[1] } else { '' })
			$out += [ordered]@{ n = "$($a.Name)"; v = "$($a.Version)"; p = $by; k = 'store'; r = "$($a.PackageFamilyName)"; s = $(if ("$($a.SignatureKind)" -eq 'System' -or $a.NonRemovable) { 'yes' } else { '' }) }
		}
	} catch {
		# (as the agent's module: a list without the Store apps would read as if they were all removed)
		if ($Agent) { $script:Partial = $true }
	}
	return , @($out | Select-Object -First 4000)
}

function Read-Json([string]$file) {
	return [IO.File]::ReadAllText($file, [Text.Encoding]::UTF8) | ConvertFrom-Json
}

# how much of the web an extension may read: every site, some, or none
function Get-Reach($rules) {
	$sites = @($rules | Where-Object { "$_" -eq '<all_urls>' -or "$_" -match '://' })
	if (@($sites | Where-Object { "$_" -match '^(<all_urls>|(\*|https?|http\*)://\*/)' }).Count) { return 'all' }
	return $(if ($sites.Count) { 'some' } else { 'none' })
}

function Get-ExtensionsAt([string]$local, [string]$roaming) {
	$out = @()
	$homes = [ordered]@{
		'Chrome' = "$local\Google\Chrome\User Data"; 'Edge' = "$local\Microsoft\Edge\User Data"
		'Brave' = "$local\BraveSoftware\Brave-Browser\User Data"; 'Vivaldi' = "$local\Vivaldi\User Data"
		'Chromium' = "$local\Chromium\User Data"; 'Opera' = "$roaming\Opera Software"
	}
	foreach ($b in $homes.Keys) {
		foreach ($folder in @(Get-ChildItem -LiteralPath $homes[$b] -Directory -ErrorAction SilentlyContinue)) {
			foreach ($e in @(Get-ChildItem -LiteralPath (Join-Path $folder.FullName 'Extensions') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^[a-p]{32}$' })) {
				try {
					# the newest of the versions kept
					$dir = @(Get-ChildItem -LiteralPath $e.FullName -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') } | Sort-Object LastWriteTime)[-1]
					if (-not $dir) { continue }
					$m = Read-Json (Join-Path $dir.FullName 'manifest.json')
					if ($m.theme) { continue }
					$name = "$($m.name)"
					if ($name -match '^__MSG_(.+)__$') {
						# its name in its own language file
						$key = $Matches[1]
						try { $name = "$((Read-Json (Join-Path $dir.FullName "_locales\$($m.default_locale)\messages.json")).$key.message)" } catch { $name = '' }
					}
					$rules = @($m.permissions) + @($m.host_permissions) + @($m.content_scripts | ForEach-Object { $_.matches })
					$out += [ordered]@{ b = $b; r = $e.Name; n = $(if ($name) { $name } else { $e.Name }); v = "$($m.version)"; a = (Get-Reach $rules) }
				} catch { }
			}
		}
	}
	foreach ($f in @(Get-ChildItem "$roaming\Mozilla\Firefox\Profiles\*\extensions.json" -ErrorAction SilentlyContinue)) {
		try {
			foreach ($a in @((Read-Json $f.FullName).addons | Where-Object { $_.type -eq 'extension' -and "$($_.location)" -notmatch '^app-(builtin|system)' })) {
				$out += [ordered]@{ b = 'Firefox'; r = "$($a.id)"; n = "$($a.defaultLocale.name)"; v = "$($a.version)"; a = (Get-Reach @($a.userPermissions.origins)) }
			}
		} catch { }
	}
	return , $out
}

# (as the agent's module: the browsers of everybody who has a profile on this PC, each extension once)
function Get-Extensions {
	if (-not $Agent) { return , @((Get-ExtensionsAt $env:LOCALAPPDATA $env:APPDATA) | Select-Object -First 1000) }
	$out = @(); $seen = @{}
	foreach ($who in $People) {
		foreach ($e in (Get-ExtensionsAt (Join-Path $who.folder 'AppData\Local') (Join-Path $who.folder 'AppData\Roaming'))) {
			$k = "$($e.b)|$($e.r)"
			if (-not $seen[$k]) { $seen[$k] = $true; $out += $e }
		}
	}
	return , @($out | Select-Object -First 1000)
}

# The USB drives, phones and cameras Windows remembers: name, its own ID for each, and when it was
# first and last plugged in. Nothing on them is read. Sent only from a computer of the organization.
function Get-Usb {
	$out = @()
	$first, $last, $over, $said = 'DEVPKEY_Device_FirstInstallDate', 'DEVPKEY_Device_LastArrivalDate', 'DEVPKEY_Device_Parent', 'DEVPKEY_Device_BusReportedDeviceDesc'
	try {
		# a drive shows up a second time as a "portable device": of those only what is on USB itself
		$all = @(Get-PnpDevice -Class DiskDrive, WPD -ErrorAction SilentlyContinue | Where-Object { $_.Class -ne 'WPD' -or $_.InstanceId -match '^USB\\' })
		$slow = 0
		$when = { param($t) if ($t -is [datetime]) { [string][DateTimeOffset]::new($t).ToUnixTimeSeconds() } else { '' } }
		foreach ($d in $all) {
			$id = "$($d.InstanceId)"
			$facts = @{}
			# One question for each: asked about several at once, Windows mixes up whose answer is whose.
			# The quick way knows only what is plugged in now; the other takes half a second each.
			if ($d.Present) {
				try { foreach ($p in (Invoke-CimMethod -InputObject $d -MethodName GetDeviceProperties -Arguments @{ devicePropertyKeys = [string[]]($first, $last, $over) } -ErrorAction Stop).deviceProperties) { $facts[$p.KeyName] = $p.Data } } catch { }
			}
			if (-not $facts.Count -and $slow -lt 40) {
				$slow++
				foreach ($p in @(Get-PnpDeviceProperty -InstanceId $id -KeyName $first, $last, $over -ErrorAction SilentlyContinue)) { $facts[$p.KeyName] = $p.Data }
			}
			# a drive on USB says so itself, or what it hangs on does
			if ($d.Class -ne 'WPD' -and $id -notmatch '^USBSTOR\\' -and "$($facts[$over])" -notmatch '^USB\\') { continue }
			# (u: the drive as USB knows it, with its serial number: what it can be approved by)
			$out += [ordered]@{ k = $(if ($d.Class -eq 'WPD') { 'phone' } else { 'drive' }); r = $id; u = $(if ("$($facts[$over])" -match '^USB\\') { "$($facts[$over])" } else { '' }); n = "$($d.FriendlyName)" -replace ' USB Device$', ''
				f = (& $when $facts[$first]); l = (& $when $facts[$last]) }
		}
		# drives that are plugged in but kept out by a rule never become a disk: they are only seen here
		foreach ($d in @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^USB\\' -and @($_.CompatibleID) -contains 'USB\Class_08' })) {
			$id = "$($d.InstanceId)"
			if (@($out | Where-Object { $_.u -eq $id }).Count) { continue }
			$facts = @{}
			foreach ($p in @(Get-PnpDeviceProperty -InstanceId $id -KeyName $first, $last, $said -ErrorAction SilentlyContinue)) { $facts[$p.KeyName] = $p.Data }
			$out += [ordered]@{ k = 'drive'; r = $id; u = $id; n = $(if ("$($facts[$said])") { "$($facts[$said])" } else { "$($d.FriendlyName)" }); f = (& $when $facts[$first]); l = (& $when $facts[$last]) }
		}
	} catch { }
	return , @($out | Select-Object -First 400)
}

function Send-Programs($user, $id, $secret) {
	Send @{ action = 'programs'; user = $user; id = $id; secret = $secret; programs = $programs; extensions = $extensions; usb = $usb } | Out-Null
}

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/device-check/" -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 5 -Compress)))
	} catch {
		$msg = $_.ErrorDetails.Message
		# Windows PowerShell 5.1 often leaves ErrorDetails empty: read the server's answer itself
		if (-not $msg -and $_.Exception.Response) {
			try { $msg = (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch { }
		}
		try { $msg = ($msg | ConvertFrom-Json).error } catch { }
		throw "The server refused it: $msg"
	}
}

if ($Remove) {
	Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
	if ((Split-Path -Leaf $Dir) -eq 'Hestia Computer Check') { Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue }
	Write-Output 'The computer check is taken off this PC.'
	return
}
if ($Agent) {
	if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'The agent runs this, as Windows itself.' }
	$People = Get-People
}
$info = Get-ComputerInfo2
$programs = Get-Programs
$extensions = Get-Extensions
$usb = Get-Usb
if ($Agent) {
	# who this PC is, the agent has settled: its proof stands for the check too
	$me = $null
	try { $me = Get-Content -LiteralPath $AgentState -Raw | ConvertFrom-Json } catch { }
	if (-not $me -or -not "$($me.id)" -or -not "$($me.secret)") { throw 'The agent is not set up on this PC.' }
	if (-not $Auto) {
		New-Item -ItemType Directory -Force -Path $Dir | Out-Null
		if ($PSCommandPath -ne $Copy) { Copy-Item -LiteralPath $PSCommandPath -Destination $Copy -Force }
		Set-AgentTask
	}
	$info.scheduled = 'yes'
	$r = Send @{ action = 'agent-check'; id = "$($me.id)"; secret = "$($me.secret)"; info = $info }
	# what people installed for themselves can only be read while they are signed in: with nobody
	# there the lists are not sent, so that those programs don't come and go in the PC's history
	# (nor when the Store apps could not be read)
	$here = @($People | Where-Object { $_.hive }).Count
	if ($r.WANT -eq 'yes' -and $here -and -not $Partial) {
		Send @{ action = 'agent-programs'; id = "$($me.id)"; secret = "$($me.secret)"; programs = $programs; extensions = $extensions; usb = $usb } | Out-Null
	}
	Write-Output $(if ($r.WANT -ne 'yes') { 'Checked in.' } elseif (-not $here) { 'Checked in; the lists wait until somebody is signed in.' } elseif ($Partial) { 'Checked in; the Store apps could not be read, so the lists were not sent.' } else { 'Checked in.' })
	return
}
$saved = $null
if (Test-Path $State) { try { $saved = Get-Content $State -Raw | ConvertFrom-Json } catch { $saved = $null } }
$who = if ($saved) { $saved.user } else { $ForUser }
if ($Auto) {
	if (-not $saved) { return }
	try {
		$info.scheduled = 'yes'
		$secret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR(($saved.secret | ConvertTo-SecureString)))
		$r = Send @{ action = 'check'; user = $saved.user; id = $saved.id; secret = $secret; info = $info }
		if ($r.WANT -eq 'yes') { Send-Programs $saved.user $saved.id $secret }
	} catch { }
	return
}
if (-not $saved -and -not $Code) {
	Write-Host 'This computer is not registered yet. Get a code in the security dashboard (Devices, Enroll a device, Computer) and run the command it shows.' -ForegroundColor Yellow
	return
}

Write-Host ''
Write-Host "This will be sent to $Server for the account $who" -ForegroundColor Cyan
Write-Host ("  Name:    {0}`n  Maker:   {1}`n  Model:   {2}`n  Serial:  {3}`n  System:  {4}" -f $info.host, $info.maker, $info.model, $info.serial, $info.os)
foreach ($a in $info.adapters) { Write-Host ("  Adapter: {0}  {1}  ({2})" -f ($(if ($a.permanent) { $a.permanent } else { $a.mac })), $a.name, $a.kind) }
$words = [ordered]@{ os_version = 'Version'; encryption = 'Disk encrypted (BitLocker)'; screen_lock = 'Asks to sign in'; idle_lock = 'Locks itself after (minutes)'; firewall = 'Firewall on'; antivirus = 'Antivirus running'; antivirus_name = 'Antivirus'; updates = 'Updates'; secure_boot = 'Secure Boot' }
$parts = [ordered]@{ form = 'Kind'; sku = 'Product number'; cpu = 'Processor'; cores = 'Processor cores'; arch = 'Processor type'; memory = 'Memory'; storage = 'Disks'; gpu = 'Graphics'; board = 'Motherboard'; firmware = 'Firmware'; tpm = 'Security chip' }
foreach ($k in $parts.Keys) { if ($info.hardware.Contains($k)) { Write-Host ("  {0}: {1}" -f $parts[$k], $info.hardware[$k]) } }
foreach ($k in $words.Keys) { if ($info.posture.Contains($k)) { Write-Host ("  {0}: {1}" -f $words[$k], $info.posture[$k]) } }
Write-Host ''
Write-Host "Only if this computer belongs to the organization, and never from a personal one:" -ForegroundColor Cyan
Write-Host ("  Names and versions of {0} programs, {1} Store apps and {2} browser extensions" -f @($programs | Where-Object { $_.k -ne 'store' }).Count, @($programs | Where-Object { $_.k -eq 'store' }).Count, $extensions.Count)
Write-Host ("  Names and serial numbers of the {0} USB drives, phones and cameras that were plugged in, not what is on them" -f $usb.Count)
Write-Host ''
do {
	$answer = Read-Host ($(if ($saved) { 'Check this computer in again? (y/N, or l to list them)' } else { 'Register this computer? (y/N, or l to list them)' }))
	$list = $answer -match '^(l|list)$'
	if ($list) {
		foreach ($a in $programs) { Write-Host "  $($a.n)  $($a.v)" }
		foreach ($a in $extensions) { Write-Host "  $($a.b) extension: $($a.n)  $($a.v)" }
		foreach ($a in $usb) { Write-Host "  USB: $($a.n)$(if ($a.u) { "  $($a.u.Split('\')[-1])" })" }
	}
} while ($list)
if ($answer -notmatch '^(y|yes)$') { Write-Host 'Nothing was sent.'; return }
$was = Test-Scheduled
$daily = Read-Host ($(if ($was) { 'It checks in by itself every day. Keep that? (Y/n)' } else { 'Check in by itself every day from now on? (y/N)' }))
$want = $(if ($was) { $daily -notmatch '^(n|no)$' } else { $daily -match '^(y|yes)$' })
$info.scheduled = $(if ($want) { 'yes' } else { 'no' })

if ($saved) {
	$secret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR(($saved.secret | ConvertTo-SecureString)))
	$gone = $false
	try { $r = Send @{ action = 'check'; user = $saved.user; id = $saved.id; secret = $secret; info = $info } }
	catch { if ("$($_.Exception.Message)" -notmatch "not registered|doesn't exist") { throw }; $gone = $true }
	if ($gone) {
		# the server no longer has this registration (the computer or its account was removed or
		# renamed): keep the old file beside it, never delete it, and register again with a code
		$aside = "$State.old-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
		Move-Item -LiteralPath $State -Destination $aside
		Write-Host "The server no longer knows this computer's registration (made for the account $($saved.user)): the computer or its account was removed or renamed there. The old registration was kept as $aside." -ForegroundColor Yellow
		if (-not $Code) {
			Write-Host 'To register it again, get a code in the security dashboard (Devices, Enroll a device, Computer) and run the command it shows.' -ForegroundColor Yellow
			return
		}
		Write-Host 'Registering it again with the code.'
		$saved = $null
	} else {
		Write-Host 'Checked in.' -ForegroundColor Green
		$secretNow = $secret; $userNow = $saved.user; $idNow = $saved.id
		if ($r.CHANGES) { $r.CHANGES | ForEach-Object { Write-Host "  Changed: $_" -ForegroundColor Yellow } }
	}
}
if (-not $saved) {
	$r = Send @{ action = 'register'; code = $Code; info = $info }
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	[ordered]@{ user = $r.USER; id = $r.ID; secret = ($r.SECRET | ConvertTo-SecureString -AsPlainText -Force | ConvertFrom-SecureString) } | ConvertTo-Json | Set-Content -Path $State -Encoding UTF8
	Write-Host "Registered to $($r.USER). Run this again at any time to check in." -ForegroundColor Green
	$secretNow = $r.SECRET; $userNow = $r.USER; $idNow = $r.ID
}
if ($r.WANT -eq 'yes') {
	try {
		Send-Programs $userNow $idNow $secretNow
		Write-Host 'This computer belongs to the organization: the lists of its programs and USB drives were sent too.'
	} catch { Write-Host "The list of programs could not be sent: $($_.Exception.Message)" -ForegroundColor Yellow }
}
try {
	if ($want) {
		Set-Scheduled
		Write-Host 'It will check in by itself every day (the task "Hestia computer check" in Task Scheduler). Run this again and answer no to stop that.'
	} elseif ($was) {
		Remove-Scheduled
		Write-Host 'It no longer checks in by itself.'
	}
} catch {
	Write-Host "The daily check could not be set: $($_.Exception.Message)" -ForegroundColor Yellow
}
