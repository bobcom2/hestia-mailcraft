# HestiaCP computer check (Windows). Reads this computer's name, maker, model, serial number,
# Windows version and the hardware (MAC) addresses of its network adapters, shows them, and with
# your consent registers the computer to your account on __SERVER__ (or checks it in again).
# Nothing is installed and nothing runs in the background; the secret that lets this computer
# check in again is kept, encrypted for your Windows account, in %LOCALAPPDATA%\HestiaComputerCheck.
# Run again at any time to check in; delete that folder to forget the registration.
$ErrorActionPreference = 'Stop'
$Server = '__SERVER__'
$Code = '__CODE__'
$ForUser = '__USER__'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Dir = Join-Path $env:LOCALAPPDATA 'HestiaComputerCheck'
$State = Join-Path $Dir (($Server -replace '^https://', '' -replace '[^A-Za-z0-9.-]', '_') + '.json')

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
		elseif ($board.Product) { $model = "$model (motherboard $($board.Manufacturer) $($board.Product))" }
	}
	return [ordered]@{
		host = $env:COMPUTERNAME; maker = $maker; model = $model; serial = $serial
		os = "$($os.Caption) $($os.Version)"; platform = 'windows'; agent = 'ps1/1'; adapters = $adapters
	}
}

function Send([hashtable]$body) {
	try {
		return Invoke-RestMethod -Method Post -Uri "$Server/device-check/" -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 5 -Compress)
	} catch {
		$msg = $_.ErrorDetails.Message
		try { $msg = ($msg | ConvertFrom-Json).error } catch { }
		throw "The server refused it: $msg"
	}
}

$info = Get-ComputerInfo2
$saved = $null
if (Test-Path $State) { try { $saved = Get-Content $State -Raw | ConvertFrom-Json } catch { $saved = $null } }
$who = if ($saved) { $saved.user } else { $ForUser }
if (-not $saved -and -not $Code) {
	Write-Host 'This computer is not registered yet. Get a code in the security dashboard (Devices, Register a computer) and use the command it shows.' -ForegroundColor Yellow
	return
}

Write-Host ''
Write-Host "This will be sent to $Server for the account $who" -ForegroundColor Cyan
Write-Host ("  Name:    {0}`n  Maker:   {1}`n  Model:   {2}`n  Serial:  {3}`n  System:  {4}" -f $info.host, $info.maker, $info.model, $info.serial, $info.os)
foreach ($a in $info.adapters) { Write-Host ("  Adapter: {0}  {1}  ({2})" -f ($(if ($a.permanent) { $a.permanent } else { $a.mac })), $a.name, $a.kind) }
Write-Host ''
$answer = Read-Host ($(if ($saved) { 'Check this computer in again? (y/N)' } else { 'Register this computer? (y/N)' }))
if ($answer -notmatch '^(y|yes)$') { Write-Host 'Nothing was sent.'; return }

if ($saved) {
	$secret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR(($saved.secret | ConvertTo-SecureString)))
	$r = Send @{ action = 'check'; user = $saved.user; id = $saved.id; secret = $secret; info = $info }
	Write-Host 'Checked in.' -ForegroundColor Green
	if ($r.CHANGES) { $r.CHANGES | ForEach-Object { Write-Host "  Changed: $_" -ForegroundColor Yellow } }
} else {
	$r = Send @{ action = 'register'; code = $Code; info = $info }
	New-Item -ItemType Directory -Force -Path $Dir | Out-Null
	[ordered]@{ user = $r.USER; id = $r.ID; secret = ($r.SECRET | ConvertTo-SecureString -AsPlainText -Force | ConvertFrom-SecureString) } | ConvertTo-Json | Set-Content -Path $State -Encoding UTF8
	Write-Host "Registered to $($r.USER). Run this again at any time to check in." -ForegroundColor Green
}
