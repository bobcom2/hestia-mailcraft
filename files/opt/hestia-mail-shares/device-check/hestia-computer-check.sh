#!/bin/sh
# HestiaCP computer check (macOS and Linux). Reads this computer's name, maker, model, serial
# number, system, what it is made of (processor, memory, disk, graphics, firmware, security chip),
# the hardware (MAC) addresses of its network adapters and how it is protected
# (disk encryption, screen lock, firewall, updates), shows them, and with your consent registers
# the computer to your account on __SERVER__ (or checks it in again).
# From a computer that belongs to the organization it also sends the names and versions of the
# programs and (on Linux) browser extensions on it; from a personal computer it never does.
# Nothing is installed and nothing runs in the background unless you answer yes to "check in by
# itself every day": then a copy of this script is kept in ~/.config/hestia-computer-check and run
# once a day as you (a LaunchAgent on a Mac; a systemd user timer or a crontab line on Linux).
# The secret that lets this computer check in again is kept in that folder too (only you can read
# it). Run again at any time to check in or to stop the daily check; delete that folder to forget
# the registration. On Linux the serial number can only be read as root: run it with sudo to
# include it.
set -u
SERVER='__SERVER__'
CODE='__CODE__'
FOR_USER='__USER__'
DIR="${HOME:-/tmp}/.config/hestia-computer-check"
STATE="$DIR/$(printf '%s' "$SERVER" | sed 's#^https://##; s#[^A-Za-z0-9.-]#_#g').conf"
[ -n "${SUDO_USER:-}" ] && DIR="$(eval echo "~$SUDO_USER")/.config/hestia-computer-check" && STATE="$DIR/$(basename "$STATE")"
COPY="$DIR/hestia-computer-check.sh"
LABEL='com.hestiacp.computer-check'
UNIT='hestia-computer-check'
# the daily run starts the kept copy with --auto: nothing is asked and nothing is shown
AUTO=''
[ "${1:-}" = --auto ] && AUTO=1

# a JSON string
js() { printf '"%s"' "$(printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g')"; }
# a field of the server's flat JSON answer
field() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"; }
# the answer from the keyboard, also when the script itself comes in on stdin (curl | sh)
REPLY=''
tty_read() { { read -r REPLY < /dev/tty; } 2>/dev/null || read -r REPLY || REPLY=''; }

ADAPTERS=''
add_adapter() { # name mac permanent kind
	[ -n "$2" ] || return 0
	ADAPTERS="$ADAPTERS${ADAPTERS:+,}{\"name\":$(js "$1"),\"mac\":$(js "$2"),\"permanent\":$(js "$3"),\"kind\":$(js "$4")}"
	SHOWN="$SHOWN
  Adapter: ${3:-$2}  $1  ($4)"
}
SHOWN=''

# What this computer is made of: each part read on its own, and left out when it can't be read
HARDWARE=''
H_SHOWN=''
add_hw() { # key value label
	v=$(printf '%s' "$2" | tr -s ' \t' '  ' | sed 's/^ *//; s/ *$//' | cut -c1-200)
	case "$v" in ''|'Default string'|'To be filled by O.E.M.'|'Not Specified'|'None') return 0 ;; esac
	HARDWARE="$HARDWARE${HARDWARE:+,}\"$1\":$(js "$v")"
	H_SHOWN="$H_SHOWN
  $3: $v"
}

case "$(uname -s)" in
Darwin)
	PLATFORM=macos
	HOST=$(scutil --get ComputerName 2>/dev/null || hostname)
	MAKER=Apple
	PROFILE=$(system_profiler SPHardwareDataType 2>/dev/null)
	MODEL="$(printf '%s\n' "$PROFILE" | awk -F': ' '/Model Name/{print $2; exit}') ($(sysctl -n hw.model 2>/dev/null))"
	case "$MODEL" in *Book*) add_hw form Laptop 'Kind' ;; *) add_hw form Desktop 'Kind' ;; esac
	add_hw sku "$(printf '%s\n' "$PROFILE" | awk -F': ' '/Model Number/{print $2; exit}')" 'Product number'
	CPU=$(sysctl -n machdep.cpu.brand_string 2>/dev/null)
	add_hw cpu "${CPU:-$(printf '%s\n' "$PROFILE" | awk -F': ' '/Chip|Processor Name/{print $2; exit}')}" 'Processor'
	add_hw cores "$(sysctl -n hw.ncpu 2>/dev/null)" 'Processor cores'
	add_hw arch "$(uname -m)" 'Processor type'
	MEM=$(sysctl -n hw.memsize 2>/dev/null)
	case "$MEM" in ''|*[!0-9]*) ;; *) add_hw memory "$(( MEM / 1073741824 )) GB" 'Memory' ;; esac
	add_hw storage "$(diskutil info / 2>/dev/null | awk -F': *' '/Container Total Space|Disk Size/{split($2, a, " "); print a[1] " " a[2]; exit}')" 'Disk'
	add_hw gpu "$(system_profiler SPDisplaysDataType 2>/dev/null | awk -F': ' '/Chipset Model/{print $2; exit}')" 'Graphics'
	add_hw firmware "$(printf '%s\n' "$PROFILE" | awk -F': ' '/System Firmware Version|Boot ROM Version/{print $2; exit}')" 'Firmware'
	# the security chip: built into Apple's own processors, a T2 chip on the Intel Macs that have one
	if [ "$(uname -m)" = arm64 ]; then add_hw tpm 'Secure Enclave (Apple processor)' 'Security chip'
	elif system_profiler SPiBridgeDataType 2>/dev/null | grep -q 'T2'; then add_hw tpm 'Secure Enclave (Apple T2)' 'Security chip'
	else add_hw tpm 'None found' 'Security chip'; fi
	SERIAL=$(ioreg -c IOPlatformExpertDevice -d 2 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/{print $(NF-1); exit}')
	OS="macOS $(sw_vers -productVersion 2>/dev/null)"
	# the hardware address of each port (Wi-Fi's private address per network is not this one)
	networksetup -listallhardwareports 2>/dev/null | awk -F': ' '/^Hardware Port/{p=$2} /^Device/{d=$2} /^Ethernet Address/{print p "|" d "|" $2}' > "${TMPDIR:-/tmp}/hcc.$$"
	while IFS='|' read -r port dev mac; do
		case "$mac" in ??:??:??:??:??:??) add_adapter "$port ($dev)" "$mac" "$mac" "$port" ;; esac
	done < "${TMPDIR:-/tmp}/hcc.$$"
	rm -f "${TMPDIR:-/tmp}/hcc.$$"
	;;
*)
	PLATFORM=linux
	HOST=$(hostname 2>/dev/null || cat /etc/hostname)
	MAKER=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)
	MODEL="$(cat /sys/class/dmi/id/product_name 2>/dev/null) $(cat /sys/class/dmi/id/product_version 2>/dev/null)"
	SERIAL=$(cat /sys/class/dmi/id/product_serial 2>/dev/null)
	OS=$( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-Linux}")
	case "$(cat /sys/class/dmi/id/chassis_type 2>/dev/null)" in
	8|9|10|11|12|14|18|21|31|32) add_hw form Laptop 'Kind' ;;
	30) add_hw form Tablet 'Kind' ;;
	13) add_hw form 'All in one' 'Kind' ;;
	35|36) add_hw form 'Mini PC' 'Kind' ;;
	3|4|5|6|7|15|16) add_hw form Desktop 'Kind' ;;
	17|23|28) add_hw form Server 'Kind' ;;
	esac
	add_hw sku "$(cat /sys/class/dmi/id/product_sku 2>/dev/null)" 'Product number'
	add_hw cpu "$(awk -F': ' '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null)" 'Processor'
	add_hw cores "$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)" 'Processor cores'
	add_hw arch "$(uname -m)" 'Processor type'
	add_hw memory "$(awk '/^MemTotal/{printf "%d GB", ($2 + 524288) / 1048576}' /proc/meminfo 2>/dev/null)" 'Memory'
	command -v lsblk > /dev/null 2>&1 && add_hw storage "$(lsblk -d -n -b -o TYPE,SIZE,MODEL 2>/dev/null | awk '$1 == "disk" && $2 > 0 {m = ""; for (i = 3; i <= NF; i++) m = m " " $i; printf "%s%d GB%s", (n++ ? "; " : ""), $2 / 1000000000, m}')" 'Disks'
	command -v lspci > /dev/null 2>&1 && add_hw gpu "$(lspci 2>/dev/null | awk -F': ' '/VGA compatible|3D controller|Display controller/{print $2; exit}')" 'Graphics'
	add_hw board "$(cat /sys/class/dmi/id/board_vendor 2>/dev/null) $(cat /sys/class/dmi/id/board_name 2>/dev/null)" 'Motherboard'
	add_hw firmware "$(cat /sys/class/dmi/id/bios_vendor 2>/dev/null) $(cat /sys/class/dmi/id/bios_version 2>/dev/null) $(cat /sys/class/dmi/id/bios_date 2>/dev/null)" 'Firmware'
	if [ -e /sys/class/tpm/tpm0 ]; then add_hw tpm "TPM $(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null)" 'Security chip'
	else add_hw tpm 'None found' 'Security chip'; fi
	for d in /sys/class/net/*; do
		[ -e "$d/device" ] || continue          # only adapters that are hardware
		n=$(basename "$d")
		mac=$(cat "$d/address" 2>/dev/null)
		perm=''
		command -v ethtool > /dev/null 2>&1 && perm=$(ethtool -P "$n" 2>/dev/null | awk '{print $NF}')
		[ "$perm" = "00:00:00:00:00:00" ] && perm=''
		kind=Ethernet
		[ -d "$d/wireless" ] && kind=Wi-Fi
		add_adapter "$n" "$mac" "$perm" "$kind"
	done
	;;
esac

# How this computer is protected: each part read on its own, and left out when it can't be read
POSTURE=''
P_SHOWN=''
add_posture() { # key value label
	[ -n "$2" ] || return 0
	POSTURE="$POSTURE${POSTURE:+,}\"$1\":$(js "$2")"
	P_SHOWN="$P_SHOWN
  $3: $2"
}
if [ "$PLATFORM" = macos ]; then
	add_posture os_version "$(sw_vers -productVersion 2>/dev/null)" 'Version'
	case "$(fdesetup status 2>/dev/null)" in
	*'FileVault is On'*) add_posture encryption yes 'Disk encrypted (FileVault)' ;;
	*'FileVault is Off'*) add_posture encryption no 'Disk encrypted (FileVault)' ;;
	esac
	# asks for the password after sleep or the screen saver, and how soon
	case "$(sysadminctl -screenLock status 2>&1)" in
	*'screenLock is off'*) add_posture screen_lock no 'Asks for the password' ;;
	*'screenLock delay is immediate'*) add_posture screen_lock yes 'Asks for the password' ;;
	*'screenLock delay is '*) add_posture screen_lock yes 'Asks for the password' ;;
	esac
	IDLE=$(defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)
	# 0: it never locks by itself
	case "$IDLE" in ''|*[!0-9]*) ;; *) add_posture idle_lock "$(( (IDLE + 59) / 60 ))" 'Locks itself after (minutes)' ;; esac
	case "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)" in
	*enabled*|*'State = 1'*|*'State = 2'*) add_posture firewall yes 'Firewall on' ;;
	*disabled*|*'State = 0'*) add_posture firewall no 'Firewall on' ;;
	esac
	# the Mac's own protection against bad programs: Gatekeeper, with XProtect behind it
	case "$(spctl --status 2>/dev/null)" in
	*'assessments enabled'*)
		add_posture antivirus yes 'Protection against bad programs'
		# XProtect's definitions: their version, and when Apple last sent new ones (it does every few weeks)
		XP=/Library/Apple/System/Library/CoreServices/XProtect.bundle
		XV=$(defaults read "$XP/Contents/Info" CFBundleShortVersionString 2>/dev/null)
		XM=$(stat -f %m "$XP/Contents/Info.plist" 2>/dev/null)
		case "$XV$XM" in
		''|*[!0-9.]*) add_posture antivirus_name 'Gatekeeper and XProtect' 'Protection' ;;
		*)
			add_posture antivirus_name "Gatekeeper and XProtect $XV ($(date -r "${XM:-0}" +%Y-%m-%d 2>/dev/null))" 'Protection'
			case "$XM" in
			''|*[!0-9]*) ;;
			*) if [ $(( $(date +%s) - XM )) -gt $(( 60 * 86400 )) ]; then add_posture signatures no 'Protection up to date'; else add_posture signatures yes 'Protection up to date'; fi ;;
			esac ;;
		esac ;;
	*'assessments disabled'*) add_posture antivirus no 'Protection against bad programs' ;;
	esac
	case "$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null)" in
	1) add_posture updates auto 'Updates' ;;
	0) add_posture updates off 'Updates' ;;
	esac
else
	add_posture os_version "$( . /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-}" | tr -cd '0-9.')" 'Version'
	# the disk the system is on is encrypted when it sits on a crypt device
	if command -v lsblk > /dev/null 2>&1; then
		ROOT_SRC=$(findmnt -n -o SOURCE / 2>/dev/null)
		if [ -n "$ROOT_SRC" ]; then
			case "$(lsblk -s -n -o TYPE "$ROOT_SRC" 2>/dev/null)" in
			*crypt*) add_posture encryption yes 'Disk encrypted' ;;
			?*) add_posture encryption no 'Disk encrypted' ;;
			esac
		fi
	fi
	if command -v gsettings > /dev/null 2>&1; then
		case "$(gsettings get org.gnome.desktop.screensaver lock-enabled 2>/dev/null)" in
		true) add_posture screen_lock yes 'Locks the screen' ;;
		false) add_posture screen_lock no 'Locks the screen' ;;
		esac
		IDLE=$(gsettings get org.gnome.desktop.session idle-delay 2>/dev/null | tr -cd '0-9')
		case "$IDLE" in '') ;; *) add_posture idle_lock "$(( (IDLE + 59) / 60 ))" 'Locks itself after (minutes)' ;; esac
	fi
	if command -v ufw > /dev/null 2>&1 && [ -r /etc/ufw/ufw.conf ]; then
		case "$(sed -n 's/^ENABLED=//p' /etc/ufw/ufw.conf)" in
		yes) add_posture firewall yes 'Firewall on' ;;
		no) add_posture firewall no 'Firewall on' ;;
		esac
	elif command -v systemctl > /dev/null 2>&1; then
		for unit in firewalld nftables; do
			if [ "$(systemctl is-active "$unit" 2>/dev/null)" = active ]; then add_posture firewall yes 'Firewall on'; break; fi
		done
	fi
	if [ -r /etc/apt/apt.conf.d/20auto-upgrades ]; then
		case "$(sed -n 's/^APT::Periodic::Unattended-Upgrade "\([0-9]*\)".*/\1/p' /etc/apt/apt.conf.d/20auto-upgrades)" in
		''|0) add_posture updates off 'Updates' ;;
		*) add_posture updates auto 'Updates' ;;
		esac
	elif command -v systemctl > /dev/null 2>&1 && [ "$(systemctl is-enabled dnf-automatic.timer 2>/dev/null)" = enabled ]; then
		add_posture updates auto 'Updates'
	fi
fi
SHOWN="$H_SHOWN$SHOWN$P_SHOWN"

# What is installed on this computer, one line a thing: kind, name, version, publisher, "yes" for a
# part of the system, the day it came, where (a browser), what of the web it may read, its own name.
# Sent only when the server says this computer is the organization's. Of a browser only the
# extensions' own description files are read, never its history, passwords or settings.
UHOME="$HOME"
[ -n "${SUDO_USER:-}" ] && UHOME="$(eval echo "~$SUDO_USER")"
list_software() {
	if [ "$PLATFORM" = macos ]; then
		for a in /Applications/*.app /Applications/Utilities/*.app "$UHOME"/Applications/*.app; do
			[ -d "$a" ] || continue
			printf 'program\t%s\t%s\t\t\t\t\t\t%s\n' "$(basename "$a" .app)" "$(defaults read "$a/Contents/Info" CFBundleShortVersionString 2>/dev/null | head -1)" "$(defaults read "$a/Contents/Info" CFBundleIdentifier 2>/dev/null | head -1)"
		done
		return
	fi
	if command -v dpkg-query > /dev/null 2>&1; then
		{ apt-mark showmanual 2>/dev/null | sed 's/^/manual\t/'
		dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\n' 2>/dev/null; } |
			awk -F'\t' '$1 == "manual" {sub(/:.*/, "", $2); m[$2] = 1; next} $1 ~ /^.i/ {sub(/ *<.*/, "", $4); print "program\t" $2 "\t" $3 "\t" $4 "\t" ($2 in m ? "" : "yes") "\t\t\t\t" $2}'
	elif command -v rpm > /dev/null 2>&1; then
		rpm -qa --qf 'program\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t\t\t\t\t%{NAME}\n' 2>/dev/null
	elif command -v pacman > /dev/null 2>&1; then
		{ pacman -Qeq 2>/dev/null | sed 's/^/manual /'; pacman -Q 2>/dev/null; } |
			awk '$1 == "manual" {m[$2] = 1; next} {print "program\t" $1 "\t" $2 "\t\t" ($1 in m ? "" : "yes") "\t\t\t\t" $1}'
	fi
	command -v snap > /dev/null 2>&1 && snap list 2>/dev/null |
		awk 'NR > 1 {print "store\t" $1 "\t" $2 "\t" $5 "\t" ($NF ~ /base|snapd|core/ ? "yes" : "") "\t\t\t\tsnap:" $1}'
	command -v flatpak > /dev/null 2>&1 && flatpak list --app --columns=name,version,application 2>/dev/null |
		awk -F'\t' '{print "store\t" $1 "\t" $2 "\t\t\t\t\t\tflatpak:" $3}'
	command -v python3 > /dev/null 2>&1 && python3 - "$UHOME" 2>/dev/null <<'PY'
import glob, json, os, re, sys
home = sys.argv[1]
def reach(rules):
    s = [r for r in rules if isinstance(r, str) and (r == '<all_urls>' or '://' in r)]
    return 'all' if any(re.match(r'(<all_urls>|(\*|https?|http\*)://\*/)', r) for r in s) else 'some' if s else 'none'
def read(p):
    with open(p, encoding='utf-8-sig') as f:
        return json.load(f)
def out(name, version, browser, access, ref):
    print('\t'.join(re.sub(r'\s+', ' ', str(x or '')) for x in ('extension', name or ref, version, '', '', '', browser, access, ref)))
for browser, base in (('Chrome', '.config/google-chrome'), ('Chromium', '.config/chromium'), ('Chromium', 'snap/chromium/common/chromium'),
                      ('Brave', '.config/BraveSoftware/Brave-Browser'), ('Edge', '.config/microsoft-edge'), ('Vivaldi', '.config/vivaldi')):
    for e in glob.glob(os.path.join(glob.escape(os.path.join(home, base)), '*', 'Extensions', '*')):
        if not re.fullmatch('[a-p]{32}', os.path.basename(e)):
            continue
        try:
            d = max(glob.glob(os.path.join(glob.escape(e), '*', 'manifest.json')), key=os.path.getmtime)
            m = read(d)
            if 'theme' in m:
                continue
            name = str(m.get('name') or '')
            k = re.fullmatch('__MSG_(.+)__', name)
            if k:
                try:
                    t = read(os.path.join(os.path.dirname(d), '_locales', str(m.get('default_locale')), 'messages.json'))
                    name = {a.lower(): b for a, b in t.items()}[k[1].lower()]['message']
                except (OSError, ValueError, KeyError):
                    name = ''
            rules = list(m.get('permissions') or []) + list(m.get('host_permissions') or [])
            for c in m.get('content_scripts') or []:
                rules += c.get('matches') or []
            out(name, m.get('version'), browser, reach(rules), os.path.basename(e))
        except (OSError, ValueError, TypeError, AttributeError):
            continue
for base in ('.mozilla/firefox', 'snap/firefox/common/.mozilla/firefox', '.config/mozilla/firefox'):
    for p in glob.glob(os.path.join(glob.escape(os.path.join(home, base)), '*', 'extensions.json')):
        try:
            for a in read(p).get('addons') or []:
                if a.get('type') == 'extension' and not re.match('app-(builtin|system)', str(a.get('location'))):
                    out((a.get('defaultLocale') or {}).get('name'), a.get('version'), 'Firefox', reach((a.get('userPermissions') or {}).get('origins') or []), a.get('id'))
        except (OSError, ValueError, TypeError, AttributeError):
            continue
PY
}
SOFTWARE=$(list_software | tr -d '\000-\010\013-\037' | head -5000)
software_count() { printf '%s\n' "$SOFTWARE" | awk -F'\t' -v k="$1" '$1 == k {n++} END {print n + 0}'; }
# the list as JSON, short names for its parts
software_json() {
	printf '%s\n' "$SOFTWARE" | sed 's/\\/\\\\/g; s/"/\\"/g' | awk -F'\t' '
		$1 == "extension" {e = e (e == "" ? "" : ",") "{\"n\":\"" $2 "\",\"v\":\"" $3 "\",\"b\":\"" $7 "\",\"a\":\"" $8 "\",\"r\":\"" $9 "\"}"; next}
		$1 != "" {p = p (p == "" ? "" : ",") "{\"k\":\"" $1 "\",\"n\":\"" $2 "\",\"v\":\"" $3 "\",\"p\":\"" $4 "\",\"s\":\"" $5 "\",\"i\":\"" $6 "\",\"r\":\"" $9 "\"}"}
		END {print "\"programs\":[" p "],\"extensions\":[" e "]"}'
}
send_software() { # user id secret
	{ printf '{"action":"programs","user":%s,"id":%s,"secret":%s,' "$(js "$1")" "$(js "$2")" "$(js "$3")"; software_json; printf '}'; } |
		curl -sS -X POST -H 'Content-Type: application/json' --data-binary @- "$SERVER/device-check/" 2>/dev/null
}

# The daily check: whether it is on, turning it on, turning it off
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
UNITS="$HOME/.config/systemd/user"
scheduled() {
	if [ "$PLATFORM" = macos ]; then [ -f "$PLIST" ]
	else [ -f "$UNITS/$UNIT.timer" ] || crontab -l 2>/dev/null | grep -qF "$COPY"; fi
}
schedule_on() {
	mkdir -p "$DIR" || return 1
	curl -fsSL "$SERVER/device-check/?script=unix" -o "$COPY.new" && mv "$COPY.new" "$COPY" || return 1
	chmod 700 "$COPY"
	# once a day at a time of its own
	NOW=$(date +%s)
	HH=$(( NOW % 9 + 9 )); MM=$(( NOW / 9 % 60 ))
	if [ "$PLATFORM" = macos ]; then
		mkdir -p "$HOME/Library/LaunchAgents" || return 1
		cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$COPY</string><string>--auto</string></array>
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>$HH</integer><key>Minute</key><integer>$MM</integer></dict>
<key>RunAtLoad</key><true/>
</dict></plist>
EOF
		launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null
		launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null || launchctl load "$PLIST" 2>/dev/null
	elif command -v systemctl > /dev/null 2>&1 && systemctl --user show-environment > /dev/null 2>&1; then
		mkdir -p "$UNITS" || return 1
		printf '[Unit]\nDescription=Computer check for %s\n\n[Service]\nType=oneshot\nExecStart=/bin/sh "%s" --auto\n' "$SERVER" "$COPY" > "$UNITS/$UNIT.service"
		printf '[Unit]\nDescription=Computer check for %s, once a day\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=4h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' "$SERVER" > "$UNITS/$UNIT.timer"
		systemctl --user daemon-reload && systemctl --user enable --now "$UNIT.timer" > /dev/null 2>&1
	elif command -v crontab > /dev/null 2>&1; then
		{ crontab -l 2>/dev/null | grep -vF "$COPY"; echo "$MM $HH * * * /bin/sh '$COPY' --auto > /dev/null 2>&1"; } | crontab -
	else
		return 1
	fi
}
schedule_off() {
	if [ "$PLATFORM" = macos ]; then
		launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || launchctl unload "$PLIST" 2>/dev/null
		rm -f "$PLIST"
	else
		if [ -f "$UNITS/$UNIT.timer" ]; then
			systemctl --user disable --now "$UNIT.timer" > /dev/null 2>&1
			rm -f "$UNITS/$UNIT.timer" "$UNITS/$UNIT.service"
			systemctl --user daemon-reload 2>/dev/null
		fi
		if crontab -l 2>/dev/null | grep -qF "$COPY"; then crontab -l 2>/dev/null | grep -vF "$COPY" | crontab -; fi
	fi
	rm -f "$COPY"
}

S_USER=''; S_ID=''; S_SECRET=''
[ -f "$STATE" ] && . "$STATE"
WHO=${S_USER:-$FOR_USER}
SCHED=''; WAS=''; WANT=''
if [ -n "$AUTO" ]; then
	[ -n "$S_ID" ] || exit 0
	SCHED=yes
else
	if [ -z "$S_ID" ] && [ -z "$CODE" ]; then
		echo 'This computer is not registered yet. Get a code in the security dashboard (Devices, Enroll a device, Computer) and run the command it shows.'
		exit 1
	fi

	printf '\nThis will be sent to %s for the account %s\n' "$SERVER" "$WHO"
	printf '  Name:    %s\n  Maker:   %s\n  Model:   %s\n  Serial:  %s\n  System:  %s%s\n\n' "$HOST" "$MAKER" "$MODEL" "${SERIAL:-(run with sudo to include it)}" "$OS" "$SHOWN"
	printf 'Only if this computer belongs to the organization, and never from a personal one:\n  Names and versions of %s programs, %s apps from a store and %s browser extensions\n\n' "$(software_count program)" "$(software_count store)" "$(software_count extension)"
	while :; do
		if [ -n "$S_ID" ]; then printf 'Check this computer in again? (y/N, or l to list the programs) '; else printf 'Register this computer? (y/N, or l to list the programs) '; fi
		tty_read
		case "$REPLY" in l|L|list) printf '%s\n' "$SOFTWARE" | awk -F'\t' '$1 != "" {print "  " ($7 != "" ? $7 " extension: " : "") $2 "  " $3}' ;; *) break ;; esac
	done
	case "$REPLY" in y|Y|yes|YES) ;; *) echo 'Nothing was sent.'; exit 0 ;; esac
	# the daily check belongs to the person, not to root: with sudo it is left as it is
	if [ -z "${SUDO_USER:-}" ]; then
		if scheduled; then
			WAS=1
			printf 'It checks in by itself every day. Keep that? (Y/n) '
			tty_read
			case "$REPLY" in n|N|no|NO) WANT='' ;; *) WANT=1 ;; esac
		else
			printf 'Check in by itself every day from now on? (y/N) '
			tty_read
			case "$REPLY" in y|Y|yes|YES) WANT=1 ;; esac
		fi
		if [ -n "$WANT" ]; then SCHED=yes; else SCHED=no; fi
	fi
fi

INFO="{\"host\":$(js "$HOST"),\"maker\":$(js "$MAKER"),\"model\":$(js "$MODEL"),\"serial\":$(js "$SERIAL"),\"os\":$(js "$OS"),\"platform\":\"$PLATFORM\",\"agent\":\"sh/5\",\"scheduled\":\"$SCHED\",\"adapters\":[$ADAPTERS],\"posture\":{$POSTURE},\"hardware\":{$HARDWARE}}"

if [ -n "$S_ID" ]; then
	BODY="{\"action\":\"check\",\"user\":$(js "$S_USER"),\"id\":$(js "$S_ID"),\"secret\":$(js "$S_SECRET"),\"info\":$INFO}"
else
	BODY="{\"action\":\"register\",\"code\":$(js "$CODE"),\"info\":$INFO}"
fi
post() { printf '%s' "$1" | curl -sS -X POST -H 'Content-Type: application/json' --data-binary @- "$SERVER/device-check/" 2>/dev/null; }
ANSWER=$(post "$BODY")
WANT_LIST=$(field "$ANSWER" WANT)
if [ -n "$AUTO" ]; then
	[ "$WANT_LIST" = yes ] && send_software "$S_USER" "$S_ID" "$S_SECRET" > /dev/null
	exit 0
fi
ERR=$(field "$ANSWER" error)
if [ -n "$S_ID" ] && printf '%s' "$ERR" | grep -qE "not registered|doesn't exist"; then
	# the server no longer has this registration (the computer or its account was removed or
	# renamed): keep the old file beside it, never delete it, and register again with a code
	ASIDE="$STATE.old-$(date +%Y%m%d-%H%M%S)"
	mv "$STATE" "$ASIDE"
	echo "The server no longer knows this computer's registration (made for the account $S_USER): the computer or its account was removed or renamed there. The old registration was kept as $ASIDE."
	if [ -z "$CODE" ]; then
		echo 'To register it again, get a code in the security dashboard (Devices, Enroll a device, Computer) and run the command it shows.'
		exit 1
	fi
	echo 'Registering it again with the code.'
	S_USER=''; S_ID=''; S_SECRET=''
	ANSWER=$(post "{\"action\":\"register\",\"code\":$(js "$CODE"),\"info\":$INFO}")
	WANT_LIST=$(field "$ANSWER" WANT)
	ERR=$(field "$ANSWER" error)
fi
if [ -n "$ERR" ] || [ -z "$(field "$ANSWER" ok)" ]; then
	echo "The server refused it: ${ERR:-$ANSWER}"
	exit 1
fi
if [ -n "$S_ID" ]; then
	echo 'Checked in.'
	N_USER=$S_USER; N_ID=$S_ID; N_SECRET=$S_SECRET
else
	N_USER=$(field "$ANSWER" USER); N_ID=$(field "$ANSWER" ID); N_SECRET=$(field "$ANSWER" SECRET)
	umask 077
	mkdir -p "$DIR"
	printf "S_USER='%s'\nS_ID='%s'\nS_SECRET='%s'\n" "$(field "$ANSWER" USER)" "$(field "$ANSWER" ID)" "$(field "$ANSWER" SECRET)" > "$STATE"
	[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$DIR" 2>/dev/null
	echo "Registered to $(field "$ANSWER" USER). Run this again at any time to check in."
fi
if [ "$WANT_LIST" = yes ]; then
	if [ -n "$(field "$(send_software "$N_USER" "$N_ID" "$N_SECRET")" ok)" ]; then echo 'This computer belongs to the organization: the list of its programs was sent too.'
	else echo 'The list of programs could not be sent.'; fi
fi
if [ -n "$WANT" ]; then
	if schedule_on; then echo 'It will check in by itself every day. Run this again and answer no to stop that.'
	else echo 'The daily check could not be set on this computer.'; fi
elif [ -n "$WAS" ]; then
	schedule_off
	echo 'It no longer checks in by itself.'
fi
