#!/bin/sh
# HestiaCP computer check (macOS and Linux). Reads this computer's name, maker, model, serial
# number, system and the hardware (MAC) addresses of its network adapters, shows them, and with
# your consent registers the computer to your account on __SERVER__ (or checks it in again).
# Nothing is installed and nothing runs in the background; the secret that lets this computer
# check in again is kept in ~/.config/hestia-computer-check (only you can read it). Run again at
# any time to check in; delete that folder to forget the registration. On Linux the serial number
# can only be read as root: run it with sudo to include it.
set -u
SERVER='__SERVER__'
CODE='__CODE__'
FOR_USER='__USER__'
DIR="${HOME:-/tmp}/.config/hestia-computer-check"
STATE="$DIR/$(printf '%s' "$SERVER" | sed 's#^https://##; s#[^A-Za-z0-9.-]#_#g').conf"
[ -n "${SUDO_USER:-}" ] && DIR="$(eval echo "~$SUDO_USER")/.config/hestia-computer-check" && STATE="$DIR/$(basename "$STATE")"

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

case "$(uname -s)" in
Darwin)
	PLATFORM=macos
	HOST=$(scutil --get ComputerName 2>/dev/null || hostname)
	MAKER=Apple
	MODEL="$(system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/Model Name/{print $2; exit}') ($(sysctl -n hw.model 2>/dev/null))"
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

INFO="{\"host\":$(js "$HOST"),\"maker\":$(js "$MAKER"),\"model\":$(js "$MODEL"),\"serial\":$(js "$SERIAL"),\"os\":$(js "$OS"),\"platform\":\"$PLATFORM\",\"agent\":\"sh/1\",\"adapters\":[$ADAPTERS]}"

S_USER=''; S_ID=''; S_SECRET=''
[ -f "$STATE" ] && . "$STATE"
WHO=${S_USER:-$FOR_USER}
if [ -z "$S_ID" ] && [ -z "$CODE" ]; then
	echo 'This computer is not registered yet. Get a code in the security dashboard (Devices, Register a computer) and use the command it shows.'
	exit 1
fi

printf '\nThis will be sent to %s for the account %s\n' "$SERVER" "$WHO"
printf '  Name:    %s\n  Maker:   %s\n  Model:   %s\n  Serial:  %s\n  System:  %s%s\n\n' "$HOST" "$MAKER" "$MODEL" "${SERIAL:-(run with sudo to include it)}" "$OS" "$SHOWN"
if [ -n "$S_ID" ]; then printf 'Check this computer in again? (y/N) '; else printf 'Register this computer? (y/N) '; fi
tty_read
case "$REPLY" in y|Y|yes|YES) ;; *) echo 'Nothing was sent.'; exit 0 ;; esac

if [ -n "$S_ID" ]; then
	BODY="{\"action\":\"check\",\"user\":$(js "$S_USER"),\"id\":$(js "$S_ID"),\"secret\":$(js "$S_SECRET"),\"info\":$INFO}"
else
	BODY="{\"action\":\"register\",\"code\":$(js "$CODE"),\"info\":$INFO}"
fi
ANSWER=$(printf '%s' "$BODY" | curl -sS -X POST -H 'Content-Type: application/json' --data-binary @- "$SERVER/device-check/")
ERR=$(field "$ANSWER" error)
if [ -n "$ERR" ] || [ -z "$(field "$ANSWER" ok)" ]; then
	echo "The server refused it: ${ERR:-$ANSWER}"
	exit 1
fi
if [ -n "$S_ID" ]; then
	echo 'Checked in.'
else
	umask 077
	mkdir -p "$DIR"
	printf "S_USER='%s'\nS_ID='%s'\nS_SECRET='%s'\n" "$(field "$ANSWER" USER)" "$(field "$ANSWER" ID)" "$(field "$ANSWER" SECRET)" > "$STATE"
	[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$DIR" 2>/dev/null
	echo "Registered to $(field "$ANSWER" USER). Run this again at any time to check in."
fi
