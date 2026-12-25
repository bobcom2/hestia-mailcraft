#!/bin/bash
# CrowdSec for the panel's SECURITY menu: install CrowdSec with its firewall bouncer and the
# nginx bans, and fit them to HestiaCP. Run as root, from the directory this file is in.
# install.sh runs it (unless --no-crowdsec); it can also be run alone, and again at any time:
#
#   ./crowdsec.sh
#
# Each part is done only when it isn't so already:
#  - CrowdSec, crowdsec-firewall-bouncer-iptables and crowdsec-custom-bouncer, from CrowdSec's own
#    package repository (packagecloud.io). The package's setup picks collections for the services
#    it finds.
#  - The hub: cscli 1.8 and before download from cdn-hub.crowdsec.net, which answers 403 to
#    everything; they are pointed at the same hub on GitHub (/etc/crowdsec/config.yaml.local).
#  - Bans for the time-based SSH scenarios (crowdsecurity/ssh-time-based-bf and its _user-enum),
#    which the hub defines as reports only.
#  - HestiaCP's logs: panel logins (LearningSpot/hestiacp), the web domains' access logs with the
#    HTTP collections, and the Dovecot and Exim logs (HestiaCP's own files, not syslog).
#  - Bans in nginx too (cs-nginx-ban.sh, through the custom bouncer), so that they reach visitors
#    who come through Cloudflare, whose own addresses are all the firewall sees.
#  - HestiaCP's firewall: at boot it loads its saved rules without CrowdSec's (their ipsets don't
#    exist yet, which made the whole restore fail), and a rebuild of its rules restarts the
#    bouncer, which puts its chain back.
# CrowdSec itself is restarted only when its configuration changed: each start signs in to
# CrowdSec's Central API, which bans servers that sign in too often.

set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FILES="$HERE/files"
HESTIA=${HESTIA:-/usr/local/hestia}
backup=/root/hestia-mailcraft-backup

say() { echo "==> $*"; }
note() { echo "    $*"; }
fail() {
	echo "ERROR: $*" >&2
	exit 1
}

[ "$(id -u)" = '0' ] || fail "run as root"
[ -f "$FILES/usr/local/bin/cs-nginx-ban.sh" ] || fail "run from the directory of the kit"
[ -f "$HESTIA/conf/hestia.conf" ] || fail "HestiaCP isn't installed here"
# shellcheck disable=SC1091
source "$HESTIA/conf/hestia.conf"
mkdir -p "$backup"

# One file of the kit into place, when it differs: put FROM TO MODE (true when it was changed)
put() {
	if [ -f "$2" ] && cmp -s "$FILES/$1" "$2"; then
		return 1
	fi
	install -D -m "$3" -o root -g root "$FILES/$1" "$2"
}

restart_crowdsec=no   # its acquisition, hub or collections changed
restart_custom=no     # the custom bouncer's configuration changed

# cscli 1.8 and before download the hub from cdn-hub.crowdsec.net, which answers 403 now: point
# them at the same hub on GitHub (only when the old address fails, the copy answers, and nothing
# else was set)
hub_fix() {
	local conf=/etc/crowdsec/config.yaml.local cscli_bin
	grep -qs "__hub_url_template__" "$conf" && return 0
	cscli_bin=$(command -v cscli 2> /dev/null)
	if [ -n "$cscli_bin" ] && command -v strings > /dev/null && ! strings "$cscli_bin" | grep -q "cdn-hub.crowdsec.net"; then
		return 0
	fi
	[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 https://cdn-hub.crowdsec.net/crowdsecurity/master/.index.json)" = "403" ] || return 0
	[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 https://raw.githubusercontent.com/crowdsecurity/hub/master/.index.json)" = "200" ] || return 0
	note "CrowdSec's hub moved: collections come from its copy on GitHub ($conf)"
	mkdir -p /etc/crowdsec
	[ -f "$conf" ] && cp -p "$conf" "$backup/crowdsec-config.yaml.local"
	if grep -qs "^cscli:" "$conf"; then
		sed -i "/^cscli:/a\  __hub_url_template__: https://raw.githubusercontent.com/crowdsecurity/hub/%s/%s" "$conf"
	else
		printf 'cscli:\n  __hub_url_template__: https://raw.githubusercontent.com/crowdsecurity/hub/%%s/%%s\n' >> "$conf"
	fi
	restart_crowdsec=yes
}

say "CrowdSec: the packages"
packages="crowdsec crowdsec-firewall-bouncer-iptables crowdsec-custom-bouncer"
missing=""
for p in $packages; do
	dpkg-query -W -f '${Status}' "$p" 2> /dev/null | grep -q "install ok installed" || missing="$missing $p"
done
# The hub address first: the package's own setup downloads collections as it installs
hub_fix
if [ -n "$missing" ]; then
	if [ ! -f /etc/apt/sources.list.d/crowdsec_crowdsec.list ]; then
		note "CrowdSec's package repository (packagecloud.io)"
		key=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
		install -d -m 755 /etc/apt/keyrings
		if ! curl -fsSL --max-time 60 https://packagecloud.io/crowdsec/crowdsec/gpgkey | gpg --dearmor > "$key.new" || [ ! -s "$key.new" ]; then
			rm -f "$key.new"
			fail "CrowdSec's signing key couldn't be downloaded (the server needs to reach packagecloud.io)"
		fi
		mv -f "$key.new" "$key"
		chmod 644 "$key"
		echo "deb [signed-by=$key] https://packagecloud.io/crowdsec/crowdsec/any/ any main" > /etc/apt/sources.list.d/crowdsec_crowdsec.list
	fi
	note "installing:$missing"
	apt-get update -qq > /dev/null 2>&1
	# shellcheck disable=SC2086
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $missing > /dev/null || fail "CrowdSec couldn't be installed (apt-get install$missing)"
	restart_crowdsec=yes
else
	note "installed already: CrowdSec $(cscli version 2>&1 | awk '/^version:/ {print $2}')"
fi
command -v cscli > /dev/null || fail "cscli is missing after the install"
hub_fix

say "CrowdSec: HestiaCP's logs and collections"
put etc/crowdsec/acquis.d/hestiacp.yaml /etc/crowdsec/acquis.d/hestiacp.yaml 644 && restart_crowdsec=yes
# The web domains' access logs are in HestiaCP's own folder, which the package's setup doesn't know
if [ "${WEB_SYSTEM:-}" = 'apache2' ]; then
	domains=/var/log/apache2/domains type=apache2
else
	domains=/var/log/nginx/domains type=nginx
fi
if ! grep -rqsF "$domains/" /etc/crowdsec/acquis.yaml /etc/crowdsec/acquis.d/; then
	printf -- '---\nfilenames:\n  - %s/*.log\nlabels:\n  type: %s\n' "$domains" "$type" > /etc/crowdsec/acquis.d/hestia-domains.yaml
	note "reading the web domains' logs ($domains)"
	restart_crowdsec=yes
fi
# The mail logs: HestiaCP's own files, which the package's setup doesn't know
if [ -n "${IMAP_SYSTEM:-}${MAIL_SYSTEM:-}" ]; then
	put etc/crowdsec/acquis.d/hestia-mail.yaml /etc/crowdsec/acquis.d/hestia-mail.yaml 644 && note "reading the Dovecot and Exim logs" && restart_crowdsec=yes
fi
want="crowdsecurity/linux crowdsecurity/sshd LearningSpot/hestiacp crowdsecurity/base-http-scenarios crowdsecurity/http-cve crowdsecurity/whitelist-good-actors crowdsecurity/nginx"
[ "${WEB_SYSTEM:-}" = 'apache2' ] && want="$want crowdsecurity/apache2"
[ "${FTP_SYSTEM:-}" = 'vsftpd' ] && want="$want crowdsecurity/vsftpd"
[[ "${IMAP_SYSTEM:-}" =~ dovecot ]] && want="$want crowdsecurity/dovecot"
[[ "${MAIL_SYSTEM:-}" =~ exim ]] && want="$want crowdsecurity/exim"
have=$(cscli collections list -o raw 2> /dev/null | tail -n +2 | cut -d, -f1)
todo=""
for c in $want; do
	echo "$have" | grep -qxF "$c" || todo="$todo $c"
done
if [ -n "$todo" ]; then
	note "collections:$todo"
	cscli hub update > /dev/null 2>&1
	# shellcheck disable=SC2086
	cscli collections install $todo > /dev/null 2>&1 || note "(some couldn't be installed: cscli collections install$todo)"
	restart_crowdsec=yes
fi

# Bans for the time-based SSH scenarios too: the hub defines them as reports only
# ("remediation: false"), so the default profiles never ban for them. A profile of ours comes
# first in profiles.yaml (CrowdSec reads only that one file), checked before CrowdSec restarts.
profiles=/etc/crowdsec/profiles.yaml
if [ -f "$profiles" ] && ! grep -q "name: hestia_ssh_time_based_bf" "$profiles"; then
	cp -p "$profiles" "$backup/crowdsec-profiles.yaml"
	cat "$FILES/etc/crowdsec/profiles.hestia.yaml" "$backup/crowdsec-profiles.yaml" > "$profiles.new"
	chmod 644 "$profiles.new"
	mv -f "$profiles.new" "$profiles"
	if crowdsec -c /etc/crowdsec/config.yaml -t > /dev/null 2>&1; then
		note "the time-based SSH scenarios ban too (4 hours)"
		restart_crowdsec=yes
	else
		cp -p "$backup/crowdsec-profiles.yaml" "$profiles"
		note "(CrowdSec refused the profile for the time-based SSH scenarios: $profiles was put back)"
	fi
fi

say "CrowdSec: bans in nginx too (visitors through Cloudflare)"
put usr/local/bin/cs-nginx-ban.sh /usr/local/bin/cs-nginx-ban.sh 755 && note "put /usr/local/bin/cs-nginx-ban.sh"
put usr/local/bin/cs-nginx-ban-apply /usr/local/bin/cs-nginx-ban-apply 755 && note "put /usr/local/bin/cs-nginx-ban-apply"
[ -e /etc/nginx/conf.d/crowdsec-bans.conf ] || install -m 644 -o root -g root /dev/null /etc/nginx/conf.d/crowdsec-bans.conf
custom=/etc/crowdsec/bouncers/crowdsec-custom-bouncer.yaml
if [ -f "$custom" ] && ! grep -qx "bin_path: /usr/local/bin/cs-nginx-ban.sh" "$custom"; then
	cp -p "$custom" "$backup/crowdsec-custom-bouncer.yaml"
	sed -i "s#^bin_path:.*#bin_path: /usr/local/bin/cs-nginx-ban.sh#" "$custom"
	note "the custom bouncer calls cs-nginx-ban.sh"
	restart_custom=yes
fi
nginx -t -q 2> /dev/null || note "(nginx -t fails: look at it before CrowdSec's bans reach nginx)"

say "HestiaCP's firewall and CrowdSec's"
if systemctl cat hestia-iptables.service > /dev/null 2>&1; then
	if put etc/systemd/system/hestia-iptables.service.d/without-crowdsec.conf /etc/systemd/system/hestia-iptables.service.d/without-crowdsec.conf 644; then
		note "at boot, HestiaCP loads its rules without CrowdSec's"
		systemctl daemon-reload
	fi
fi
fw_custom="$HESTIA/data/firewall/custom.sh"
if [ -d "$HESTIA/data/firewall" ] && ! grep -qs "crowdsec-firewall-bouncer" "$fw_custom"; then
	[ -f "$fw_custom" ] || printf '#!/bin/bash\n' > "$fw_custom"
	cat >> "$fw_custom" << 'EOF'
# Run by v-update-firewall after it rebuilt Hestia's rules. The rebuild flushes INPUT, which
# drops the jump to CrowdSec's chain: restarting the bouncer puts its chain and jump back.
if systemctl -q is-active crowdsec-firewall-bouncer 2> /dev/null; then
	systemctl restart crowdsec-firewall-bouncer
fi
EOF
	chmod 755 "$fw_custom"
	note "a rebuild of HestiaCP's firewall restarts CrowdSec's bouncer ($fw_custom)"
fi

say "CrowdSec: starting"
systemctl enable --now crowdsec > /dev/null 2>&1
if [ "$restart_crowdsec" = yes ]; then
	systemctl restart crowdsec
fi
# Installed together with CrowdSec, the bouncers are set up before it can give them a key: their
# packages then leave "<API_KEY>" in the configuration and never try again, and no ban is applied.
for bouncer in firewall custom; do
	conf=/etc/crowdsec/bouncers/crowdsec-$bouncer-bouncer.yaml
	grep -qsE '^api_key:[[:space:]]*(<API_KEY>|\$\{?API_KEY\}?)?[[:space:]]*$' "$conf" || continue
	key=''
	for _ in $(seq 15); do
		key=$(cscli bouncers add "cs-$bouncer-bouncer-$(date +%s)" -o raw 2> /dev/null | tail -n 1)
		[[ "$key" =~ ^[A-Za-z0-9+/=_-]{16,}$ ]] && break
		key=''
		sleep 2
	done
	if [ -z "$key" ]; then
		note "(CrowdSec gave the $bouncer bouncer no key: cscli bouncers add NAME, then put it in $conf)"
		continue
	fi
	(umask 077; sed "s#^api_key:.*#api_key: $key#" "$conf" > "$conf.new") && chmod 600 "$conf.new" && mv -f "$conf.new" "$conf"
	note "the $bouncer bouncer has its key"
	systemctl reset-failed "crowdsec-$bouncer-bouncer" 2> /dev/null
	systemctl restart "crowdsec-$bouncer-bouncer"
	[ "$bouncer" = custom ] && restart_custom=no
done
systemctl enable --now crowdsec-firewall-bouncer crowdsec-custom-bouncer > /dev/null 2>&1
[ "$restart_custom" = yes ] && systemctl restart crowdsec-custom-bouncer
# A bouncer with a wrong setting starts and stops again a moment later: look after that
sleep 5
for unit in crowdsec crowdsec-firewall-bouncer crowdsec-custom-bouncer; do
	systemctl is-active --quiet "$unit" || note "($unit isn't running: journalctl -u $unit)"
done
[ "$restart_crowdsec" = yes ] || note "CrowdSec's configuration was already so: not restarted"

# The SECURITY menu and its scheduled jobs (they need cscli), when the rest of the kit is here
[ -x /opt/hestia-mail-shares/reapply.py ] && /opt/hestia-mail-shares/reapply.py
exit 0
