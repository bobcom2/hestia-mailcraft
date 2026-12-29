#!/bin/bash
# Install MailCraft webmail, mailbox and folder sharing, and the organization contact list on a
# HestiaCP server. Run as root, from the directory this file is in:
#
#   ./install.sh webmail-domain.com          install (or install again: it keeps what is there)
#   ./install.sh --no-crowdsec example.com   the same, without CrowdSec (the SECURITY menu)
#   ./install.sh --no-apps example.com       the same, without installing Node.js for web apps
#   ./install.sh --security-name=Watchtower example.com
#                                            the same, with the security dashboard at an address of
#                                            its own: that name under the domain of this server's
#                                            own name (asked for when run by hand; --no-security-domain
#                                            doesn't ask; --security-domain=watch.example.com for
#                                            another address)
#   ./install.sh --notice-contact=help@example.com example.com
#                                            the same, with this address (or https:// link) on the
#                                            page a blocked visitor sees (else sentinel@, abuse@ or
#                                            postmaster@ this server's main domain, whichever is a
#                                            mailbox; --no-block-notice leaves the page off)
#   ./install.sh --no-live example.com       the same, without live updates (the dashboard's pages
#                                            that move by themselves; they need Centrifugo, which
#                                            is downloaded from its GitHub releases and checked
#                                            against a known checksum)
#   ./install.sh --check                     say whether this server can take it, change nothing
#
# webmail-domain.com is one of the server's mail domains: webmail.<it> is the address the mail
# proxy falls back to when a request names none. Every mail domain can use MailCraft afterwards
# (Mail, edit the domain, Webmail Client).
#
# For Ubuntu 22.04 and 26.04 alike (HestiaCP 1.10.11, Dovecot 2.3 or 2.4, nginx in front of Apache):
# what differs is found on the server.
# Clone it with: git clone https://github.com/bobcom2/hestia-mailcraft
# README.md says what each step puts where.

set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FILES="$HERE/files"
HESTIA=${HESTIA:-/usr/local/hestia}

say() { echo "==> $*"; }
fail() {
	echo "ERROR: $*" >&2
	exit 1
}

#----------------------------------------------------------#
#                    Verifications                         #
#----------------------------------------------------------#

[ "$(id -u)" = '0' ] || fail "run as root"
[ -d "$FILES/opt/jmap-proxy" ] || fail "run from the directory of the kit ($FILES is missing)"
[ -f "$HESTIA/conf/hestia.conf" ] || fail "HestiaCP isn't installed here ($HESTIA/conf/hestia.conf)"

check=no
with_crowdsec=yes
with_apps=yes
domain=''
security_domain=''
security_name=''
ask_security=yes
block_notice=yes
with_live=yes
notice_contact=''
for arg in "$@"; do
	case $arg in
		--check) check=yes ;;
		--no-crowdsec) with_crowdsec=no ;;
		--no-apps) with_apps=no ;;
		--security-domain=*) security_domain=${arg#*=} ask_security=no ;;
		--security-name=*) security_name=${arg#*=} ask_security=no ;;
		--no-security-domain) ask_security=no ;;
		--notice-contact=*) notice_contact=${arg#*=} ;;
		--no-block-notice) block_notice=no ;;
		--no-live) with_live=no ;;
		-*) fail "unknown option $arg" ;;
		*) domain=$arg ;;
	esac
done
# shellcheck disable=SC1091
source "$HESTIA/conf/hestia.conf"

# The security dashboard (SECURITY > Dashboard) can have an address of its own, which opens the
# panel's login and then the dashboard, and nothing else of the panel. Asked for here, before the
# long part, when somebody is at the keyboard and it has none yet; set up at the end.
if [ "$check" = no ] && [ "$with_crowdsec" = yes ] && [ "$ask_security" = yes ] && [ -t 0 ] 	&& ! grep -qs "^ON='yes'" "$HESTIA/conf/security-dashboard.conf"; then
	server_name=$(hostname -f 2> /dev/null || hostname)
	server_base=${server_name#*.}
	case "$server_base" in *.*) ;; *) server_base=$server_name ;; esac
	echo "The security dashboard can have an address of its own, under this server's domain: name it"
	echo "Watchtower and it is at watchtower.$server_base, and calls itself Watchtower."
	read -r -p "Name for the security dashboard [none]: " security_name
fi
# a name alone: the command puts it under the domain of this server's own name
[ -n "$security_domain" ] || security_domain=$security_name

problems=()
[[ "${MAIL_SYSTEM:-}" =~ exim ]] || problems+=("the mail server isn't Exim (MAIL_SYSTEM='${MAIL_SYSTEM:-}')")
[[ "${IMAP_SYSTEM:-}" =~ dovecot ]] || problems+=("the IMAP server isn't Dovecot (IMAP_SYSTEM='${IMAP_SYSTEM:-}')")
if [ "${PROXY_SYSTEM:-}" != 'nginx' ] && [ "${WEB_SYSTEM:-}" != 'nginx' ]; then
	problems+=("nginx isn't the web server or in front of it (WEB_SYSTEM='${WEB_SYSTEM:-}', PROXY_SYSTEM='${PROXY_SYSTEM:-}')")
fi
dovecot_version=$(dovecot --version 2> /dev/null | cut -d ' ' -f 1)
case $dovecot_version in
	2.3.*) dovecot_conf="$FILES/etc/dovecot/conf.d" ;;
	# 2.4 writes its configuration differently: the same settings in its words
	2.4.*) dovecot_conf="$FILES/opt/hestia-mail-shares/dovecot-2.4" ;;
	*) problems+=("Dovecot is ${dovecot_version:-missing}; this was made for 2.3 and 2.4") ;;
esac
for plugin in lib20_virtual_plugin.so lib01_acl_plugin.so lib02_imap_acl_plugin.so; do
	if ! find /usr/lib/dovecot /usr/lib64/dovecot -name "$plugin" 2> /dev/null | grep -q .; then
		problems+=("Dovecot's $plugin is missing")
	fi
done
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2> /dev/null; then
	problems+=("Python 3.10 or newer is needed (python3 is $(python3 --version 2>&1))")
fi
command -v doveadm > /dev/null || problems+=("doveadm is missing")
command -v exim4 > /dev/null || problems+=("exim4 is missing")
[ -d /etc/fail2ban ] || problems+=("fail2ban isn't installed (wrong passwords at MailCraft's sign-in wouldn't be limited)")

# A Node.js 20 or newer here (the system's, or one installed for web apps): Next.js needs it
node20() {
	local n v
	for n in $(command -v node 2> /dev/null) /opt/hestia-runtimes/node/*/bin/node; do
		[ -x "$n" ] || continue
		v=$("$n" --version 2> /dev/null | sed 's/^v//; s/\..*//')
		[ "${v:-0}" -ge 20 ] 2> /dev/null && return 0
	done
	return 1
}

if [ "$check" = yes ]; then
	if [ "${#problems[@]}" -eq 0 ]; then
		echo "This server can take it: HestiaCP $(grep -m1 "^VERSION=" "$HESTIA/conf/hestia.conf" | cut -d "'" -f 2), Dovecot $dovecot_version, $(exim4 -bV 2> /dev/null | head -1 | cut -d ' ' -f 1-3)."
		nodes=$( { command -v node > /dev/null && node --version; ls /opt/hestia-runtimes/node 2> /dev/null | sed 's/^/v/; s/$/ (apps)/'; } | tr '\n' ' ')
		if node20; then
			echo "Web apps (NodeJS, NextJS, Flask): Node.js ${nodes}and Python $(python3 --version 2>&1 | cut -d ' ' -f 2) are here."
		else
			echo "Web apps (NodeJS, NextJS, Flask): no Node.js 20 or newer here (${nodes:-none}): Node.js 22 (LTS) is installed from nodejs.org (skip with --no-apps). Python $(python3 --version 2>&1 | cut -d ' ' -f 2) is here."
		fi
		if command -v cscli > /dev/null; then
			echo "CrowdSec is installed ($(cscli version 2>&1 | awk '/^version:/ {print $2}')): crowdsec.sh fits it to HestiaCP."
		else
			echo "CrowdSec isn't installed: crowdsec.sh installs it from packagecloud.io (skip with --no-crowdsec)."
		fi
		exit 0
	fi
	printf 'NOT READY: %s\n' "${problems[@]}"
	exit 1
fi
[ "${#problems[@]}" -eq 0 ] || fail "$(printf '%s; ' "${problems[@]}")"

[ -n "$domain" ] || fail "say which mail domain's webmail address the proxy falls back to: ./install.sh example.com"
[[ "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || fail "'$domain' isn't a domain name"
ls -d /home/*/conf/mail/"$domain" > /dev/null 2>&1 || fail "$domain isn't a mail domain of this server"

# One file of the kit into place: put FROM TO MODE [OWNER:GROUP]
put() {
	install -D -m "$3" -o "${4%%:*}" -g "${4##*:}" "$FILES/$1" "$2"
}

#----------------------------------------------------------#
#                       Action                             #
#----------------------------------------------------------#

say "The mail proxy's user and directories"
if ! getent passwd jmapproxy > /dev/null; then
	useradd --system --home-dir /var/lib/jmap-proxy --shell /usr/sbin/nologin --user-group jmapproxy || fail "the user jmapproxy couldn't be made"
fi
install -d -m 700 -o jmapproxy -g jmapproxy /var/lib/jmap-proxy /var/lib/jmap-proxy/blobs
install -d -m 750 -o jmapproxy -g adm /var/log/jmap-proxy
install -d -m 750 -o root -g jmapproxy /etc/jmap-proxy
[ -e /etc/jmap-proxy/shares ] || install -m 640 -o root -g jmapproxy /dev/null /etc/jmap-proxy/shares

say "The mail proxy (/opt/jmap-proxy)"
if ! python3 -c 'import venv, ensurepip' 2> /dev/null; then
	apt-get install -y python3-venv > /dev/null || fail "python3-venv couldn't be installed"
fi
mkdir -p /opt/jmap-proxy
(cd "$FILES/opt/jmap-proxy" && tar cf - .) | (cd /opt/jmap-proxy && tar xf - --no-same-owner) || fail "the proxy couldn't be copied"
chown -R root:root /opt/jmap-proxy
chmod -R go-w /opt/jmap-proxy
if [ ! -x /opt/jmap-proxy/venv/bin/uvicorn ]; then
	python3 -m venv /opt/jmap-proxy/venv || fail "the proxy's Python environment couldn't be made"
fi
/opt/jmap-proxy/venv/bin/pip install --quiet --disable-pip-version-check -r /opt/jmap-proxy/requirements.lock \
	|| fail "the proxy's Python packages couldn't be installed (the server needs to reach pypi.org)"
sed "s/@DOMAIN@/$domain/" "$FILES/etc/systemd/system/jmap-proxy.service" > /etc/systemd/system/jmap-proxy.service
chmod 644 /etc/systemd/system/jmap-proxy.service
put etc/systemd/system/jmap-proxy.service.d/auth-log.conf /etc/systemd/system/jmap-proxy.service.d/auth-log.conf 644 root:root
put etc/logrotate.d/jmap-proxy /etc/logrotate.d/jmap-proxy 644 root:root

say "Dovecot: the views the proxy reads, sharing (ACLs and the shared/ namespace)"
for f in 00-shared-mailboxes-plugins.conf 01-jmap-proxy-plugins.conf 99-jmap-proxy.conf 99-shared-mailboxes.conf; do
	install -m 644 -o root -g root "$dovecot_conf/$f" "/etc/dovecot/conf.d/$f" || fail "/etc/dovecot/conf.d/$f couldn't be put in place"
done
put etc/dovecot/virtual/All/dovecot-virtual /etc/dovecot/virtual/All/dovecot-virtual 644 root:root
install -d -m 755 /etc/dovecot/virtual/shared
if ! doveconf -n > /dev/null 2> /tmp/hestia-mailcraft-doveconf.$$; then
	cat /tmp/hestia-mailcraft-doveconf.$$ >&2
	rm -f /tmp/hestia-mailcraft-doveconf.$$
	for f in 00-shared-mailboxes-plugins.conf 01-jmap-proxy-plugins.conf 99-jmap-proxy.conf 99-shared-mailboxes.conf; do
		rm -f "/etc/dovecot/conf.d/$f"
	done
	fail "Dovecot refused the configuration; the four files were taken out again"
fi
rm -f /tmp/hestia-mailcraft-doveconf.$$
systemctl reload dovecot || systemctl restart dovecot

say "nginx: limits and cache rules for /jmap/ and MailCraft"
[ -e /etc/nginx/jmap-proxy-banned.conf ] || install -m 600 -o root -g root /dev/null /etc/nginx/jmap-proxy-banned.conf
put etc/nginx/conf.d/jmap-proxy.conf /etc/nginx/conf.d/jmap-proxy.conf 644 root:root
if ! nginx -t -q 2> /tmp/hestia-mailcraft-nginx.$$; then
	cat /tmp/hestia-mailcraft-nginx.$$ >&2
	rm -f /tmp/hestia-mailcraft-nginx.$$ /etc/nginx/conf.d/jmap-proxy.conf
	fail "nginx refused the configuration; conf.d/jmap-proxy.conf was taken out again"
fi
rm -f /tmp/hestia-mailcraft-nginx.$$
systemctl reload nginx

say "fail2ban: wrong passwords at MailCraft's sign-in"
put etc/fail2ban/filter.d/jmap-proxy.conf /etc/fail2ban/filter.d/jmap-proxy.conf 644 root:root
put etc/fail2ban/action.d/nginx-jmap-ban.conf /etc/fail2ban/action.d/nginx-jmap-ban.conf 644 root:root
put etc/fail2ban/jail.d/jmap-proxy.local /etc/fail2ban/jail.d/jmap-proxy.local 644 root:root
[ -e /var/log/jmap-proxy/auth.log ] || install -m 640 -o jmapproxy -g adm /dev/null /var/log/jmap-proxy/auth.log

say "The helper that shares a folder for its owner (the proxy has no rights of its own)"
put usr/local/sbin/jmap-folder-share /usr/local/sbin/jmap-folder-share 755 root:root
put etc/systemd/system/jmap-share.socket /etc/systemd/system/jmap-share.socket 644 root:root
put "etc/systemd/system/jmap-share@.service" "/etc/systemd/system/jmap-share@.service" 644 root:root

say "HestiaCP: the commands, the panel's sections, and what keeps them across its updates"
mkdir -p /opt/hestia-mail-shares
(cd "$FILES/opt/hestia-mail-shares" && tar cf - .) | (cd /opt/hestia-mail-shares && tar xf - --no-same-owner)
chown -R root:root /opt/hestia-mail-shares
chmod -R go-w /opt/hestia-mail-shares
chmod 755 /opt/hestia-mail-shares/*.py /opt/hestia-mail-shares/bin/*
# Admin mailbox SSO: Dovecot's master logins for it, and the proxy's ticket folder
bash /opt/hestia-mail-shares/sso-dovecot-setup.sh || fail "the admin mailbox SSO couldn't be set up in Dovecot"
put etc/apt/apt.conf.d/99hestia-mail-shares /etc/apt/apt.conf.d/99hestia-mail-shares 644 root:root
put etc/systemd/system/hestia-mail-shares.service /etc/systemd/system/hestia-mail-shares.service 644 root:root
put etc/systemd/system/hestia-mail-shares.timer /etc/systemd/system/hestia-mail-shares.timer 644 root:root
# Hestia's own pages and v-delete-mail-account, as they are before anything is added
backup=/root/hestia-mailcraft-backup
if [ ! -d "$backup" ]; then
	mkdir -p "$backup"
	for f in web/edit/mail/index.php web/templates/pages/edit_mail_acc.php web/add/mail/index.php web/templates/pages/add_mail_acc.php \
		web/edit/server/index.php web/templates/pages/edit_server.php web/edit/user/index.php web/templates/pages/edit_user.php \
		web/templates/pages/edit_mail.php web/templates/includes/panel.php web/login/index.php \
		web/templates/pages/login/login_2.php bin/v-delete-mail-account; do
		mkdir -p "$backup/$(dirname "$f")"
		cp -p "$HESTIA/$f" "$backup/$f"
	done
	cp -p /etc/exim4/exim4.conf.template "$backup/exim4.conf.template" 2> /dev/null
fi
mkdir -p /var/lib/hestia-mail-shares
/opt/hestia-mail-shares/reapply.py || fail "the additions to HestiaCP couldn't be made (see /var/log/hestia-mail-shares.log)"

say "MailCraft (/opt/mailcraft-web)"
mkdir -p /opt/mailcraft-web
(cd "$FILES/opt/mailcraft-web" && tar cf - .) | (cd /opt/mailcraft-web && tar xf - --no-same-owner)
chown -R root:root /opt/mailcraft-web
chmod -R a+rX,go-w /opt/mailcraft-web

say "The calendar on the server (Radicale, reached only through the mail proxy)"
if ! dpkg -s radicale > /dev/null 2>&1; then
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq radicale > /dev/null || fail "radicale couldn't be installed"
fi
radicale_lib=$(python3 -c 'import radicale, os; print(os.path.dirname(os.path.dirname(radicale.__file__)))' 2> /dev/null) || fail "Radicale's Python module wasn't found"
install -m 644 -o root -g root "$FILES/usr/local/lib/python3.10/dist-packages/radicale_hestia_auth.py" "$radicale_lib/radicale_hestia_auth.py"
[ -e /etc/radicale/config ] && [ ! -e /etc/radicale/config.before-hestia-mailcraft ] && cp -p /etc/radicale/config /etc/radicale/config.before-hestia-mailcraft
put etc/radicale/config /etc/radicale/config 640 root:radicale
if [ ! -s /etc/radicale/hestia-secret ]; then
	head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/radicale/hestia-secret
fi
chown root:radicale /etc/radicale/hestia-secret
chmod 440 /etc/radicale/hestia-secret
install -m 440 -o root -g jmapproxy /etc/radicale/hestia-secret /etc/jmap-proxy/radicale-secret
install -d -m 750 -o radicale -g radicale /var/lib/radicale/collections
systemctl enable radicale > /dev/null 2>&1
systemctl restart radicale || fail "Radicale didn't start: journalctl -u radicale"

say "Starting the services"
systemctl daemon-reload
systemctl enable --now jmap-proxy.service jmap-share.socket hestia-mail-shares.timer > /dev/null 2>&1
systemctl restart jmap-proxy.service
systemctl restart fail2ban > /dev/null 2>&1 || echo "    (fail2ban didn't restart: look at 'fail2ban-client status')"
sleep 2
systemctl is-active --quiet jmap-proxy.service || fail "the mail proxy didn't start: journalctl -u jmap-proxy"

say "MailCraft among HestiaCP's webmail clients"
"$HESTIA/bin/v-add-sys-mailcraft" || fail "MailCraft couldn't be added to the webmail clients"

say "Exim: marking mail sent from inside (MailCraft's Internal tag)"
if /opt/hestia-mail-shares/exim-internal.py; then
	touch /var/lib/hestia-mail-shares/exim-internal
else
	echo "    (Exim's configuration was left as it was: the Internal tag won't show until this is looked at)"
fi

say "Exim: this host's own mail (root@, noreply@ the server's name) stays here"
/opt/hestia-mail-shares/exim-system-mail.py \
	|| echo "    (Exim's configuration was left as it was: mail to this host's own name may loop until this is looked at)"

if [ "$with_crowdsec" = yes ]; then
	"$HERE/crowdsec.sh" || echo "    (CrowdSec wasn't set up completely: run ./crowdsec.sh again to see why)"
fi

say "Malware sandbox: what it examines files with (Security > Malware sandbox)"
# bubblewrap shuts the examiner in (without it nothing is examined); the rest reads programs,
# Office files, archives and YARA rules, and a missing one only leaves its part out
for pkg in bubblewrap python3-yara python3-pefile python3-olefile 7zip; do
	dpkg -s "$pkg" > /dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg" > /dev/null 2>&1 \
		|| echo "    ($pkg couldn't be installed: the sandbox works without it, but examines less)"
done

say "AI triage: Claude's library (Security > AI triage)"
# Anthropic's library from PyPI, in a folder of its own (the distributions' package is too old or
# cannot be imported). The triage is off until a key is set (v-change-triage key FILE); without
# the library it notes the alerts and says what is missing.
TRIAGE_VENV=/opt/hestia-triage/venv
if ! "$TRIAGE_VENV/bin/python" -c 'import anthropic' > /dev/null 2>&1; then
	dpkg -s python3-venv > /dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv > /dev/null 2>&1
	mkdir -p /opt/hestia-triage
	{ python3 -m venv "$TRIAGE_VENV" && "$TRIAGE_VENV/bin/pip" install -q --disable-pip-version-check anthropic; } > /dev/null 2>&1 \
		|| echo "    (Claude's library couldn't be installed: the AI triage notes the alerts, but Claude can't read them)"
fi

say "Web apps: Node.js, Python and other apps behind web domains (WEB > Apps)"
# git: Deploy clones and pulls with it
if ! command -v git > /dev/null; then
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git > /dev/null || echo "    (git couldn't be installed: Deploy needs it for apps with a Git repository)"
fi
# A Node.js for Node.js and Next.js apps, when the server has none of version 20 or newer (Next.js
# needs it; the system's is used when it is new enough, and stays as it is)
if [ "$with_apps" = yes ] && ! node20; then
	echo "    Node.js 22 (LTS) from nodejs.org"
	"$HESTIA/bin/v-add-sys-nodejs" 22 > /dev/null || echo "    (Node.js couldn't be installed now: WEB > Apps > Runtimes, or v-add-sys-nodejs 22, later)"
fi
echo "    runtimes: $("$HESTIA/bin/v-list-sys-runtimes" | awk '{printf "%s %s (%s)  ", $1, $2, $3}')"

say "The contact lists and the shares, as they are now"
"$HESTIA/bin/v-rebuild-mail-directory"
/opt/hestia-mail-shares/reapply.py

if [ -n "$security_domain" ] && [ "$with_crowdsec" != yes ]; then
	echo "--security-domain is left out with --no-crowdsec: the dashboard is CrowdSec's, and only CrowdSec bans a password guesser at that address"
elif [ -n "$security_domain" ]; then
	say "The security dashboard at an address of its own"
	security_args=(on "$security_domain")
	[ -z "$security_name" ] || [ "$security_name" = "$security_domain" ] || security_args+=("$security_name")
	"$HESTIA/bin/v-change-sys-security-dashboard" "${security_args[@]}" | sed 's/^/    /'
	[ "${PIPESTATUS[0]}" = 0 ] || echo "    (not set up: v-change-sys-security-dashboard on NAME does it later)"
fi

# On from the first install; installed again, it stays as it was left (off included)
if [ "$block_notice" = yes ] && { [ -n "$notice_contact" ] || [ ! -f "$HESTIA/conf/block-notice.conf" ]; }; then
	say "The block notice: a blocked address is told so on the web, and why"
	notice_args=(on)
	[ -z "$notice_contact" ] || notice_args+=("$notice_contact")
	"$HESTIA/bin/v-change-sys-block-notice" "${notice_args[@]}" | sed 's/^/    /'
	[ "${PIPESTATUS[0]}" = 0 ] || echo "    (not turned on: v-change-sys-block-notice on [CONTACT] does it later)"
fi

# Live updates: on from the first install; installed again, they stay as they were left (off included)
if [ "$with_live" = yes ] && [ -x "$HESTIA/bin/v-change-sys-live" ] && [ ! -f "$HESTIA/conf/live.conf" ]; then
	say "Live updates: the dashboard's pages move by themselves"
	"$HESTIA/bin/v-change-sys-live" on 2>&1 | sed 's/^/    /'
	[ "${PIPESTATUS[0]}" = 0 ] || echo "    (not turned on: v-change-sys-live on does it later)"
fi

echo
echo "Done. What is left to do in the HestiaCP panel:"
echo "  - Mail > edit a mail domain > Webmail Client: MailCraft. webmail.<that domain> then opens it."
echo "  - Mail > edit a mail account: Name, Shared with, Shared folders."
echo "  - Personal accounts in MailCraft (mailboxes at other providers) are off: Server settings > Mail,"
echo "    or v-change-mailcraft-accounts yes [USER] [DOMAIN] [ACCOUNT]."
if command -v cscli > /dev/null; then
	echo "  - CrowdSec: the SECURITY menu has its bans, alerts, allowlist, collections and blocklists, and each"
	echo "    user's per-domain web firewall. Enroll the server in the CrowdSec Console (cscli console enroll KEY)"
	echo "    to subscribe to its blocklists."
	echo "  - Security dashboard: SECURITY > Dashboard. An address of its own for it, any time:"
	echo "    v-change-sys-security-dashboard on NAME   (its address: that name under this server's domain)"
fi
echo "  - Web apps: WEB > Apps runs a Node.js, Next.js, Python or other app behind a web domain; a domain's"
echo "    Quick Install App page has NodeJS, NextJS and Flask with a starter app (more Node.js versions: WEB > Apps)."
echo "  - Block notice: a blocked visitor is told to write to: $("$HESTIA/bin/v-list-block-notice" | sed 's/.*contact: //')."
echo "    Give that mailbox a password you know, or name another: v-change-sys-block-notice on ADDRESS."
echo "    v-list-block-notice CODE says whose a reference code is and what blocks them."
echo "  - Live updates: $("$HESTIA/bin/v-change-sys-live" status 2> /dev/null | sed 's/^Live updates: //' | cut -d';' -f1 || true). Sign-ins, held sign-ins, devices, bans and the"
echo "    Overview's Right now graph then move by themselves; v-change-sys-live on|off|status."
echo "  - Two-factor authentication by email: each user can turn it on under Edit User (codes go to the contact address)."
echo "  - Email alerts: under Edit User (checked every hour; the main administrator gets them from the start)."
echo "Check any time with: /opt/hestia-mail-shares/reapply.py --status"
