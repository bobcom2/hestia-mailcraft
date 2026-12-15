#!/bin/bash
# Admin mailbox SSO, Dovecot side. Run as root; safe to run again.
#
# Two master logins only the JMAP proxy knows (random secrets, never shown):
#   hestia-sso       read-only: lookup + read, no flags (reading marks nothing seen); IMAP only
#   hestia-sso-full  everything the owner can do; IMAP and SMTP (sending as them)
# Which services each works for is which file it is in: master-users.<service>
# (Exim's sign-ins reach Dovecot as service smtp).
# The proxy signs in as "<mailbox>*hestia-sso[-full]". Both work from this
# server only (allow_nets), so they are no use from outside even if leaked.
# What each may do is a global ACL: a master login is checked as the master
# user, not as the mailbox owner.
set -euo pipefail

SECRETS=/etc/jmap-proxy/sso-master     # root:jmapproxy 0640, "<login> <secret>" per line
MASTERS=/etc/dovecot/master-users       # .imap / .smtp: root:dovecot 0640, hashed
GLOBAL_ACL=/etc/dovecot/global-acl
CONF=/etc/dovecot/conf.d/99-zz-hestia-sso.conf

install -d -m 750 -o root -g jmapproxy /etc/jmap-proxy
# The one-time tickets v-add-mail-account-sso leaves for the proxy
install -d -m 700 -o jmapproxy -g jmapproxy /var/lib/jmap-proxy/sso-tickets

if [ ! -s "$SECRETS" ]; then
	umask 077
	{
		echo "hestia-sso $(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 48)"
		echo "hestia-sso-full $(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 48)"
	} > "$SECRETS"
fi
chown root:jmapproxy "$SECRETS"
chmod 640 "$SECRETS"

imap=$(mktemp)
smtp=$(mktemp)
while read -r login secret; do
	line="$login:$(doveadm pw -s SHA512-CRYPT -p "$secret")::::::allow_nets=127.0.0.1/32,::1/128"
	echo "$line" >> "$imap"
	[ "$login" = "hestia-sso-full" ] && echo "$line" >> "$smtp"
done < "$SECRETS"
install -m 640 -o root -g dovecot "$imap" "$MASTERS.imap"
install -m 640 -o root -g dovecot "$smtp" "$MASTERS.smtp"
rm -f "$imap" "$smtp" "$MASTERS"
# Other services (pop3, sieve, ...) have none
for service in pop3 sieve submission lmtp; do
	install -m 640 -o root -g dovecot /dev/null "$MASTERS.$service"
done

cat > "$GLOBAL_ACL" << 'EOF'
# Admin mailbox SSO (Hestia). Master logins are checked as themselves.
* user=hestia-sso lr
* user=hestia-sso-full lrwstipekx
EOF
chmod 644 "$GLOBAL_ACL"

if dovecot --version | grep -q '^2\.4'; then
	# Dovecot 2.4: passdbs are named, %s is %{protocol}, the plugin {} block is gone
	cat > "$CONF" << EOF
# Admin mailbox SSO (Hestia, Dovecot 2.4): see $GLOBAL_ACL and $MASTERS.
auth_master_user_separator = *

passdb hestia-sso {
  driver = passwd-file
  passwd_file_path = $MASTERS.%{protocol}
  default_password_scheme = SHA512-CRYPT
  master = yes
  # The mailbox must still exist in the normal passdb
  result_success = continue
}

# Per-mailbox ACL files as before (99-shared-mailboxes.conf), plus the global file for the master logins
acl_global_path = $GLOBAL_ACL
EOF
else
	cat > "$CONF" << EOF
# Admin mailbox SSO (Hestia): see $GLOBAL_ACL and $MASTERS.
# Loads after 99-shared-mailboxes.conf, whose acl line this one replaces.
auth_master_user_separator = *

passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT $MASTERS.%s
  master = yes
  # The mailbox must still exist in the normal passdb
  result_success = continue
}

plugin {
  # Per-mailbox ACL files as before, plus the global file for the master logins
  acl = vfile:$GLOBAL_ACL
}
EOF
fi
chmod 644 "$CONF"

doveconf -n > /dev/null
systemctl reload dovecot
echo "Dovecot SSO master logins ready"
