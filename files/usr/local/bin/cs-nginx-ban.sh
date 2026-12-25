#!/bin/sh
# CrowdSec custom-bouncer hook: keeps local bans in an nginx deny file
# (/etc/nginx/conf.d/crowdsec-bans.conf), so that they apply behind Cloudflare too.
# Called as: <add|del> <ip> <ttl> <scenario> <json>
#
# It only notes the change: cs-nginx-ban-apply makes all the changes noted within 10 seconds at
# once, with one check and one reload of nginx. CrowdSec sends a refreshed blocklist as tens of
# thousands of calls; checking and reloading nginx on each of them kept it reloading for hours.
RUN=${CS_NGINX_BAN_RUN:-/run/cs-nginx-ban}

# Skip community-blocklist (CAPI) decisions: too many for one file.
case "$*" in *'"origin":"CAPI"'*) exit 0 ;; esac
case "$1" in add | del) ;; *) exit 0 ;; esac

# Accept only plain IPv4 addresses (each part 0-255, no leading zeros).
echo "$2" | grep -qE '^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$' || exit 0

[ -d "$RUN" ] || mkdir -p -m 700 "$RUN" || exit 1
# Where the ban comes from (the block notice tells a visitor the kind of block)
origin=$(printf '%s' "$*" | sed -n 's/.*"origin":"\([A-Za-z-]\{1,32\}\)".*/\1/p')
# Note it (the lock keeps a note from landing in a queue the apply run is taking away)
{ flock 9 && echo "$1 $2${origin:+ $origin}" >> "$RUN/queue"; } 9> "$RUN/queue.lock" || exit 1

# A run that has been waiting for over a minute never started: start another one
if [ -d "$RUN/pending" ] && [ -n "$(find "$RUN/pending" -maxdepth 0 -mmin +1 2> /dev/null)" ]; then
	rmdir "$RUN/pending" 2> /dev/null
fi
# Start the apply run in 10 seconds, unless one is waiting already
if [ -z "${CS_NGINX_BAN_NO_RUN:-}" ] && mkdir "$RUN/pending" 2> /dev/null; then
	systemd-run --quiet --no-block --collect --unit="cs-nginx-ban-apply-$$" --on-active=10 \
		--timer-property=AccuracySec=1s -p SyslogIdentifier=cs-nginx-ban-apply \
		/usr/local/bin/cs-nginx-ban-apply > /dev/null 2>&1 || rmdir "$RUN/pending"
fi
exit 0
