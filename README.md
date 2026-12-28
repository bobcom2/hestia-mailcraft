# MailCraft webmail and mailbox sharing for HestiaCP: install kit

> **Not an official HestiaCP or MailCraft project.** This kit holds modified versions of
> [HestiaCP](https://github.com/hestiacp/hestiacp) 1.10.10 files, of
> [MailCraft](https://github.com/UCSLabs/mailcraft) 0.16.0 (built) and of a JMAP-to-IMAP proxy, changed
> since 29 November 2026 (each change is dated in the commit history). The kit is released, like
> HestiaCP, under the GNU General Public License version 3 (`LICENSE`); MailCraft and the proxy keep
> their own licences (MIT or Apache-2.0, and MIT). See [What is in here, and whose it is](#what-is-in-here-and-whose-it-is).

Everything needed to put this on a HestiaCP mail server, ready to copy over and install:

- **MailCraft as a webmail client** of the panel: pick it for a mail domain and `webmail.<domain>`
  opens it. MailCraft is included already built, with the changes it needs.
- **Shared mailboxes and shared folders** between the accounts of a mail domain (read, manage,
  send as), set on the mail account's page in the panel or, for one's own folders, in MailCraft.
- **An organization contact list**: each mailbox can have its owner's name; MailCraft's Address
  Book and Check Names search the mailboxes of the domain. The name can be the From name too.
- In MailCraft: pictures in messages, an **Internal** tag for mail sent from inside, a
  **Confidential** marking, folders that reach the server, mail kept in the browser between visits,
  and a **calendar kept on the server**, the same in every browser one signs in on and in a
  phone's calendar app (CalDAV).

## Install

This branch, `main`, installs on **Ubuntu 22.04 and 26.04** alike: what differs (Dovecot 2.3 or 2.4,
Python, PHP) is found on the server. The matching branches of the sources: bobcom2/hestiacp
`mailcraft-sharing` and bobcom2/mailcraft `hestia`. (Until 18 December 2026 Ubuntu 26.04 had branches
of its own, `main-26.04`, `mailcraft-sharing-26.04` and `hestia-26.04`; they were merged into these.)

A new server takes three steps, all as root on it. Do it first on a test server (see *A test
server in WSL* below) and keep a backup.

### 1. HestiaCP

HestiaCP's own package, installed with the fork's copy of HestiaCP's Ubuntu installer. Start that
script directly: HestiaCP's usual `hst-install.sh` downloads the official one, which leaves out the
fork's one change (the host's system mail stays on the server, and postmaster, webmaster and abuse
get mailboxes on the server's mail domain once it is added). HestiaCP 1.10.11's installer takes
Ubuntu 22.04 and 26.04, and every package source it uses serves them.

```
apt-get purge -y ufw        # Ubuntu's cloud images have it; HestiaCP brings its own firewall
wget https://raw.githubusercontent.com/bobcom2/hestiacp/mailcraft-sharing/install/hst-install-ubuntu.sh
bash hst-install-ubuntu.sh --apache yes --phpfpm yes --named yes --exim yes --dovecot yes \
    --mysql yes --postgresql yes --vsftpd yes --iptables yes --fail2ban yes
```

It asks for the server's name, the administrator's email address and password, and takes 5 to
30 minutes, most of it installing packages. Restart the server when it is done.

- Tachyon, one of the webmails, isn't in HestiaCP's own package: the script gets its files from this
  fork (`--tachyon no` leaves it out).

- PostgreSQL comes from PostgreSQL's own repository, in its newest version (Ubuntu's own is 18).
  Dumps from an older PostgreSQL, such as a 22.04 server's 19, load into it.
- The script compares itself with HestiaCP's current release and stops when they differ. It is
  1.10.10 on both sides today; after a new HestiaCP release, the fork's copy needs that release
  first.
- Ubuntu's WSL image has an empty `admin` group, and the installer then refuses the user name
  `admin`: `groupdel admin` first, or pick another name.

Then add one of the server's mail domains in the panel (*Mail › Add Mail Domain*): the kit needs one.

### 2. The kit

MailCraft, the mail proxy, shared mailboxes and folders, the contact list, the security dashboard
and the rest:

```
git clone https://github.com/bobcom2/hestia-mailcraft
cd hestia-mailcraft
./install.sh --check            # says whether the server can take it; changes nothing
./install.sh example.com        # example.com: the mail domain added in step 1
```

CrowdSec (the panel's SECURITY menu) is installed too; add `--no-crowdsec` to leave it out.
For web apps (WEB › Apps, and NodeJS, NextJS and Flask on Quick Install) it installs git when missing and,
when the server has no Node.js 20 or newer (Next.js needs it), Node.js 22 (LTS) from nodejs.org beside the
system's; add `--no-apps` to leave Node.js out.
`./crowdsec.sh` does that part alone, on a server that already has the rest.

The server needs to reach pypi.org once, for the mail proxy's Python packages, and
packagecloud.io and GitHub for CrowdSec. Running
`install.sh` again is safe: it puts the same files in place.

Then, in the HestiaCP panel: *Mail › edit a mail domain › Webmail Client › MailCraft*.

### 3. The fork's own HestiaCP changes

The fork also changes some of HestiaCP's own commands and pages beyond the kit: PostgreSQL
passwords kept in backups, stronger file manager keys and more. `install.sh` doesn't put those in;
they come with the kit's updates, from `bin/`, `func/` and `web/` here (copied from bobcom2/hestiacp
`mailcraft-sharing`, only the files it changed). They go in while this server is on the HestiaCP
version they were made for, and are put back when a HestiaCP package replaces them. The source is
bobcom2/hestia-mailcraft `main` by default: nothing to set. Only for another fork, set it once, for example:

```
v-change-sys-patches kit-source OWNER/hestia-mailcraft main files/opt/hestia-mail-shares OWNER/hestiacp mailcraft-sharing
```

Then, in the security dashboard: *Patches*, and install the newest commit (with your password). From
then on the dashboard shows each new commit on that branch, and installs it when asked. What it
replaces is saved first and comes back when the check afterwards fails. The dashboard opens in the
panel (*Security › Dashboard*) until its own address has a certificate.

### What it was made for, and what it was tested on

| | Ubuntu 26.04 | Ubuntu 22.04 |
| --- | --- | --- |
| HestiaCP | 1.10.11 (its installer takes 26.04) | 1.10.11 |
| Dovecot | 2.4: settings from `files/opt/hestia-mail-shares/dovecot-2.4/` | 2.3: settings from `files/etc/dovecot/conf.d/` |
| Exim | 4.99 | 4.95 |
| Python, PHP | 3.14, 8.5 | 3.10, 8.x |
| Radicale | 3.6 | 3.0 |
| nginx in front of Apache | yes | yes |
| Tested | one server, moved from 22.04; a fresh virtual server (25 December 2026) | one server, where it was built, with the installer run again over it; a fresh virtual server (25 December 2026) |

`install.sh` picks the Dovecot settings by the Dovecot it finds; both sets carry the same file
names, so one never stands beside the other. `--check` refuses a server it wasn't made for
(another mail server, a Dovecot other than 2.3 or 2.4, no nginx). The steps above
were followed on fresh virtual servers of both, made from Ubuntu's cloud images: mail between two
mailboxes, sign-in to MailCraft, Roundcube, Tachyon and the panel, CrowdSec's bans, the block notice
and the one chance worked, and `install.sh` could be run again. Not covered there: certificates, mail
to and from the internet, visitors through Cloudflare, and the blocklists' lookups for spam
(the test network answered none). Keep a backup all the same.

Made for 26.04: Dovecot 2.4's settings for shared mailboxes, the proxy's views, the
admin mailbox sign-in and the mail app check; Dovecot 2.4's and newer OpenSSH's log wording;
Radicale 3.6's sign-in; a Python app's venv made again when the system's Python changed; Python 3.14
and PHP 8.5. To know on 26.04:

- PostgreSQL: a server moved from 22.04 with PostgreSQL 19 needs 19 again, from PostgreSQL's own
  repository (HestiaCP's installer adds it; Ubuntu's own is 18), or its dumps won't load.
- Worked on the fresh server: the mail proxy's Python packages on Python 3.14, Exim's sign-in through
  Dovecot 2.4, CrowdSec with the iptables bouncer, and its Dovecot parser with 2.4's wording.

### A test server in WSL (Windows)

A throwaway Ubuntu 26.04 next to any WSL distro you already have, for a first install that touches
no real server. WSL shares Windows' kernel and network, so firewall, mail delivery and public-address
results there don't carry over to a real server. For those, run a virtual machine instead, from
Ubuntu's cloud image (cloud-images.ubuntu.com): that is how the fresh installs above were tested, with
QEMU inside a WSL distro (it has `/dev/kvm`). In WSL itself only the first steps below were tried.

In PowerShell:

```
wsl --install -d Ubuntu-26.04 --name hestia-test --location C:\Users\<you>\WSL\hestia-test --no-launch
```

Then, as root in it (`wsl -d hestia-test -u root`):

```
# systemd (HestiaCP needs it) and a full host name; write the file from inside Linux, as
# PowerShell's pipe adds a byte-order mark that WSL can't read
printf '[boot]\nsystemd=true\n\n[network]\nhostname=kittest\ngenerateHosts=false\n' > /etc/wsl.conf
printf '127.0.0.1 localhost\n127.0.1.1 kittest.hestia.test kittest\n' > /etc/hosts
```

`wsl --terminate hestia-test`, open it again, and `systemctl is-system-running` should say `running`.

- Ubuntu's WSL image has an empty `admin` group, and HestiaCP's installer then refuses the user
  name `admin` ("Username or Group allready exists"): `groupdel admin` first, or pick another name.
- HestiaCP 1.10.10 from its own installer at that tag
  (`https://raw.githubusercontent.com/hestiacp/hestiacp/1.10.10/install/hst-install-ubuntu.sh`), with
  what this kit expects: `--apache yes --phpfpm yes --named yes --exim yes --dovecot yes --mysql yes
  --vsftpd yes --iptables yes --fail2ban yes` (nginx is always installed in front). It takes 20 to 30
  minutes, most of it installing packages.
- Then this kit from this branch, as under Install: `./install.sh --check`, a mail domain in HestiaCP, and
  `./install.sh <that domain>`. `.test` names never resolve on the internet: good for a test, not
  for certificates.

Done with it: `wsl --unregister hestia-test` deletes it and everything in it.

## What the installer does

| Step | Puts | Undo |
| --- | --- | --- |
| Mail proxy | `/opt/jmap-proxy` (own user `jmapproxy`, port 8790 on localhost), `jmap-proxy.service`, `/etc/jmap-proxy`, `/var/lib/jmap-proxy`, `/var/log/jmap-proxy` | stop and disable the service, remove them |
| Dovecot | four files in `/etc/dovecot/conf.d/` (`*jmap-proxy*`, `*shared-mailboxes*`) and `/etc/dovecot/virtual/` | remove them, reload Dovecot |
| nginx | `/etc/nginx/conf.d/jmap-proxy.conf`, `/etc/nginx/jmap-proxy-banned.conf` | remove them after no domain uses MailCraft |
| fail2ban | jail `jmap-proxy` (filter, action, `jail.d/jmap-proxy.local`) | remove the three files |
| Sharing helper | `/usr/local/sbin/jmap-folder-share`, `jmap-share.socket` | disable the socket, remove them |
| HestiaCP | `v-*` commands in `/usr/local/hestia/bin`, sections on the mail account pages, a line in `v-delete-mail-account`; `/opt/hestia-mail-shares` with an apt hook and a timer that put these back after HestiaCP updates | remove the hook and the timer first; HestiaCP's own files are in `/root/hestia-mailcraft-backup` |
| MailCraft | `/opt/mailcraft-web`, mail templates `mailcraft`, `mailcraft` in `WEBMAIL_SYSTEM` | `v-delete-sys-mailcraft` |
| Calendar | the package `radicale` (127.0.0.1:5232 only), `/etc/radicale/config` (the one before in `config.before-hestia-mailcraft`), `radicale_hestia_auth.py` beside Radicale's module, `/etc/radicale/hestia-secret` and `/etc/jmap-proxy/radicale-secret`; calendars in `/var/lib/radicale/collections` | stop and disable `radicale`, put the old config back |
| Exim | two marked blocks in `/etc/exim4/exim4.conf.template` (checked by Exim before use) | `/opt/hestia-mail-shares/exim-internal.py --remove` |
| CrowdSec (`crowdsec.sh`) | the packages `crowdsec`, `crowdsec-firewall-bouncer-iptables`, `crowdsec-custom-bouncer` from packagecloud.io; `/etc/crowdsec/acquis.d/hestiacp.yaml`, `hestia-mail.yaml`, a profile at the top of `profiles.yaml` (and `hestia-domains.yaml` when no acquisition reads the web domains' logs); collections for HestiaCP, the web server, SSH, HTTP, Dovecot and Exim; the hub address in `/etc/crowdsec/config.yaml.local` while cdn-hub.crowdsec.net refuses; `/usr/local/bin/cs-nginx-ban.sh` and `cs-nginx-ban-apply` with `/etc/nginx/conf.d/crowdsec-bans.conf`; `hestia-iptables.service.d/without-crowdsec.conf`; a block in HestiaCP's `data/firewall/custom.sh` | `apt-get purge` the packages, remove the files; the changed configuration is in `/root/hestia-mailcraft-backup` |

```
/opt/hestia-mail-shares/reapply.py --status     # is everything still in place?
```

Before a new HestiaCP is installed, `check-hestia.py` says whether the kit still fits it: each
panel step still applies, the hooks still find their place in Hestia's commands, and Hestia ships
no file under a name the kit uses. It works on a copy of a HestiaCP source tree and changes
nothing else.

```
git clone --depth 1 -b release https://github.com/hestiacp/hestiacp /tmp/hestiacp
/opt/hestia-mail-shares/check-hestia.py /tmp/hestiacp      # exit status 1 when something no longer fits
```

## Commands it adds

| Command | Does |
| --- | --- |
| `v-add-mail-account-share`, `v-delete-mail-account-share`, `v-list-mail-account-shares` | Share a whole mailbox (read, manage, send) |
| `v-add-mail-account-folder-share`, `v-delete-mail-account-folder-share`, `v-list-mail-account-folder-shares` | Share a single folder |
| `v-add-mail-account-folder` | Make a folder in a mailbox on the server |
| `v-rebuild-mail-account-shares` | Apply the shares again |
| `v-change-mail-account-name`, `v-list-mail-account-name`, `v-rebuild-mail-directory` | Owner's name, contact list, From name |
| `v-add-sys-mailcraft`, `v-delete-sys-mailcraft` | MailCraft among the webmail clients |
| `v-check-alerts` | Check the server and its users every hour (cron) and email the problems each user asked about; `--dry-run` shows what would be sent |
| `v-list-user-alerts`, `v-change-user-alerts` | A user's email alerts: what about (certificates, backups, disk quota, websites; for administrators the server and every user's problems) and how often |
| `v-change-user-2fa-email`, `v-list-user-2fa-email` | Two-factor authentication by email for a user of the panel: turn it on or off, and say which second factors the user has |
| `v-send-user-2fa-email-code`, `v-check-user-2fa-email` | Email a one-time login code to the user's contact address, and check it (used by the login page) |
| `v-list-crowdsec-decisions`, `v-add-crowdsec-decision`, `v-delete-crowdsec-decision`, `v-list-crowdsec-ip` | CrowdSec bans: list (all, or those on a user's domains), ban, unban, look up one IP |
| `v-list-crowdsec-alerts`, `v-list-crowdsec-status` | CrowdSec alerts (all, or on a user's domains) and its status |
| `v-list-crowdsec-map` | Where the alerts of the last 7 days came from (places, countries, kinds of attack) and where this server is, for the threat map |
| `v-list-crowdsec-allowlist`, `v-add-crowdsec-allowlist`, `v-delete-crowdsec-allowlist` | The server's CrowdSec allowlist (`hestia`) |
| `v-list-crowdsec-collections`, `v-change-crowdsec-collection` | CrowdSec's collections: list with suggestions, enable or disable |
| `v-list-crowdsec-blocklists`, `v-add-crowdsec-blocklist`, `v-delete-crowdsec-blocklist`, `v-update-crowdsec-blocklists` | The blocklists the firewall applies, and your own lists (refreshed every 6 hours, cron) |
| `v-change-sys-cloudflare`, `v-list-sys-cloudflare` | The server's Cloudflare API token (read from a file, then deleted), automatic mode, its users, names kept DNS only |
| `v-change-user-cloudflare`, `v-list-user-cloudflare` | A user's own Cloudflare token, for that user's DNS domains only, and their automatic mode |
| `v-list-cloudflare-domains` | A user's DNS domains and their state at Cloudflare, with how many records are proxied (the DNS list's Cloudflare column) |
| `v-list-cloudflare-proxy`, `v-change-cloudflare-proxy` | Whether each A, AAAA and CNAME record of a domain on Cloudflare is proxied, and set it (yes, no or auto); the cloud switch of the DNS records page |
| `v-add-cloudflare-zone`, `v-delete-cloudflare-zone`, `v-list-cloudflare-zones`, `v-update-cloudflare-zones` | Put a DNS zone on Cloudflare, stop copying it, list the zones and where their nameservers point, keep them in step (every 5 minutes, cron) |
| `v-update-sys-public-ip` | Follow a new public IP address from the internet provider (every 5 minutes, cron): when Cloudflare and ipify agree on a new address, replace the exact old address (nothing that only contains it) in Hestia's NAT address, web.conf, the DNS zones (serials go up), the firewall rules and vsftpd's passive address; rebuild them with Hestia's commands, update Cloudflare and the CrowdSec allowlist, log to `/var/log/ip-change.log` and email the administrator. `--dry-run [NEW_IP]` shows what would change |
| `v-update-crowdsec-cache` | Saves CrowdSec's lists every minute (cron), so the SECURITY page opens at once |
| `v-list-web-firewall`, `v-add-web-firewall-rule`, `v-delete-web-firewall-rule`, `v-rebuild-web-firewall` | A user's block and allow lists per web domain, applied in nginx |
| `v-change-mailcraft-accounts`, `v-list-mailcraft-accounts`, `v-rebuild-mailcraft-accounts` | Personal accounts in MailCraft: allowed or not, for the server, a user, a mail domain or a mailbox |
| `v-add-sys-maintenance`, `v-list-sys-maintenance`, `v-change-sys-maintenance`, `v-delete-sys-maintenance`, `v-check-sys-maintenance` | Maintenance notices: tell every user about a planned restart or update (email, panel notification, banner), remind them, restart the server at the start if asked, and say when it is over (checked every minute, cron); also shown to website visitors |
| `v-update-web-app-notice` | Sets up the maintenance notice of existing web apps, without a deploy (`--missing`: only what is missing; run by the repair) |
| `v-change-user-timezone` | Keeps the time zone of a user's device (set by the panel), for the times in maintenance emails and notifications |
| `v-update-security-history`, `v-list-security-patterns` | Keeps CrowdSec's alerts (and what Cloudflare's firewall stopped) for 400 days, and lists what they show together: repeat offenders, campaigns, networks |
| `v-change-sys-repeat-bans` | Bans addresses that keep coming back: 30 days, then for good |
| `v-change-sys-ssh-decoy` | A decoy SSH door that lets nobody in, records the passwords attackers type and bans them |
| `v-change-sys-web-decoy` | Decoy paths in every website (`/.env`, `/.git/config`, `/phpinfo.php`, ...): who asks for one is banned on the first request |
| `v-change-sys-web-bait` | Makes the decoy files hold a made-up login per website; who tries it later is recorded and banned |
| `v-change-sys-tripwire` | Tripwires on ports the server offers to nobody (Telnet, remote desktop, databases) |
| `v-change-sys-panel-decoy` | A login page like the panel's on the port attackers expect it on (8083), which logs nobody in |
| `v-add-user-browser-block`, `v-delete-user-browser-block`, `v-list-user-browser-blocks` | One browser kept from an account's websites, its panel sign-in or both, wherever it connects from |
| `v-change-sys-live`, `v-add-live-token`, `v-list-security-now` | Live updates: the dashboard's pages move by themselves (on after the install); a page's short-lived ticket to listen; the last hour by the minute |
| `v-change-sys-block-notice`, `v-list-block-notice`, `v-delete-block-notice-block` | A page for blocked addresses: that they are blocked, why, and a reference code to ask with (on after the install); what such a code stands for, and lifting what blocks its address |
| `v-change-sys-mail-traps`, `v-list-mail-traps` | Trap logins for mailboxes nobody would have, and trap addresses to hide in web pages |

Personal accounts are off after the install. `v-change-mailcraft-accounts yes` allows them for the
whole server (or tick Server settings › Mail › Allow personal accounts in MailCraft); add a user, a
mail domain and a mailbox to the command to say it for those alone, with `no` or `default`.

## Email alerts

Every user can be emailed when something is wrong, at their contact address: on Edit User, **Email
alerts** has what about and how often. `v-check-alerts` runs every hour (Hestia's system crontab, kept
there by the update repair).

| Alert | When |
|---|---|
| Certificates | a website or mail certificate expires within 14 days (with "renewal is failing" for Let's Encrypt ones) |
| Backups | the last local or offsite (incremental) backup is over 36 hours old, or can't be read |
| Disk quota | over 90% of the quota is used |
| Websites | a site doesn't answer, or answers with a server error (5xx), checked from the server |
| Server (administrators) | disk space, memory and swap, stopped or failed services (with a list to ignore), the firewall and CrowdSec's link to it, security updates and a pending reboot, the public IP address no longer being Hestia's, the mail queue |
| Every user's problems (administrators) | a copy of all users' problems, whatever they chose |

A new problem is sent at the next check; one that is still there is sent again after the user's
chosen time (1 hour to 1 week); an "all clear" is sent once when all is fixed. Users start with alerts
off, and so do other administrators; the main administrator (ROOT_USER) starts with everything on.
A failed send is tried again at the next check, and one check failing doesn't stop the others.

## Two-factor authentication by email

Hestia's own two-factor authentication needs an authenticator app. This adds a second way, optional
and per user: with **Enable two-factor authentication by email** ticked on Edit User (by the user, or
an administrator for any user), the login asks, after a correct password, for a 6-digit code sent to
the account's contact email address. A user with an authenticator app too can use either.

- A code is good for one login, for 10 minutes and for 5 tries; only its salted hash is kept
  (`/var/lib/hestia-2fa-email`). A new code can be sent once a minute and 5 times an hour.
- The two-factor step only ever acts for the account whose password was checked: another user name
  sent on that step ends it.
- It fails closed: when a user's second factors can't be read, the login is refused. When a Hestia
  update has changed the login page so that the change can't be put back, the update repair says so
  and the administrator gets a notification naming the users who then log in with their password alone.
- The codes are sent with the panel's mail settings (Hestia's own mail, or the SMTP server set under
  Server settings); test the delivery before turning it on for an account.

## CrowdSec in the panel (optional)

Where CrowdSec is installed (`cscli`; `crowdsec.sh` installs it, and `install.sh` runs that unless told
`--no-crowdsec`), the panel has a **SECURITY** menu (`/list/crowdsec/`) for every user. Its Status tab
(administrators) opens with a threat map: a dark world map where an arc flies from each place attacks came
from (the last 24 hours or 7 days, placed by CrowdSec's own GeoLite2 data) to this server.

What `crowdsec.sh` sets up besides the packages:

- **Time-based SSH attacks ban too.** `crowdsecurity/ssh-time-based-bf` and `ssh-time-based-bf_user-enum` (slow
  password guessing and user enumeration) are reports only in the hub (`remediation: false`); a profile put
  first in `/etc/crowdsec/profiles.yaml` bans for them for 4 hours, as the others.
- **Mail logins.** HestiaCP writes Dovecot's and Exim's logs to their own files (`/var/log/dovecot.log`,
  `/var/log/exim4/mainlog`), not to syslog, where CrowdSec's setup looks for them. They are read with their
  program as type, which CrowdSec's dovecot and exim parsers take as they are: failed IMAP, POP3 and SMTP
  logins reach their brute-force scenarios.
- **Bans in nginx too.** The firewall only sees Cloudflare's addresses for a site behind Cloudflare, so
  CrowdSec's bans (all but the community list) are also written to an nginx deny list, through the
  custom bouncer. Its hook only queues each change; `cs-nginx-ban-apply` makes them about every 10
  seconds with one check and one reload of nginx (`journalctl -t cs-nginx-ban-apply`), as a refreshed
  blocklist arrives as tens of thousands of changes. An address on CrowdSec's allowlist `hestia` (the server's own addresses, enrolled devices, the ones added in the panel) is never denied there, and a deny already there for one is taken out: the allowlist reaches nginx too. When CrowdSec doesn't answer, the bans go in as they are; `cs-nginx-ban-apply --sweep` takes allowlisted addresses out at once.
- **HestiaCP's firewall.** HestiaCP restores its saved rules at boot, CrowdSec's among them, whose
  ipsets don't exist yet, which made the whole restore fail: it loads them without CrowdSec's lines
  now, and the bouncer puts its own back. A rebuild of HestiaCP's rules restarts the bouncer, which
  puts its chain back in INPUT.
- It restarts CrowdSec only when its configuration changed: each start signs in to CrowdSec's Central
  API, which refuses servers that sign in too often (403, lifted after a few hours).

- Administrators: CrowdSec's active bans (unban, or ban an IP or range for a time), the alerts of the last
  7 days with the domain they hit, the server's allowlist, the status of CrowdSec and its bouncers, its
  collections (enable, disable, add from a catalog), and the blocklists the firewall applies, with your own
  lists (any https list of IPs and ranges, refreshed every 6 hours). Banning the server's own addresses, private ranges or Cloudflare's ranges is refused.
- Every user, for their own web domains only: the alerts and bans on them, and a block list and an allow
  list per domain. Those are applied in nginx to that domain alone, with the visitor's real address (behind
  Cloudflare too); an allow entry is an exception within the user's own block ranges and never lifts a
  CrowdSec ban. A user whose own address CrowdSec banned (by a scenario, not by an administrator) can lift
  that ban from the page.

The per-domain lists are `geo` variables in `/etc/nginx/conf.d/hestia-web-firewall.conf` and an
`if (...) { return 403; }` in each domain's `nginx.conf_hcpfirewall.conf`: no `allow`/`deny` at server
level, which would stop the http-level deny list of CrowdSec's nginx bouncer from applying to that domain.
Mail is not split per domain: all mail domains share the same ports.

## Cloudflare (optional)

The SECURITY menu's **Cloudflare** tab copies HestiaCP's DNS zones to a Cloudflare
account and keeps them in step every 5 minutes; HestiaCP stays where records are made and changed.
Records that point a live website of this server (its domain and aliases) at this server are proxied
through Cloudflare, so its DDoS protection covers them and the server's address isn't in their DNS;
mail, FTP, SRV and every other record are DNS only. A domain goes through Cloudflare once its
nameservers at the registrar are the two Cloudflare gave its zone (the tab shows them, and where the
nameservers point now).

- **Token:** Cloudflare > My Profile > API Tokens > Custom token with Zone > Zone > Edit and
  Zone > DNS > Edit for all zones of the account. It is kept in `/usr/local/hestia/conf/cloudflare.conf`
  (root only) and never shown again.
- **Whose account:** the administrator connects the server's Cloudflare account; every user may connect
  their own on the same tab, for their own DNS domains. A user's token only ever reaches that user's
  domains (the commands check it, whatever the panel sends), is kept root-only in
  `/usr/local/hestia/data/users/USER/cloudflare.conf`, and the user sees and acts on their own zones only.
  Each zone remembers whose account it is in and is kept in step with that token; the administrator sees
  every zone with its owner. The server's automatic mode leaves users with their own account to it.
- **Only its own records:** records the copy made carry the comment `hestia-sync`; only those are
  changed or deleted. A record already in a Cloudflare zone is taken over when it is the same as
  HestiaCP's; one that differs is kept and reported, and HestiaCP's isn't added beside it.
- **Automatic mode:** DNS domains added from then on, by the users ticked for it, are put on Cloudflare,
  but only once their nameservers are this server's: only a domain's owner can set that, so a domain
  someone adds here without owning it never reaches the account.
- **Subdomains** that are DNS domains of their own go into their parent's zone (Cloudflare's plans below
  Enterprise take whole domains), and only when the same user owns both.
- **Proxy per record:** on HestiaCP's DNS records page, each A, AAAA and CNAME record of a domain on
  Cloudflare has a cloud switch (orange: proxied, grey: DNS only) and proxied records show a cloud beside
  their value. A click sets it and copies the zone to Cloudflare at once; the setting follows the record's
  name and type, so it stays when the value is edited, and is kept only where it differs from the
  automatic rule (and dropped when the record is deleted). The Edit and Add DNS Record pages have the same
  choice (automatic, proxied, DNS only), applied when the record is saved; a new record is copied to
  Cloudflare at once. The DNS domains list gets a Cloudflare column (through Cloudflare with the proxied
  records, pending, or not on Cloudflare) for users with a domain there. Addresses Cloudflare can't proxy
  (private ones) get no switch.
- **Keep DNS only:** names that are websites here but also serve something Cloudflare's proxy won't pass
  (a game server, say).
- A zone whose DNS domain is deleted from HestiaCP, or that is no longer copied, stays at Cloudflare as
  it is: delete it in Cloudflare's dashboard.
- Mail can't go through Cloudflare: MX records keep showing the server's address.

## Web apps: Node.js, Python, Go and others

WEB › **Apps** (and an app icon on each web domain) runs a program behind a web domain:

- **Runtimes:** Node.js (the system's, or LTS versions the administrator installs from nodejs.org on the
  same page, checked against its SHA-256 sums, in `/opt/hestia-runtimes/node`), Python (a `.venv` in the
  app's folder, with the system's Python or any `python3.X` installed with venv), Go (the system's, or
  versions the administrator installs from go.dev on the same page, checked against its SHA-256 sum, in
  `/opt/hestia-runtimes/go`; the app is built with `go build -o server .` and started as `./server`), or
  any other command. Node.js versions installed this way come with yarn and pnpm (corepack, fetched on
  first use).
- **As a service:** each app runs as its user, as its own systemd service (`hestia-app-USER-DOMAIN`):
  started at boot, restarted when it stops, logging to the journal (the page shows it), with a memory
  limit; it can write to its own folder and a private `/tmp` only (the home folder is read-only for it).
- **Port and proxy:** it gets a free local port (`$PORT`, 31000 and up, with `HOST=127.0.0.1`; not
  reachable from outside); the domain's proxy template becomes `hestia-app`, which sends its visitors
  there with SSL, Let's Encrypt, WebSockets and the domain's own nginx includes kept. Removing the app
  gives the domain its template back (its files stay).
- **When the app is stopped** (or doesn't answer), visitors get the domain's own site instead of an
  error: `public_html` through the web server, PHP included. Errors the app sends itself pass through.
- **Only some paths** (the app's settings, or `ROUTE=paths PATHS="/api/ =/sellers.json"`): for a site
  whose pages are static files and whose API is the app. The domain keeps its template and site; nginx
  includes (`nginx.conf_hestia-app`, `nginx.ssl.conf_hestia-app`) send the listed prefixes (`/api/`) and
  exact paths (`=/sellers.json`) to the app, WebSockets included. They are checked with `nginx -t` and put
  back as they were if nginx refuses them.
- **Deploy** (in the background, as the user, its output on the page): clone or pull the Git repository
  when one is set, install the dependencies (`npm ci`, `yarn` or `pnpm` by lockfile; `pip` in `.venv`;
  `go mod download`; or a command), run the build command, restart.
- **Variables:** `NAME=value` lines kept root-only and given to the app by systemd (`PORT`, `HOST`,
  `PATH`, `HOME`, `VIRTUAL_ENV` are the app's own); saving restarts it.
- **Quick Install:** a web domain's Quick Install App page lists **NodeJS**, **NextJS**, **Flask** and **Go**
  too: they make the app (with the Node.js, Python or Go version chosen) and, when its folder is empty, put a small working
  starter app there (a page and `/api/hello`; Next.js with its build command, 1 GB of memory and telemetry
  off; Flask with gunicorn; Go with net/http) and deploy it, ending on the app's page.
- **Bound to its domain:** the app's port answers only nginx (its domain's visitors), its own user and root
  (firewall chain `HESTIA-APPS`: another user of the server can't reach it past its domain). Deleting the web
  domain removes its app; suspending it stops the app, and unsuspending starts it again if it was running
  (hooks in `v-delete-web-domain`, `v-suspend-web-domain`, `v-unsuspend-web-domain`, also used for a whole
  user).
- The update repair keeps the template, the hooks, the firewall rules and every app's service in place, and
  removes an app whose web domain has been gone for 2 minutes.

| Command | Does |
| --- | --- |
| `v-add-web-app`, `v-change-web-app`, `v-delete-web-app` | Make, change and remove a domain's app |
| `v-change-web-app-env`, `v-change-web-app-state` | Its variables (from a file); start, stop, restart |
| `v-deploy-web-app` | Pull, install, build, restart (`--wait` to do it in the foreground) |
| `v-add-web-app-starter` | A starter app (node, next, flask or go) in the app's empty folder |
| `v-list-web-app`, `v-list-web-apps`, `v-list-web-app-log` | One app with its state, a user's apps, its log |
| `v-list-sys-runtimes`, `v-add-sys-nodejs`, `v-delete-sys-nodejs` | Node.js, Python and Go versions; install or remove a Node.js version |
| `v-add-sys-go`, `v-delete-sys-go` | Install (or update to the newest patch release) or remove a Go version, like `1.25` |

### Heavy traffic: workers that follow the load, a database pool

For an app with many visitors at once. Both are settings of the app (the **Heavy traffic** card of
its page, or `v-change-web-app`), carried out by one service, `hestia-app-autoscale.service`, that
looks at every app each 5 seconds.

- **Workers follow the load** (`SCALE=yes|no`; on unless turned off for a Python app started with
  uvicorn or gunicorn, the only ones that can add and stop workers while running). The app starts
  with `WORKERS` workers; one is added when all are busy and the server still has CPU to spare,
  one is given back after 5 idle minutes, between `WORKERS_MIN` and `WORKERS_MAX` (2, and 2 per
  CPU core, when not said). A worker is only added while 250 MB are free under the app's memory
  limit. Turn it off for an app that keeps things in its own memory: each worker has its own.
- **Database pool** (`POOL=yes POOL_DB=name`; off unless turned on). The app reaches its PostgreSQL
  database through pgbouncer on `127.0.0.1` port `6432` (also given to it as `DB_POOL_HOST` and
  `DB_POOL_PORT`), so that thousands of app connections share `POOL_SIZE` real ones (20). The pool
  grows towards `POOL_MAX` (85) while the app waits for a connection, shrinks back after 10 quiet
  minutes, and always leaves PostgreSQL room for everything else. pgbouncer is installed when the
  first app asks for a pool; its files are written by the kit, and a file made by hand is kept
  beside them as `pgbouncer.ini.before-hestia`. The app's own database address has to point at
  port 6432, with the same name and password. The pool hands out a connection per transaction: an
  app that keeps session settings or advisory locks between queries can't use it.

For every site, the repair also raises nginx to 16384 connections and 65536 open files per worker
when it has less (HestiaCP's own file says 1024), and every app may hold 65536 open files.

## New web domains: DNS records and placeholder page

- **Subdomains get their DNS records.** Stock HestiaCP adds no record for a web domain like
  `blog.example.com`, and its "DNS Support" box makes a zone of its own for it, which nobody asks for. Here
  `v-add-web-domain` (a hook the update repair keeps in place) adds an A record, and AAAA when the domain
  has IPv6, for the domain and its aliases to the user's zone of the parent domain (the longest one), with
  the server's public NAT address when it has one. Names that already have an A, AAAA or CNAME record are
  left alone; Cloudflare sync copies the records on. The panel no longer makes the extra zone.
  `v-add-dns-on-web-domain USER DOMAIN` does the same by hand, for domains added before.
- **A maintenance page.** New web domains start with a modern placeholder page (light and dark, no
  outside files, not indexed) instead of HestiaCP's "Coming Soon". It checks now and then and reloads
  itself once the real site, or a web app that was stopped, is back; its bar fills up to the next check.
- **HTTPS by itself.** Every 5 minutes `v-update-web-ssl-auto` looks at the web domains that have no
  certificate yet. Once public DNS (Cloudflare's and Google's resolvers) has an A or an AAAA record for
  the name, whichever comes first, it serves a one-time token for a moment and fetches it at that
  address, as Let's Encrypt will: only a name that really reaches this server (straight, or through
  Cloudflare) is sent to Let's Encrypt, with each of its aliases that does too, and the domain is then
  redirected to HTTPS. A name that points elsewhere, or a request that fails, is looked at again after
  1 hour, then 2, 4… up to once a day, so Let's Encrypt's limits are never reached. `--dry-run` shows
  what it would do, `--domain NAME --now` tries one domain at once; domains listed in
  `/usr/local/hestia/conf/ssl-auto-skip` are left alone, and the file `/usr/local/hestia/conf/ssl-auto-off`
  turns it off. Without it, a new domain behind Cloudflare loops between HTTP and HTTPS until someone
  adds a certificate.

## Maintenance notices

Server › **Maintenance** (administrators) tells every user about planned work: a server restart, an
update, or other maintenance, starting now or at a set time, with how long it should take and an
optional message.

- Every user with a contact address (suspended users aside) gets an email, and a notification in the
  panel's bell; every panel page shows a banner while it is planned or under way.
- Planned work announced at least two hours ahead gets a reminder an hour before.
- With **Restart the server at the start**, `v-check-sys-maintenance` runs `shutdown -r +1` at the
  start time. A restart is not made if the check comes more than 30 minutes late (the server was off),
  and only one restart can be planned at a time.
- Everyone is told when it is over: after a restart as soon as the server is back, otherwise when the
  planned time is up, or when an administrator presses **Finish**. **Cancel** tells those who were told.

- Times are given in each person's own time zone: the panel shows them in the time zone of the
  device it is opened on (a start chosen under **Later** is that device's time), and emails and
  notifications use the time zone the panel last saw on that user's device (`v-change-user-timezone`,
  kept in `data/users/USER/timezone`; the server's until then).

From a shell: `v-add-sys-maintenance reboot '2026-12-13 03:00' 15 'Kernel update' 'Message' yes`, or
`v-add-sys-maintenance update now 10 'Mail server update'`.

### Website visitors

With **Show a notice to website visitors** (on by default), visitors of the hosted websites see a
small bar from a day before until the work is over, in their own device's time zone, with no title or
message. nginx adds the bar's script tag before `</body>` of each HTML page
(`/etc/nginx/conf.d/hestia-maintenance-banner.conf`, written only while it is needed), and each
website serves the script and the notices (`/.well-known/hestia-maintenance.js` and `.json`).
Pages that are open read the notices again (every 15 seconds while work is under way or due within
the hour), so the bar turns into "in progress" at the start and into "finished" (or "cancelled")
when an administrator presses **Finish** or **Cancel**; visitors who never saw the notice are not told
it is over. Leave a domain out in `/usr/local/hestia/conf/maintenance-sites-skip`, one per line.

### Web apps

Each web app chooses how it shows the notice (Apps page › **Planned server maintenance**,
`MAINT_NOTICE`):

- **auto** (default): looked at on every deploy. A built single-page app (`dist/`, `build/`, `out/`
  ... `index.html`, or the domain's `public_html/index.html` when the app only gets some paths) gets
  the notice script in that page; other apps that answer with HTML get nginx's bar; an API gets
  nothing.
- **bar**, **own** (the app shows it itself) or **off**.

On every deploy a ready-made component for the app's framework is written once into the app's folder
(`src/hestia/` for React, Next, Vue and Svelte apps, `.hestia/` otherwise), to place and restyle; it
is never overwritten. Apps read the notices from `/.well-known/hestia-maintenance.json` or from the
file named in `HESTIA_MAINTENANCE_FILE`. `MAINT_BEFORE` and `MAINT_AFTER` are commands run as the
user 5 minutes before the start and after the work (apps that were running and stopped are started
again). `v-update-web-app-notice [USER [DOMAIN]] [--missing]` does the same for existing apps without
a deploy; the kit's repair runs it with `--missing`, which also puts the script back into a built page
that lost it.

### Cloudflare

For zones the kit keeps on Cloudflare, the sync adds one Cache Rule per zone, "HestiaCP: planned
maintenance notice, never cached", for paths starting with `/.well-known/hestia-maintenance`: not
cached, and the server's own browser headers kept (a zone's Browser Cache TTL would otherwise keep the
script for hours). The API token needs the permission **Zone › Cache Rules › Edit**; without it the
zone says why (`CACHE_RULE` in `v-list-cloudflare-zones '' json`) and the DNS copy goes on.

## Security history and patterns (optional, needs CrowdSec)

CrowdSec forgets an alert after a week. `v-update-security-history` (every 5 minutes, in the
crontab of `hestiaweb`) copies its alerts into `/var/lib/hestia-security/history.db` (root only) and
keeps them 400 days. `v-list-security-patterns [DAYS] [json]`, and the **Patterns** tab of the
SECURITY page (administrator), show what no single alert does:

- **Repeat offenders**: addresses caught 3 times or more.
- **Campaigns**: 3 or more addresses with the same tool or the same list of usernames.
- **Networks**: ranges and providers with 4 or more attacking addresses. Nothing is blocked by range.
- **What they go after**: usernames, paths and sites.
- **Stopped at Cloudflare**: for the zones the kit keeps there, what Cloudflare's firewall blocked or
  challenged (read every 15 minutes), and which of those addresses also set off an alert on the
  server. The API token needs **Zone › Analytics › Read**.

All of it is off until asked for, except the history itself.

`v-change-sys-repeat-bans on` bans an address CrowdSec caught on 3 separate occasions in 90 days
(each at least 4 hours after the last) for 30 days, and for good when it is caught again after
that. Alerts about DNS questions don't count: their sender can be faked.

`v-change-sys-ssh-decoy on [PORT]` runs a decoy SSH door (port 2222): it shows the banner of the
real SSH, lets nobody in, and records the usernames and passwords typed (the real SSH never shows
them). Whoever tries a password there is banned for good, and the SSH connections of addresses
CrowdSec has banned are sent to the decoy, so what they keep typing is recorded too. It runs as a
systemd service with no rights of its own (`hestia-ssh-decoy.service`, needs `python3-paramiko`);
the passwords stay in the root-only history. Guesses built from the server's own user, domain or
host names are pointed out.

Neither ever bans, or sends to the decoy, an address of your own: CrowdSec's allowlists, every
address somebody really logged in from (SSH, or the panel in the last 90 days), and the list given
to `v-change-sys-ssh-decoy` as its fifth argument. A password typed at the decoy from one of those
is not kept. A ban lifted on the Bans tab stays lifted until that address is caught again. CrowdSec
has no endless ban: "for good" is ten years. Addresses change hands, so look at the Bans tab now
and then.

### More decoys

Five more traps, each with its own switch, each off until turned on, each shown on the Patterns
tab. They share the rules above: a ban is for good, your own addresses are never recorded or
banned, and a ban lifted on the Bans tab stays lifted.

`v-change-sys-web-decoy on [BAN] [PATHS] [SKIP]` puts decoy paths into every website nginx serves:
files no site has and no visitor asks for (`/.env`, `/.git/config`, `/phpinfo.php`,
`/wp-config.php.bak`, `/backup.sql`, known back doors). A request for one gets "not found", is
recorded (address, site, path, tool) and the address is banned on that first request, within a
second or two. A path a site really serves is never a decoy there: the file exists in one of its
folders, its nginx config names it, or its own access log shows it ever answered with a page.
WordPress's own doors (`/wp-login.php`, `/xmlrpc.php`) are decoys only on sites where neither the
files nor the log show WordPress. The nginx configuration is tested before it is loaded and put
back if nginx refuses it; new websites get the paths within 5 minutes. An address inside the
ranges nginx trusts for the visitor's address (Cloudflare's) is recorded but never banned.

`v-change-sys-web-bait on` (needs the decoy paths) makes the paths that would hold passwords
(`/.env` and its kin, `wp-config` backups, `/.git/config`) answer with a file that looks real. It
holds a made-up login, different for every website, that exists nowhere. Whoever tries it later on
SSH, mail, FTP or the panel shows that the stolen file was used, from which address, and from which
website it was taken: the 5-minute run finds the names in the login logs, records the use and bans
the address.

`v-change-sys-tripwire on [PORTS] [BAN] [PORT]` sets tripwires on ports the server offers to
nobody outside: 23, 445, 1433, 2323, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 9200, 11211, 27017.
The firewall sends such connections to `hestia-tripwire.service` (port 2223, no rights of its
own), which serves nothing and notes the address, the port asked for and the first thing sent (on
Telnet: the username and password typed). Only a connection that was really opened is noted, so a
forged sender gets nobody banned. A port the firewall lets in, or one passed on to a container, is
left out, checked every 5 minutes; private addresses are never sent there. IPv4 only. A server
behind a router only sees the ports the router passes on.

`v-change-sys-panel-decoy on [PORT] [BAN]` is for a server whose panel was moved off its usual
port: a login page that looks like the panel's on 8083 (`hestia-panel-decoy.service`, no rights of
its own, a certificate of its own). It logs nobody in and records every username and password
typed; who tries a password is banned. The real panel's port, or one in use, is refused. When what
was typed is really the password of that user, it is not kept and the address is not banned; the
Patterns tab says so instead, because if that was not them, a stranger knows the password.

`v-change-sys-mail-traps on [BAN] [NAMES]` looks for two things in the mail logs, with nothing new
listening. Trap logins: a login attempt for a mailbox that does not exist on a mail domain of the
server and whose name nobody would have (test, guest, demo, backup, scanner, and the
usual support, info, admin, contact; `NAMES` gives your own list). A name that is a mailbox or an
alias on that domain is no trap there: once such a mailbox is created its name stops being a trap
within 5 minutes, and the ban of an address that had tried it only once or twice (most likely its
owner, a little early) is lifted, while whoever kept guessing stays banned. Trap
addresses: every mail domain gets an address nobody was ever given; `v-list-mail-traps` shows it
with the hidden link to paste into a page of that domain's website. Mail for one comes from
somebody who harvested it, and the bait logins count as trap addresses too. The sender is recorded
and banned, unless it is a server of one of the big mail providers, which carry everybody else's
mail as well. An address a mailbox was really logged in to from in the last 90 days is never
recorded or banned.

### Live updates

Sign-ins and events, Held sign-ins, Devices, Bans and the Overview's "Right now" graph move by
themselves, without a reload. The installer turns this on (`--no-live` leaves it off;
`v-change-sys-live on|off|status` any time). It runs [Centrifugo](https://github.com/centrifugal/centrifugo),
downloaded from its GitHub releases and checked against a checksum the kit carries, as an
unprivileged user on 127.0.0.1 only; the panel and the dashboard's own address pass pages on to it.
A page gets a 15-minute ticket naming what its user may hear, by the same roles its views go by,
and a message only says that there is news (the graph's: counts of the whole server): the rows
always come from the panel. The panel's own web server starts with room for some 4,000 open pages
and grows when it runs out.

### Block notice

An address the firewall blocks (CrowdSec, a blocklist, fail2ban) gets no answer, so a real person
behind it can't tell what happened. With the block notice, which the installer turns on
(`--no-block-notice` leaves it off), its connections to ports 80 and 443 are answered by one small
page: that the address is blocked, the kind of reason in plain words (English or Spanish), whom to
write to and a reference code. `v-list-block-notice CODE` tells whose the code is, what blocks the
address now and how to lift it. Mail, SSH, the panel and every other port stay silent, and an address
gets 12 answers a minute.

In the security dashboard, **Protection › Reference codes** (administrators) does the same with a form
and lifts the blocks (`v-delete-block-notice-block`). An address on a shared list also goes on the
allowlist, or the list would block it again. A listed ban on a whole network can't be lifted for one
address.

`v-change-sys-block-notice on [CONTACT]` sets whom the page names: an email address, an `https://`
link or a few words (`--notice-contact=` at the install). With `auto`, how it starts, it is `sentinel@`
this server's main mail domain, or `abuse@` or `postmaster@` there, whichever is a mailbox; with
`none`, or without such a mailbox, "the administrator of this website". On a server installed from the
fork, `sentinel@` is made together with the other role mailboxes when that domain is added; set its
password in the panel to read it.

The page comes from `hestia-block-notice.service`, which runs as `nobody` and serves nothing else
(ports 8910-8921, reachable only through the firewall's redirect, and 8922 on this machine for
nginx). nginx sends it the visitors it turns away itself: a banned visitor who comes through
Cloudflare, an address a user keeps from their websites (`v-add-web-domains-block`), the web firewall
of a domain and a blocked browser. Every website gets a small part for that
(`nginx.conf_00_block_notice`), new ones within a minute; those blocks hold without it too.

The blocklists hold for visitors through Cloudflare the same way, on websites, webmail and the panel
(its own web server, which gets the single-address bans for them too): very large
lists, networks, IPv6 and CrowdSec's community list. This part goes when the notice is turned off
(the firewall still blocks whoever connects directly). Certificate checks, and the check-ins and
remote access of enrolled devices, stay open to everyone, and trusted addresses pass, as in the firewall; a device
that checks in through a VPN or hosting network doesn't make that address trusted for the lists.

### One chance for listed addresses

`v-change-sys-blocklist-chance on` (off after an install) lets an address that is only on a blocklist
into the websites until it asks for something nobody but an attacker wants: a `.env` or `.git` file, a
web shell, a database dump, an exploit, or with a scanner's name. That first request gets the block
notice and the address is banned for good, everywhere, within seconds. Webmail, the websites of the
administrator's own account, the panel, SSH and mail stay closed to listed addresses, and an address
this server banned itself gets no chance. The block notice must be on; without it, or anything else
this rests on, listed addresses are blocked at once as before. `off` goes back to that.

Listed addresses are often shared (a VPN), so with it on, a browser that has signed in before reaches
the panel, the security dashboard and webmail from one, and signs in there as usual. The panel knows it by the signed cookie of
its visitor footprint, webmail by a random cookie given once a sign-in went all the way. It is
forgotten 180 days after its last sign-in, and webmail's when the mailbox's sessions are ended. A
sign-in to webmail opens only webmail. No browser gets past an address this server banned itself.

### Blocking a browser

`v-add-user-browser-block USER VISITOR [sites|signin|both] [DAYS]` keeps one browser away wherever it
connects from: from USER's websites, from signing in to USER's account in the panel (a session it has
ends), or both. VISITOR is its id in the visitor footprints; in the security dashboard, open the
visitor and use **Block this browser**. A browser that clears its cookies is recognized by its
fingerprint on the same network or in the same city, and blocked again within a minute. Another
browser or device is not affected, and a device just like it on the same network can be taken for it.
Mail apps and webmail are not covered. Nobody can block the browser they are using.

### Security dashboard

A page of its own over the security history, at `/list/security/` on the panel (panel login,
administrators only; **Security › Dashboard** opens it). It reads CrowdSec's alerts, Cloudflare's
firewall events and the decoys as one stream:

- **Overview**: how much happened in the period (24 hours to 90 days), attacks per day by source,
  the threat map, the latest events, the bans standing by reason, and the traps.
- **Over time**: attacks and bans per day, a weekday-by-hour grid, what each source caught.
- **Where from**: the threat map (every place attacks came from, all sources, any period), and
  countries, networks and US metro areas with the addresses banned now.
- **US metro map**: a live map of the United States by metro and micro area (see below).
- **Websites**: what was aimed at one website: what was tried, the paths asked for, who.
- **Look up an address**: everything on record for one address, with ban, lift and allowlist.
- **Traps**: each decoy's switch.

`v-list-security-dashboard overview|timeline|geo|world|us [DAYS] | usmap | address IP | sites | site DOMAIN [DAYS]`
prints what the page shows as JSON. With the dashboard installed, the panel's Security tab is the
short version for administrators: no Alerts tab, and Patterns as a summary with a link to the
dashboard (`?full=1` shows the full detail there as before).

The dashboard can have an address of its own: `v-change-sys-security-dashboard on NAME` (`off` takes
it away). The address is that name under the domain of the server's own name (a server called
`webserver.example.com`, named Watchtower: `watchtower.example.com`); a whole address can be given
instead (`on watch.example.com [NAME]`). `install.sh` asks for the name when it is run by hand
(`--security-name=`, `--security-domain=` for another address, `--no-security-domain` for a run
without questions). The
address becomes a web domain on the nginx template `hestia-security`, owned by the administrator (whose limit of
websites goes up by one when it is full; under another user's domain it is made for that user, so
that its DNS record lands in their zone, and then handed to the administrator), with a certificate
made like any other web domain's. Anyone can open it and gets the panel's login; an administrator who signs in gets
the dashboard, under NAME when one was given. Nothing else of the panel is reachable there: the web
server passes on the login, the dashboard and the files those pages load, and answers "not found" to
the rest. Panel step `20-front-address.py` lets the panel take the visitor's real address from the
web server (proven with a secret in `data/security-dashboard.panel` that only the two can read), so a
password guesser at that address is banned like one at the panel's own port.


#### US metro areas (Census CBSA)

US attacking addresses are placed in the US Census Bureau's Core-Based Statistical Areas (metro and
micro areas such as "Dallas-Fort Worth-Arlington, TX") by the latitude and longitude CrowdSec's
GeoLite2-City gives them. Only addresses placed within 100 km get one; "somewhere in the US" does
not. `lib/hcp_cbsa.py` fetches the Census cartographic boundary file (`cb_YEAR_us_cbsa_500k.zip`,
newest vintage, looked for again every 180 days) into `/var/lib/hestia-security/cbsa.json`, and the
5-minute `v-update-security-history` places the week's addresses once (table `metro` of the history;
`--cbsa` fetches the boundaries again now). The metro area shows on the address lookup, under Where
from, and in `v-list-security-patterns` (`METROS`, and `METRO` on each repeat offender).

**US metro map** draws them the way the Census Bureau's national metro area wall map does: Albers
equal-area, Alaska, Hawaii and Puerto Rico in boxes below, every metro and micro area with the state
lines over them (shapes built once per vintage into `cbsa-map.json`, with the states'
`cb_YEAR_us_state_20m.zip`). Areas attacks came from are shaded by how many; arcs run from the busiest
to this server, areas hit in the last hour pulse, and the page asks again every 30 seconds while it
is open. Scroll or pinch to zoom, drag to move; hovering an area shows its numbers, clicking it lists
its addresses (each a link to the lookup).

### Devices and assets

The dashboard's **Devices** section lists the phones, tablets and computers enrolled with a one-time
code, whether each keeps to the device policy, and how each fact is known (reported, proven by a
passkey or the phone's security chip, worked out, or said by its owner). Windows, Apple (iPhone,
iPad, Mac) and Android management each stay off until the administrator turns them on in the
dashboard; Apple needs your own push certificate and Android your own Google Cloud project. The
Hestia app for Android is in `android-app/` as source: build and sign it with your own key (its
`keystore.properties` is never in this repository).

**Assets** keeps what the business knows about the devices it owns:
- status, who has it, where it is kept, cost, vendor and warranty
- check-out and check-in, with an acceptance the person signs on a one-time link (`/mdm/accept.php`)
- straight-line depreciation, and audits on an interval with warnings before they are due
- repair and maintenance records
- printable labels (Avery 5160 and 5163 sheets, or a label printer) with a QR code that opens the
  device in the dashboard and a Code 128 barcode of its asset tag

These follow [Snipe-IT](https://github.com/grokability/snipe-it) (AGPL-3.0), kept as the fork
[bobcom2/snipe-it](https://github.com/bobcom2/snipe-it/tree/bezearops). They are written anew for
this kit: no Snipe-IT code is copied.

### Mailbox authenticator

A mailbox's owner sets up an authenticator app (TOTP), a personal email, a phone number and
security questions on the Security page next to MailCraft (`https://webmail.<domain>/security.html`),
linked from MailCraft's sign-in and from Roundcube's settings. Once an app or a personal email is
there, a webmail sign-in (MailCraft, Roundcube) from an address the mailbox has not used, a new
country, a VPN or hosting network, or after travel that is not possible asks for a code besides the
password. A browser can be trusted for 30 days: it then skips the code when only the address is new.
Wrong codes count for fail2ban like wrong passwords. A mailbox with neither is let in as before, and
mail apps (IMAP, POP3, SMTP, CalDAV) are not asked for a code (see Held sign-ins below for what
they are checked for).

Lost phone: staff whose role has "Reset authenticators" ask for a reset in the dashboard
(**Authenticators**). It waits 24 hours; the owner is told and can stop it. Staff with "Lift reset
wait" end the wait after checking the owner (a call back to the number on file, a code to the
personal email, security questions only on top of one of these), with a reason that is recorded.
With the two-person rule (per organization, on by default) the person who asked cannot lift it.

Secrets are kept sealed in `/var/lib/hestia-mfa/mfa.db` under the key
`/usr/local/hestia/conf/mfa.key`: keep that key in the server's backups, without it no secret can be
read. Commands: `v-list-mailbox-mfa`, `v-reset-mailbox-mfa`, `v-delete-mailbox-mfa-reset`,
`v-lift-mailbox-mfa-wait`, `v-send-mailbox-identity-code`, `v-change-org-mfa-setting`,
`v-change-mailbox-recovery` and `v-delete-mailbox-trusted-device`.

### Held sign-ins

A sign-in with the right password from the wrong place is stopped, and the mailbox's owner is asked
"This was me" or "Not me" somewhere other than that mailbox (`lib/hcp_hold.py`).

- **A held sign-in**: a mail or calendar app (IMAP, POP3, sending, CalDAV) from a network the
  mailbox never used, in a country it knows. Only that network is refused; everything else on the
  mailbox keeps working. Apps are approved per network (provider and country), not per address.
- **A mailbox hold**: a sign-in from a new country, after travel that is not possible, from a VPN or
  hosting network, or from an address in the security history. Until the owner or an administrator
  answers, only the mailbox's usual places sign in. Mail keeps arriving; nothing is deleted.
- **The notice** goes to the personal email (never only to the mailbox), with both answers as links
  to the Security page; a link does nothing by itself, the owner still presses the button there. A
  mailbox with nothing on file is held only on the strong signals, and its organization's
  administrator is told and answers in the security dashboard (**Held sign-ins**, permission
  "Release held sign-ins"); a new network in the same country is let in and shown to the owner.
- **This was me** approves the network (a new country: for a trip of some days, or for good).
- **Not me** bans the address (for the whole server only when no mailbox here uses its network; never
  the address the answer comes from), blocks the network for that mailbox, ends every session, and
  lets only the usual places sign in until the password is changed. The Security page has **Change
  your password**; it asks for the current password too.
- **Guessing**: 10 failed sign-ins from 5 or more addresses in 24 hours on one mailbox ban those
  addresses for 7 days. Failures from networks the mailbox itself uses are not counted: that is an
  app with an old password, and the owner is told so.

Three modes, for the server (`v-change-sys-hold-setting MODE off|watch|on`) and per organization
(`v-change-org-hold-setting ACCOUNT MODE off|watch|on|default`): `off`, `watch` (the default:
everything is decided and recorded, nothing is refused and nobody is told; what would have been
held is listed in the dashboard) and `on`. Watch for a week before turning it on. The server's `off`
turns it off for everybody at the next sign-in.

How each door asks:

- **Mail apps**: Dovecot's auth policy (2.2.27 to 2.4; 2.4 has its own wording of the settings) asks `hestia-policy.service`
  (`lib/hcp_policy.py`, 127.0.0.1:8793) after the password was right; Exim's sign-ins go through
  Dovecot, so sending is covered. `reapply.py` writes `/etc/dovecot/conf.d/99-zz-hestia-policy.conf`
  and, for Dovecot and root only, `/etc/dovecot/hestia-policy.conf.ext` with the secret, checks that
  Dovecot still reads its settings and takes both files back if it does not. With no answer in
  2 seconds a sign-in goes through as before.
- **MailCraft and calendars**: the JMAP proxy (`mfa.py`, `jmap-proxy-mfa.patch`).
- **Roundcube**: the plugin `hestia_security`, which also ends a session within a minute after
  "Not me" or a new password.
- **Tachyon**: the plugin `tachyon/hestia-security`, which `reapply.py` puts among Tachyon's plugins
  and turns on. Tachyon has no page that takes a code: a sign-in that owes one is told to sign in
  once at MailCraft from the same place. Its remembered sessions end when the password changes.
  On Hestia 1.10.11, where Apache runs no PHP outside websites, `reapply.py` also has nginx serve
  Tachyon's PHP: its webmail answered "503 Service Unavailable" there. SnappyMail's template is the model.

Addresses on the server's allow list, private addresses and the server itself are never held. The
data is kept with the authenticator's (`/var/lib/hestia-mfa/mfa.db`). Commands:
`v-list-mailbox-holds`, `v-change-mailbox-hold`, `v-list-mailbox-networks`,
`v-delete-mailbox-network`, `v-change-sys-hold-setting`, `v-change-org-hold-setting`,
`v-list-guessing-bans` and `v-delete-guessing-ban`.

### One mailbox at a time

An administrator can act on one mailbox and leave the other mailboxes of its account alone
(`hcp_hold.staff_act`; `v-change-mailbox-state MAILBOX end|hold|password|release|unask REASON`):

- **End its sessions** (`end`): every webmail session, mail app and calendar app of the mailbox is
  signed out. The password stays, so whoever has it signs in again.
- **Hold the mailbox** (`hold`): nobody signs in to it, from anywhere, until `release`. Mail sent to
  it keeps arriving. Every door says why: "This mailbox is held by its administrator".
- **Ask for a new password** (`password`): the mailbox is signed out, and until the password changes
  only the places it usually signs in from can sign in. MailCraft shows a bar that stays, Roundcube
  opens on **Change your password**, a mail app elsewhere is told to change it in webmail. It ends
  by itself once the owner or an administrator sets a password, or with `unask`.

It works whatever the holds' mode is (off, watching only, on). A reason of a few words is asked for
and recorded with who did it. The owner is told at the personal email on file and by a note in the
mailbox (a hold leaves no note there: nobody could open it), without the reason; the account and
the main administrator are told with it. In the security dashboard a mailbox's panel has the
buttons, how the mailbox stands and what was done to it before. They need the permission "Act on a
mailbox" (`mailbox_act`), and somebody who is not an administrator acts only on the mailboxes of
their own account.
`v-list-mailbox-state [MAILBOX]` shows how one mailbox stands, or every mailbox held or asked.

The automatic response uses the same: an attacker's address found signed in to a mailbox gets that
mailbox alone signed out and asked for a new password, and
`v-change-sys-response release-one ID MAILBOX` lets one mail account an incident held back in and
leaves the others held.

How fast: a mail app is dropped, refused or let back in at once. An open MailCraft or Roundcube
session ends within a minute, Tachyon's at its next request. For up to a minute after a hold, an
address that had just signed in to MailCraft can still open a session there (it ends with the
others); after a release MailCraft can refuse for 20 seconds more at an address that tried while
held.

### A lost or rooted device

A device marked lost or compromised, a retired one, and a phone or tablet found rooted where the
device policy does not allow it lose everything that trusted them, in one place
(`hcp_mdm_watch.untrust`): the passkeys, the computer registration, the trusted browsers (the ones
that skip the second factor) and the sign-in certificate. The account's panel sessions are closed.
A trusted browser that another active device of the account also uses is kept, like a shared
passkey.

- **Rooted for sure and not allowed:** untrusted once, not at every check. The device stays
  enrolled and is not watched by itself.
- **"Suspected":** told once, nothing is removed.
- **Allowed** by the policy or for that one device: left alone. Computers are not judged for this.

**The watch list.** Marking a device lost puts it on the watch list, unless the box beside "Mark
lost" is unticked (`v-change-mdm-device USER ID lost nowatch`). Any device can be put on or taken
off on its page in the dashboard, with the administrator's password, or with
`v-change-mdm-device USER ID signout yes|no`. Marking it found takes it off; what was removed comes
back only by adding it again. A watched device is noticed when it is used again:

- its enrolled browser comes to the panel
- a trusted-device cookie that was taken away is shown at sign-in
- its sign-in certificate is presented, revoked or not
- the computer check runs, also with a registration that was removed
- the Hestia app for Android, Windows management or Apple management checks in

Each time, the account's panel sessions from that address are closed (all of them when the address
is not known), a line goes to the device's history, the account's log and the event log, and the
account and the main administrator are told, once an hour per device at most. The notice names the
account's mailboxes with a mail app connected from that address, or signed in to from it in the
last day, each with a link to its panel in the dashboard; nothing is done to them. The enrolled
browser gets a page, "This device was signed out", with the reason. It is answered with 401: the
panel's web server replaces a 403 with its own error page. An administrator's own watched device is
signed out too. A personal device's address is used to close the sessions and is not kept.

Limits: a panel session records the address it was opened from, not the browser, so whoever shares
an address with a watched device is signed out of that account's panel with it; other accounts are
not touched. At the sign-in page itself a sighting alerts and closes the sessions already open, but
does not refuse the sign-in: the second factor is asked, as for any untrusted browser, and the
enrolled browser is signed out on its first page.

### The server backup

Hestia's backups hold the accounts: their websites, mail, DNS zones and databases. The server
backup (`lib/hcp_serverbackup.py`) holds the rest, so that the server can be built again as it
was. It is set up where incremental (restic) backups are (`v-add-backup-host-restic`), goes to the
same place as one more repository beside the accounts' (`_server`, a name no account can have)
and has a key of its own. It runs every night at 06:20 (`v-backup-sys-server`, in Hestia's system
crontab, kept there by the update repair).

| Taken | How |
| --- | --- |
| `/etc`, the panel's `conf`, `ssl` and `data`, the crontabs, root's home | as files |
| `/opt`, `/usr/local`, `/srv`, `/var/www`, the homes of people who are not panel accounts | as files |
| The kit's records (`/var/lib/hestia-*`), the webmails, calendars, Samba, Redis, CrowdSec, fail2ban, the spam filter, Docker's named volumes | as files |
| SQLite files under `/var/lib`, `/opt` and `/srv` | copied through SQLite and checked, so a file in use is whole |
| MariaDB and PostgreSQL databases that belong to no account, PostgreSQL's roles, MariaDB's sign-ins | dumped; a stopped PostgreSQL cluster is taken as it lies |
| MongoDB | dumped when the backup has a sign-in (`v-change-sys-server-backup mongo FILE`, a `mongodump --config` file); without one its data folder is copied while it runs, with a warning |
| Docker | what each container was started with, the networks, the compose files; images are downloaded again |
| Inventory | lists of what is installed and switched on |

Left out: the accounts (they have their own backups), caches in the homes (`.cache`, `.npm`,
`.cargo/registry` and the like), the panel's own PHP and web server, open sessions, the offline
map and what is downloaded again. Every backup carries a manifest of what was taken and what was
not. `v-backup-sys-server plan` shows the list and the sizes and sends nothing.
`v-change-sys-server-backup add PATH` takes one more folder, `skip PATH` leaves one out.

The upload is limited to 10 MB a second and runs at low priority. How many backups are kept
follows the accounts' setting (`restic.conf`).

**The recovery sheet.** The key of this repository is on the server only
(`conf/server-backup.key`), and the accounts' backup keys are inside the backup: without it
nothing can be opened once the server is gone. `v-list-sys-server-backups recovery` prints, on a
terminal only, where the backup is and its key. Keep that somewhere else, then say so
(`v-change-sys-server-backup key-saved yes`, or **I have stored it** in the dashboard). Until then
every test warns and the main administrator is alerted. The dashboard never shows the key.

**Tested every week.** The restore test (`v-check-restore-test`) tests the server backup after
the account whose turn it is, or alone with `v-check-restore-test now _server`: the collected
part and a sample of 200 other files are restored into a folder of their own and compared, every
SQLite file is opened, every dump is read to its end. A warning from the night it was made (a
database taken while running) is repeated there.

**Alerts** (Backups, for the main administrator): the last run failed, no good backup for 50
hours, the restore test failed, the recovery sheet is not kept somewhere else.

**Bringing something back.** `v-restore-sys-server-backup SNAPSHOT FOLDER [PATH...]` writes into
a folder under `/var/tmp`, `/tmp`, `/mnt` or `/media`, never over the live server; from there it
is put in place by hand. `v-list-sys-server-backups snapshots` lists what there is.

In the dashboard (Restore tests): the state of the server backup, its last run, **Back up now**,
**Test it now**, on and off.

Limits: a dump is as good as the moment it was made, and a restore test opens the dumps, it does
not start the services from them. Rebuilding a whole server from this backup is a job by hand,
with the inventory lists as the guide.

### Visitor footprints (optional)

`v-change-sys-footprint on [alert|off] [honor|ignore] [KEEP_DAYS]` keeps a layered record of who
visits the panel and links it to the account at login (`lib/hcp_footprint.py`, SQLite in
`/var/lib/hestia-footprint`):

- **Guests**: a request without a signed-in user gets a visitor id (UUIDv4) and the cookie `hcp_fp`
  (Secure, HttpOnly, SameSite=Lax; a cookie id signed by the server). Panel step `24-footprint.py`
  makes `inc/main.php` include `inc/hcp_footprint.php`; it does nothing while the feature is off and
  never stops the panel when the footprint can't be written.
- **Network layer**: country, region, city, postcode, coordinates, network (GeoLite2, CrowdSec's
  copy), US metro area, a hosting/VPN network, an address the security history knows, Cloudflare's
  country and JA3/JA4 headers when Cloudflare sends them.
- **Browser layer**: `js/custom_scripts/hcp-footprint.js` sends, once per browser session, a
  fingerprint (user agent, screen, languages, time zone, cores, memory, touch, canvas and WebGL; the
  hash is made again on the server from the parts), the time zone and the language, to
  `/footprint/collect.php`. Coordinates only when a page calls `HestiaFootprint.locate()` and the
  visitor allows it. With `honor` (default), a browser that sends Global Privacy Control keeps no
  fingerprint.
- **Linked back**: a visitor who comes back without the cookie is linked to the visitor it was when
  the fingerprint, network or city and time zone match one of the last 90 days.
- **Risk notes**: a time zone that doesn't fit the address's place, impossible travel, hosting/VPN
  network, known attacker.
- **Login**: after the password and second factor, before the session is handed over, the visitor
  is linked to the account in one transaction and the account's security profile gets the place. A
  country, region, network or travel the profile hasn't seen (or the risks above) asks for a step up:
  with `alert` (default), a notification and an email to the account. The first login only sets the
  baseline.
- Guests never linked to an account go after KEEP_DAYS (180); reapply step `footprint` does that
  daily and keeps the service running.

`v-list-footprint [ADDRESS|USER|VISITOR|summary|recent|profiles|dashboard]` and
`v-list-user-security-profile USER` show what was kept, and the security dashboard's **Visitors** page
lists the visitors (filter by guests, signed in or risk notes), each account's known places and
logins, and opens one visitor's location layers, fingerprints, risk notes and requests. A website (or web app) can use it too: `v-add-web-footprint USER DOMAIN` passes
`/.well-known/hestia-footprint/` to the local service `hestia-footprint.service` (127.0.0.1:8792)
and prints a token. The page loads `/.well-known/hestia-footprint/fp.js`; the site's own server calls
`POST /footprint/visit` and, after a login or sign-up, `POST /footprint/stitch` with the token in
`X-Footprint-Token`. Fingerprinting visitors usually belongs in the site's privacy notice, and needs
consent for visitors in the EU.

`v-add-web-footprint all` gives every website on the server (and those added later, through
`reapply.py`) the script in its pages, through nginx. It sends nothing until the visitor agrees: a
small bar asks them, for security purposes, to share their location (in Spanish on Spanish pages),
and the browser's own question follows only "Share location". "No thanks" sends nothing and is
remembered for 180 days; a browser sending Global Privacy Control (with `GPC=honor`) is not asked.
The domain each visitor used is recorded. `v-delete-web-footprint all` undoes it. In the security
dashboard, a visitor's page has a small map of where its coordinates were (the GPS it shared and
the places of its addresses), drawn from the map data on the server.

### The panel's certificate

`v-update-panel-ssl` gives the panel (and mail's default certificate) a Let's Encrypt certificate
for the host name and the security dashboard's own address together, which HestiaCP's own
`UPDATE_HOSTNAME_SSL` can't: the dashboard has a web domain of its own. It uses the Let's Encrypt
account HestiaCP made for admin, proves both names with DNS records made through the server's
Cloudflare token (removed afterwards), and installs with `v-change-sys-hestia-ssl`. `reapply.py`
looks once a day and renews when a name is missing or fewer than 30 days are left;
`v-update-panel-ssl status` shows what the certificate in place holds.

## Moving users to another server

`v-migrate-user USER HOST check|copy|sync|finish|rollback|cancel`, also under Users › **Migrate**
(administrators), moves a user with everything this kit keeps beside HestiaCP's own backup: mailbox
shares, MailCraft personal accounts, web apps, web firewall, alerts, login codes by email and Cloudflare.
The source user is never deleted. The rules, stages and commands are in
[`files/opt/hestia-mail-shares/MIGRATION.md`](files/opt/hestia-mail-shares/MIGRATION.md).

## Limits to know

- When incremental (restic) backups are set up (`v-add-backup-host-restic`), the update repair also
  keeps their nightly run (`v-backup-users-restic`, 05:40) in Hestia's system crontab: Hestia doesn't
  schedule it itself.
- CrowdSec's own bans apply to the whole server. A user's per-domain lists don't reach mail, and the panel
  page reads CrowdSec at each visit (alerts: the newest 300 of 7 days).
- Personal accounts are mailboxes at other providers that this server signs in to for their
  owner (IMAP and SMTP, always encrypted, to public addresses only). They are off until an
  administrator allows them. Each account's password is kept on the server, sealed with a key
  made from its owner's own mailbox password: after that password changes the account is added
  again. They were tested against a Dovecot and Exim server only, not against Gmail or other
  large providers; Microsoft's accounts take no password sign-in and are refused by Microsoft.
- Sharing works between accounts of the same mail domain. The Inbox is not shared by itself
  (share the whole mailbox).
- The calendar on the server is a copy of what MailCraft keeps in the browser: it reaches the
  server a moment after a change and other browsers within half a minute. A change made in two
  places at once ends as the server's. A phone's calendar app reaches it too (CalDAV at
  `https://webmail.<domain>/jmap/dav/`, signed in with the mailbox's address and password; on an
  iPhone: Settings › Apps › Calendar › Calendar Accounts › Add Account › Other › Add CalDAV
  Account, server `webmail.<domain>`), but only that one calendar: it makes no other calendar.
  A shared mailbox's calendar isn't kept.
- In a shared mailbox one may only read, marks (read, flagged) stay in the browser, and the
  mailbox counts as up to date; a move or deletion there is refused and put back.
- Send-as is enforced by the mail proxy, not by Exim: another mail program signed in to the same
  server is not held to it.
- The Internal tag says a signed-in mailbox of the domain sent the message. The server makes no
  SPF or DMARC check for it, and mail received before the install has no tag.
- Confidential is a label (the `Sensitivity` header). It does not encrypt anything.
- A newer HestiaCP may change the mail account pages so that the additions no longer fit. They
  are then left out (the log says so) until this kit is updated; the commands keep working.

## What is in here, and whose it is

| Path | What | Licence |
| --- | --- | --- |
| `install.sh`, `crowdsec.sh`, `files/opt/hestia-mail-shares`, `files/usr`, `files/etc` | This kit: the installer, the HestiaCP commands and panel additions, the configuration | GPL-3.0, as HestiaCP (`LICENSE`) |
| `files/opt/mailcraft-web` | [MailCraft](https://github.com/UCSLabs/mailcraft) 0.16.0 (commit `acc15a9`, plus its later SEC-1 display fix) for the browser, with a phone layout under 700 points wide, built with `patches/mailcraft-hestia.patch`; `mailcraft-account.js` is this kit's | MIT or Apache-2.0 (the licences beside it) |
| `files/opt/jmap-proxy` | A JMAP-to-IMAP proxy in Python (copyright 2020 Ringier Axel Springer SK), with this kit's changes | MIT (`LICENCE` beside it) |
| `files/opt/hestia-mail-shares/web/templates/includes/crowdsec_world.php` | The threat map's land outline: [Natural Earth](https://www.naturalearthdata.com/) 1:110m land via [world-atlas](https://github.com/topojson/world-atlas) 2.0.2, redrawn in the Equal Earth projection | Public domain (Natural Earth); world-atlas ISC |
| `android-app` | The Hestia app for Android, for the dashboard's Devices section (source; not installed on the server) | GPL-3.0, as this kit |
| `files/opt/hestia-mail-shares` (Assets) | Check-out, acceptance, depreciation, audits, repairs and labels, after [Snipe-IT](https://github.com/grokability/snipe-it): its behaviour, written anew, no code copied | GPL-3.0, as this kit; Snipe-IT itself is AGPL-3.0 |
| `patches/hestiacp-1.10.10.patch` | The same HestiaCP changes as a patch against 1.10.10, for reading | GPL-3.0 |

The same changes as source: [bobcom2/hestiacp](https://github.com/bobcom2/hestiacp/tree/mailcraft-sharing) (HestiaCP, branch `mailcraft-sharing`) and [bobcom2/mailcraft](https://github.com/bobcom2/mailcraft/tree/hestia) (MailCraft, branch `hestia`), for Ubuntu 22.04 and 26.04 alike. The asset management follows [bobcom2/snipe-it](https://github.com/bobcom2/snipe-it/tree/bezearops) (Snipe-IT, branch `bezearops`), kept as the reference.

To build MailCraft yourself: apply `patches/mailcraft-hestia.patch` to MailCraft at that commit,
run `trunk build --release` in `apps/mailcraft-web`, and put `mailcraft-account.js` before the
program in the built `index.html`, with `await window.mailcraftSignedIn;` after the import (as in
`files/opt/mailcraft-web/index.html`).
