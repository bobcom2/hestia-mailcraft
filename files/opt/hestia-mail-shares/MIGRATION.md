# Moving users to another HestiaCP server

This is the migration policy of this kit: how a user is moved from one HestiaCP server (the
**source**) to another (the **target**). The rules are enforced by `v-migrate-user`. The panel
offers the same steps under **Users → Migrate** (administrators only).

## Why a migration and not only a backup

HestiaCP's own backup and restore (`v-backup-user`, `v-restore-user`) carry a user's web domains,
mail, databases, DNS zones, cron jobs and home folder. They do not carry what this kit keeps
beside them. A migration carries both:

| Addition | Where it lives | Carried by |
| --- | --- | --- |
| Mailbox shares, shared folders, contact names | `/home/USER/conf/mail/DOMAIN/{shares,shared-folders,names}` | migration (the restore drops them) |
| Dovecot ACLs of shared mailboxes | `dovecot-acl` in each mailbox | backup (with the mail), applied again |
| MailCraft personal accounts | `/var/lib/jmap-proxy/relay/` (sealed with the owner's mail password, which moves too) | migration |
| MailCraft personal accounts policy | `/var/lib/hestia-mail-shares/accounts-policy` (lines of the user, its mail domains and mailboxes) | migration |
| Web apps | `data/users/USER/apps/DOMAIN.{conf,env}` | migration (a new port is chosen if the old one is taken there) |
| Web firewall | `data/users/USER/web-firewall.conf` | migration |
| Email alerts | `data/users/USER/alerts.conf` | migration |
| Login codes by email | `data/users/USER/twofa-email` | migration |
| Cloudflare: the user's token and zones | `data/users/USER/cloudflare.conf`, `data/cloudflare/{zones,proxy}.json` | migration, handed over at finish |

## Before

1. Install this kit on the target. Use the same or a newer HestiaCP, the same PHP versions, and
   the same web templates.
2. On the source: `v-add-migration-host TARGET [PORT]`. Compare the printed host key fingerprints
   with the target's own (`for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done`), then
   add the printed key to the target's `/root/.ssh/authorized_keys`. The host key is pinned. If it
   changes, every migration to that server stops until the server is added again.
3. A day before: lower the TTL of the user's DNS records (e.g. to 300 s), so the move is seen
   quickly.
4. If any of the user's Cloudflare zones sit in the **source server's** Cloudflare account, set a
   token of the same account on the target (SECURITY → Cloudflare) before finish.

## The stages

| Stage | What it does | Changes the source? |
| --- | --- | --- |
| `check` | Reads both servers: versions, kit, free space, templates, PHP, runtimes, the user not already there. | no |
| `copy` | Makes one ordinary backup here (rotated like the nightly ones, also sent to this server's remote backup places), restores it there, puts the additions in place. There, cron jobs stay suspended, web apps stay stopped and Cloudflare stays here. | no (one more backup) |
| `sync` | Copies again what changed: web files, home folder, mail (mirrored), databases, additions. Run it as often as wanted while testing. | no |
| `finish` | The cut-over. Suspends the user's web domains and cron jobs here. Copies everything one last time. Starts cron jobs and web apps there. Hands the Cloudflare zones over (the target keeps them in step from then on). Points the user's DNS zones here at the target's addresses: A/AAAA records, and `ip4:` in SPF (not with `--keep-dns`). | yes, and all of it is undone by rollback |
| `sync` (after finish) | Copies only mail that still arrived here through old DNS answers. It never re-adds a message that is already there, or that the user deleted there. | no |
| `rollback` | After finish. Puts the web domains, cron jobs, DNS records and Cloudflare zones back here, and suspends the user there again. Mail delivered there since finish stays there. | yes (back as before) |
| `cancel` | Before finish. Deletes the copy there, and only a copy this migration made (`data/migration/incoming/USER.json` names the source). | no |

Test the copy before finish by pointing your own computer's hosts file at the target.

## Rules

- **The source user is never deleted** by a migration. Delete it yourself (`v-delete-user USER`)
  once the move is known to be good: after the DNS TTLs have passed and a late-mail `sync` was run.
- **A user is in one migration at a time**, and one stage runs at a time (a lock). A second target
  is refused until the first migration is cancelled.
- **A user that already exists on the target is never overwritten**, unless this source's
  migration made it.
- **Every stage checks first** and stops on any failure. `check` itself changes nothing.
- **Cancel only before finish, rollback only after.** Copy cannot run again after finish without a
  rollback.
- **Root-to-root SSH with a key that is only for migrations.** Remove it from the target when done
  (`v-delete-migration-host`, then the line in `authorized_keys`).
- **Everything is logged**: `v-list-migration-log USER`, `data/migration/jobs/USER.log` on the
  source, and HestiaCP's own user log on both servers.

## After finish

- If the domains' nameservers are the source's own, change them at the registrar, or keep the
  source's DNS running: the zones here already point at the target. Domains on Cloudflare need
  nothing.
- Mail: MX records follow the DNS change. Run `sync` again a day later for late mail.
- Remove the source user, then the migration server, when done.

## Commands

```
v-add-migration-host HOST [PORT]       v-list-migration-hosts [json]       v-delete-migration-host HOST
v-migrate-user USER HOST check|copy|sync|finish|rollback|cancel [--keep-dns] [--background]
v-list-migrations [json]               v-list-migration-log USER [LINES]
v-export-migration-addons USER FILE    v-import-migration-addons USER FILE copy|finish|release   (used by v-migrate-user)
```
