# Makes the Hestia app the device owner of a ROOTED Android phone that is already in use,
# without a factory reset. Android only allows a device owner on a phone with one user and no
# accounts, so every app that holds an account is taken away for this user (its data kept),
# the owner is set, and every app is put back at once. Accounts must be signed in again
# afterwards; the apps' own data (chats, settings) stays.
#
# Remove cloned apps, a work profile or a private space first (pm list users: only user 0).
# Back up WhatsApp or similar chats first, in case an app does not come back as expected.
#
# In Termux (or any terminal) on the phone, with this file saved as ~/make-owner.sh:
#   dry run (changes nothing):
#     su -c 'sh /data/data/com.termux/files/home/make-owner.sh </dev/null 2>&1 | cat'
#   the real run:
#     su -c 'sh /data/data/com.termux/files/home/make-owner.sh go </dev/null 2>&1 | cat'
# (The redirections keep Android from refusing to write to the terminal.)

skip="app.hestiakit.devicecheck com.termux com.topjohnwu.magisk"
types=$(dumpsys account | grep -o 'Account {name=[^}]*}' | sed 's/.*type=//; s/}$//' | sort -u)
pkgs=""
for t in $types; do
  p=$(dumpsys account | grep "AuthenticatorDescription {type=$t}" | sed 's/.*ComponentInfo{\([^/]*\)\/.*/\1/' | head -1)
  echo "$t -> ${p:-NOT FOUND}"
  case " $skip $pkgs " in *" $p "*) ;; *) [ -n "$p" ] && pkgs="$pkgs $p";; esac
done
echo "apps: $pkgs"
[ "$1" = go ] || { echo "dry run: nothing changed"; exit 0; }
for p in $pkgs; do pm uninstall -k --user 0 $p; done
sleep 3
echo "accounts left:"; dumpsys account | grep -o 'Account {name=[^}]*}'
dpm set-device-owner app.hestiakit.devicecheck/.AdminReceiver
for p in $pkgs; do pm install-existing --user 0 $p; done
echo "all apps put back"
