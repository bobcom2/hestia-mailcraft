"""Hestia panel: the Edit User page's "Email alerts" gets a tick box for the account's enrolled
devices (v-change-user-alerts DEVICES, sent by v-check-alerts). Run with the web/ directory."""
import sys

WEB = sys.argv[1]
path = WEB + '/templates/pages/edit_user.php'
s = open(path, encoding='utf-8', newline='').read()
nl = '\r\n' if '\r\n' in s else '\n'
a = '\t\t\t\t\t\t\t"WEBSITES" => _("Websites down"),' + nl
if '"DEVICES" => _(' not in s:
    assert s.count(a) == 1, (path, a[:70], s.count(a))
    open(path, 'w', encoding='utf-8', newline='').write(
        s.replace(a, a + '\t\t\t\t\t\t\t"DEVICES" => _("Enrolled devices that stop keeping to the device policy"),' + nl))
print('patched')
