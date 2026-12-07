"""Hestia panel: the scripts in js/custom_scripts (the kit's sharing picker is one) are asked for
with the time they were last changed in their address. Without it a browser keeps the copy it
has until its cache runs out, so a changed script reaches people days late. Run with the web/
directory."""
import sys

WEB = sys.argv[1]


def edit(path, pairs):
    s = open(path, encoding='utf-8', newline='').read()
    nl = '\r\n' if '\r\n' in s else '\n'
    for a, b in pairs:
        a, b = a.replace('\n', nl), b.replace('\n', nl)
        assert s.count(a) == 1, (path, a[:70], s.count(a))
        s = s.replace(a, b)
    open(path, 'w', encoding='utf-8', newline='').write(s)


edit(WEB + '/templates/includes/js.php', [
    ('''		$customScriptPath = "/js/custom_scripts/" . rawurlencode($customScript->getBasename());
''', '''		// with the time it was last changed, so that a browser asks again when it changes
		$customScriptPath = "/js/custom_scripts/" . rawurlencode($customScript->getBasename()) . "?v=" . (int) $customScript->getMTime();
'''),
])
print('patched')
