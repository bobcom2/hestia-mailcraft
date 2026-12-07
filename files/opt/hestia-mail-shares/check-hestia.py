#!/usr/bin/env python3
"""Checks that the kit still fits a HestiaCP source tree, before that Hestia is merged or
installed: each panel step still applies (in order, as reapply.py makes them), the hooks still
find their place in Hestia's commands, and Hestia ships no file under a name the kit uses (the
kit's copy would replace it). Nothing outside a temporary copy is changed.

    check-hestia.py /path/to/hestiacp [--markdown FILE]

Exit status 1 when something no longer fits; the report says what and where."""
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def constants():
    """The steps and anchors, read from reapply.py without running it."""
    tree = ast.parse(open(os.path.join(HERE, 'reapply.py'), encoding='utf-8').read())
    want = {'MAIL_ACC', 'MAIL_ADD', 'STEPS', 'DELETE_BEFORE', 'DNS_BEFORE', 'WEB_HOOKS'}
    ns = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in want):
            exec(compile(ast.Module(body=[node], type_ignores=[]), 'reapply.py', 'exec'), ns)
    missing = want - set(ns)
    if missing:
        sys.exit(f'reapply.py no longer defines {", ".join(sorted(missing))}')
    return ns


def read(path):
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def main():
    args = sys.argv[1:]
    markdown = None
    if '--markdown' in args:
        i = args.index('--markdown')
        markdown = args[i + 1]
        del args[i:i + 2]
    if len(args) != 1 or not os.path.isdir(os.path.join(args[0], 'web')):
        sys.exit(__doc__)
    src = os.path.abspath(args[0])
    c = constants()
    rows = []  # (fits, what, detail)

    # 1. The panel steps, one after the other on a copy of Hestia's web/
    php = shutil.which('php')
    work = tempfile.mkdtemp(prefix='check-hestia-')
    try:
        shutil.copytree(os.path.join(src, 'web'), os.path.join(work, 'web'), symlinks=True)
        failed = set()
        for script, where, marker, files, what, after in c['STEPS']:
            name = f'{script}: {what}'
            target = os.path.join(work, where)
            if not os.path.exists(target):
                rows.append((False, name, f'{where} is not in this Hestia'))
                failed.add(script)
                continue
            if marker in read(target):
                rows.append((True, name, 'already in this Hestia\'s own file (the step can likely go)'))
                continue
            if after in failed:
                rows.append((False, name, f'not tried: it is made on top of {after}'))
                failed.add(script)
                continue
            gone = [p for p in files if not os.path.exists(os.path.join(work, p))]
            if gone:
                rows.append((False, name, f'{", ".join(gone)} not in this Hestia'))
                failed.add(script)
                continue
            before = {p: read(os.path.join(work, p)) for p in files}
            run = subprocess.run([sys.executable, os.path.join(HERE, 'panel', script), os.path.join(work, 'web')],
                                 capture_output=True, text=True)
            if run.returncode != 0:
                # the temporary copy's path, in either form, left out of the message
                last = re.sub(r"[^'\"(]*check-hestia-[^/\\]+[/\\]+", '', (run.stderr.strip().splitlines() or ['failed'])[-1])
                rows.append((False, name, last[:300]))
                failed.add(script)
                continue
            changed = [p for p in files if read(os.path.join(work, p)) != before[p]]
            if not changed or marker not in read(target):
                rows.append((False, name, 'the step ran but did not make its change'))
                failed.add(script)
                continue
            bad = []
            if php:
                for p in changed:
                    lint = subprocess.run([php, '-l', os.path.join(work, p)], capture_output=True, text=True)
                    if lint.returncode != 0:
                        bad.append(f'{p}: ' + (lint.stdout + lint.stderr).replace(work + os.sep, '').strip()[:200])
            if bad:
                rows.append((False, name, 'not valid PHP after the step: ' + '; '.join(bad)))
                failed.add(script)
            else:
                rows.append((True, name, 'applies' + ('' if php else ' (PHP not checked: no php here)')))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    # 2. The hooks reapply.py adds to Hestia's own commands
    hooks = [('bin/v-delete-mail-account', c['DELETE_BEFORE'], 'the shares hook'),
             ('bin/v-add-web-domain', c['DNS_BEFORE'], 'the subdomain DNS hook')]
    hooks += [(f'bin/{cmd}', before, 'the web apps hook') for cmd, _, _, before, _ in c['WEB_HOOKS']]
    for path, anchor, what in hooks:
        full = os.path.join(src, path)
        if not os.path.exists(full):
            rows.append((False, f'{what} in {path}', 'the command is not in this Hestia'))
            continue
        n = read(full).count(anchor)
        rows.append((n == 1, f'{what} in {path}', 'finds its place' if n == 1 else
                     f'its anchor is there {n} times, not once: "{anchor.splitlines()[-1][:80]}"'))

    # 3. Files the kit installs under names Hestia now uses itself
    for part in ('web', 'bin'):
        base = os.path.join(HERE, part)
        for folder, _, names in os.walk(base):
            for n in names:
                rel = os.path.relpath(os.path.join(folder, n), HERE).replace(os.sep, '/')
                if os.path.exists(os.path.join(src, rel)):
                    rows.append((False, f'{rel}', 'Hestia ships a file of this name; the kit\'s copy would replace it'))

    bad = [r for r in rows if not r[0]]
    for fits, what, detail in rows:
        print(f'{"ok  " if fits else "FAIL"}  {what}: {detail}')
    print(f'\n{len(rows) - len(bad)} fit, {len(bad)} no longer fit')
    if markdown:
        with open(markdown, 'a', encoding='utf-8') as f:
            f.write(f'### Kit against this Hestia: {len(rows) - len(bad)} fit, {len(bad)} no longer fit\n\n')
            if bad:
                f.write('| What | Why |\n|---|---|\n')
                for _, what, detail in bad:
                    f.write(f'| {what.replace("|", "/")} | {detail.replace("|", "/")} |\n')
                f.write('\n')
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
