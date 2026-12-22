"""Planned server maintenance in web apps (HestiaCP kit): how each app shows the notice to its
visitors, chosen from what the app is (its build), and a ready-made component for its framework.

MAINT_NOTICE (the app's setting):
    auto  (default) looked at on every deploy and when the setting is saved:
          - a built single-page app (dist/, build/, out/ ... index.html): the notice script is added
            to that page ("template"); nginx's bar stays off the domain. The page then carries it
            itself, also from a service worker's cache, where nginx never sees it.
          - otherwise an app that answers with HTML: nginx's bar on its pages ("bar").
          - an app with no HTML pages (an API): nothing ("none").
    bar   nginx's bar, always.
    own   the app shows it (with the component below, or its own code): nothing added.
    off   nothing.

The component: on every deploy, a notice component for the app's framework is written into the
app's folder when it isn't there yet (src/hestia/ for React, Next, Vue and Svelte apps with a src/
folder; .hestia/ otherwise), with a README. It is the developer's to place and restyle, and it is
never overwritten. Everything in the app's folder is written as the app's user.

What is found is kept in the app's settings: MAINT_HOW (template, bar, none), MAINT_KIND (what the
app was taken for), MAINT_PAGE (the page the script was added to), MAINT_COMPONENT (the files).
"""
import hashlib
import json
import os
import pwd
import re
import subprocess
import urllib.request

SCRIPT_URL = '/.well-known/hestia-maintenance.js'
JSON_URL = '/.well-known/hestia-maintenance.json'
BUILD_PAGES = ('dist/index.html', 'build/index.html', 'out/index.html', 'dist/client/index.html',
               '.output/public/index.html', 'www/index.html')

# The bar, drawn from a list of notices (the fields of public.json): shared by nginx's inline copy
# and the script apps load. No $ and no single quotes in it (it also goes into nginx's config).
RENDER_JS = r'''function(L,D){if(window.hcpMaintenance)return;window.hcpMaintenance=1;
var K="hcp-mt",U="/.well-known/hestia-maintenance.json",tm=0,A=L||[],B=D||[],ends={};
function st(s,k,v){try{if(v===undefined)return s.getItem(k);s.setItem(k,v)}catch(e){}return null}
function pick(){var t=Date.now()/1000,i,c;for(i=0;i<A.length;i++){c=A[i];if(t<c.until&&t>=(c.show_from||0))return c}
for(i=0;i<B.length;i++){c=B[i];if(t<c.until&&st(localStorage,K+"-seen-"+c.id)&&(!st(localStorage,K+"-told-"+c.id)||ends[c.id]))return c}return null}
function bar(){var b=document.getElementById(K);if(b)return b;b=document.createElement("div");b.id=K;b.setAttribute("role","status");
b.style.cssText="position:fixed;left:12px;right:12px;bottom:16px;margin:0 auto;width:max-content;z-index:2147483647;max-width:min(680px,calc(100vw - 24px));box-sizing:border-box;display:flex;gap:12px;align-items:center;padding:10px 12px 10px 16px;border-radius:12px;color:#fff;font:14px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.3);transition:background .3s";
var s=document.createElement("span"),x=document.createElement("button");x.type="button";x.textContent="×";x.setAttribute("aria-label","Dismiss");
x.style.cssText="flex:none;border:0;background:rgba(255,255,255,.15);color:#fff;width:28px;height:28px;border-radius:8px;font-size:18px;line-height:1;cursor:pointer";
x.onclick=function(){b.remove();st(sessionStorage,b.getAttribute("data-key"),"1")};b.appendChild(s);b.appendChild(x);document.body.appendChild(b);return b}
function show(){if(!document.body)return;var t=Date.now()/1000,n=pick(),b=document.getElementById(K);
if(!n){if(b)b.remove();return}
var fin=n.status==="done"||n.status==="cancelled",live=!fin&&(n.status==="in-progress"||t>=n.start),key=K+"-"+n.id+"-"+(fin?"end":live?"live":"plan");
if(b&&b.getAttribute("data-key")===key)return;
if(st(sessionStorage,key)){if(b)b.remove();return}
var msg,bg;if(fin){st(localStorage,K+"-told-"+n.id,"1");ends[n.id]=1;setTimeout(function(){var e=document.getElementById(K);if(e&&e.getAttribute("data-key")===key)e.remove()},20000);
msg=n.status==="done"?"Server maintenance is finished. Thank you for your patience.":"The planned server maintenance was cancelled.";bg=n.status==="done"?"#166534":"#111827"}
else{st(localStorage,K+"-seen-"+n.id,"1");var d=new Date(n.start*1000),w;
try{w=d.toLocaleString(undefined,{weekday:"short",day:"numeric",month:"short",hour:"2-digit",minute:"2-digit",timeZoneName:"short"})}catch(e){w=d.toString()}
var len=n.minutes<60?"about "+n.minutes+" minutes":"about "+Math.round(n.minutes/6)/10+" hours";
msg=live?"Server maintenance is in progress. This site may be unavailable for a few minutes.":
"Planned server maintenance on "+w+" ("+len+")"+(n.restart?": this site will be unavailable for a few minutes.":". This site may be briefly unavailable.");bg=live?"#7c4a03":"#111827"}
b=bar();b.setAttribute("data-key",key);b.firstChild.textContent=msg;b.style.background=bg}
function loop(){clearTimeout(tm);var n=pick(),t=Date.now()/1000,fin=n&&(n.status==="done"||n.status==="cancelled");
tm=setTimeout(poll,!n?300000:!fin&&(n.status==="in-progress"||t>=n.start-3600)?15000:60000)}
function poll(){if(document.hidden||!window.fetch){loop();return}
fetch(U,{cache:"no-store",credentials:"omit"}).then(function(r){return r.ok?r.json():null}).then(function(d){
if(d&&d.notices){A=d.notices;B=d.finished||[];show()}}).catch(function(){}).then(loop)}
document.addEventListener("visibilitychange",function(){if(!document.hidden)poll()});
function go(){if(L===null)poll();else{show();loop()}}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",go);else go()}'''.replace('\n', '')


# the script's address with its version in it: pages that load it get a new copy whenever it changes
VERSION = hashlib.sha256(RENDER_JS.encode()).hexdigest()[:10]
TAG = '<script src="%s?v=%s" defer data-hestia-maintenance></script>' % (SCRIPT_URL, VERSION)
OLD_TAG = re.compile(r'<script[^>]*data-hestia-maintenance[^>]*>\s*</script>', re.I)


def inline_script(notices, finished=()):
    """The bar with its notices in it, for nginx to put into pages. It also reads the notices
    again (JSON_URL) every 15 seconds while one is under way or due within the hour (every minute otherwise), so an open page sees it start, finish or be
    cancelled."""
    return ('<script>(' + RENDER_JS + ')(' + json.dumps(notices, separators=(',', ':')) + ','
            + json.dumps(list(finished), separators=(',', ':')) + ');</script>')


def app_script():
    """The script apps' pages load (SCRIPT_URL): the bar, reading JSON_URL now and then again
    (every minute while a notice shows, every 5 minutes otherwise)."""
    return ('/* HestiaCP: planned server maintenance notice (' + JSON_URL + '). */\n'
            '(' + RENDER_JS + ')(null);\n')


# ------------------------------------------------------------------ what the app is

def _read_json(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def framework(root):
    """What the app's folder says it is: react, next, vue, nuxt, svelte, sveltekit, node, go,
    rust, python or other; and whether it is TypeScript."""
    pkg = _read_json(os.path.join(root, 'package.json'))
    deps = {}
    for key in ('dependencies', 'devDependencies'):
        if isinstance(pkg.get(key), dict):
            deps.update(pkg[key])
    ts = 'typescript' in deps or os.path.exists(os.path.join(root, 'tsconfig.json'))
    if pkg:
        for name, kind in (('next', 'next'), ('nuxt', 'nuxt'), ('@sveltejs/kit', 'sveltekit'), ('svelte', 'svelte'),
                           ('vue', 'vue'), ('react', 'react')):
            if name in deps:
                return kind, ts
        return 'node', ts
    if os.path.exists(os.path.join(root, 'go.mod')):
        return 'go', False
    if os.path.exists(os.path.join(root, 'Cargo.toml')):
        return 'rust', False
    if any(os.path.exists(os.path.join(root, f)) for f in ('requirements.txt', 'pyproject.toml', 'Pipfile', 'manage.py')):
        return 'python', False
    return 'other', False


def build_page(root):
    """The built single-page app's index.html, if the app has one."""
    for rel in BUILD_PAGES:
        p = os.path.join(root, rel)
        if os.path.isfile(p) and not os.path.islink(p):
            return rel
    return ''


def site_page(user, domain, app):
    """For an app that gets only some paths (ROUTE=paths): the domain's own index.html, which
    nginx serves at / (a frontend built into public_html, the app being its API). '' otherwise."""
    if app.get('ROUTE') != 'paths' or '=/' in (app.get('PATHS') or '').split():
        return ''
    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        return ''
    page = os.path.join(home, 'web', domain, 'public_html', 'index.html')
    return page if os.path.isfile(page) and not os.path.islink(page) else ''


def probe(port):
    """What the running app answers at /: ('html' | 'other' | '' when it doesn't answer, the start
    of the page)."""
    try:
        req = urllib.request.Request('http://127.0.0.1:%d/' % int(port),
                                     headers={'Accept': 'text/html', 'Accept-Encoding': 'identity'})
        with urllib.request.urlopen(req, timeout=5) as r:
            kind = 'html' if 'html' in r.headers.get('Content-Type', '') else 'other'
            return kind, r.read(200000).decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return ('html' if 'html' in (e.headers.get('Content-Type', '') if e.headers else '') else 'other'), ''
    except Exception:  # noqa: BLE001 - not running, refused, timed out
        return '', ''


# ------------------------------------------------------------------ written as the user

def _as_user(user, root, code, *args, stdin=None):
    """A short Python program run as the user (nothing in the user's folder is written by root)."""
    r = subprocess.run(['runuser', '-u', user, '--', '/usr/bin/python3', '-I', '-c', code] + list(args),
                       cwd=root, input=stdin, capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


ADD_TAG = r'''
import sys
import re
path, tag = sys.argv[1], sys.argv[2]
s = open(path, encoding="utf-8").read()
if tag in s:
    print("there"); sys.exit(0)
old = re.compile(r"<script[^>]*data-hestia-maintenance[^>]*>\s*</script>", re.I)
m = old.search(s)
if m:
    # another version's tag: this one in its place, any further copies taken out
    s = s[:m.start()] + tag + old.sub("", s[m.end():])
    low = None
else:
    low = s.lower()
for mark in (("</head>", "</body>") if low is not None else ()):
    i = low.find(mark)
    if i >= 0:
        s = s[:i] + tag + s[i:]
        break
else:
    if low is not None:
        s = tag + s
import os, stat
open(path + ".hestia-new", "w", encoding="utf-8").write(s)
os.chmod(path + ".hestia-new", stat.S_IMODE(os.stat(path).st_mode))
os.replace(path + ".hestia-new", path)
print("added")
'''

WRITE_NEW = r'''
import json, os, sys
folder, files = sys.argv[1], json.loads(sys.stdin.read())
os.makedirs(folder, exist_ok=True)
made = []
for name, text in files.items():
    p = os.path.join(folder, name)
    if os.path.lexists(p):
        continue
    with open(p, "x", encoding="utf-8") as f:
        f.write(text)
    made.append(name)
print(" ".join(made))
'''


def add_tag(user, root, rel):
    """The notice script added to the built page (as the user); True when it is there."""
    code, out = _as_user(user, root, ADD_TAG, os.path.join(root, rel), TAG)
    return code == 0


def write_component(user, root, kind, ts):
    """The framework's component, written where it isn't yet; returns the folder (relative)."""
    js = kind in ('react', 'next', 'vue', 'nuxt', 'svelte', 'sveltekit')
    folder = 'src/hestia' if js and os.path.isdir(os.path.join(root, 'src')) else '.hestia'
    files = {'README.md': readme(kind, folder)}
    if kind in ('react', 'next'):
        files['HestiaMaintenance.tsx' if ts else 'HestiaMaintenance.jsx'] = react_component(ts)
    elif kind in ('vue', 'nuxt'):
        files['HestiaMaintenance.vue'] = vue_component(ts)
    elif kind in ('svelte', 'sveltekit'):
        files['HestiaMaintenance.svelte'] = svelte_component(ts)
    else:
        files['hestia-maintenance.html'] = html_snippet()
    code, out = _as_user(user, root, WRITE_NEW, os.path.join(root, folder), stdin=json.dumps(files))
    return folder if code == 0 else ''


# ------------------------------------------------------------------ the decision

def adapt(user, domain, app, log=None):
    """Look at the app and set how it shows the notice; write its component. Changes app (the
    settings dict) in place; the caller writes it."""
    root = app.get('ROOT', '')
    if not root or not os.path.isdir(root):
        return
    kind, ts = framework(root)
    app['MAINT_KIND'] = kind + ('-ts' if ts else '')
    folder = write_component(user, root, kind, ts)
    if folder:
        app['MAINT_COMPONENT'] = folder
    notice = app.get('MAINT_NOTICE') or 'auto'
    how, page = 'none', ''
    if notice == 'bar':
        how = 'bar'
    elif notice == 'auto' and site_page(user, domain, app):
        # the visitors' page is the domain's own (a built frontend in public_html): the script in it
        page = site_page(user, domain, app)
        add_tag(user, root, page)
        how = 'template' if page_has_tag(root, page) else 'bar'
        if how == 'bar':
            page = ''
    elif notice == 'auto':
        page = build_page(root)
        if page:
            add_tag(user, root, page)
        seen, body = probe(app.get('PORT', 0))
        if page and 'data-hestia-maintenance' in body:
            how = 'template'  # the app serves the page the script is in
        else:
            # no built page, or one the app doesn't serve at /: nginx's bar on its HTML pages
            # (and when it doesn't answer, the bar too, to be safe)
            page = ''
            how = 'none' if seen == 'other' else 'bar'
    app['MAINT_HOW'] = how
    app['MAINT_PAGE'] = page
    if log:
        log.write('\nMaintenance notice: %s app; %s%s; component in %s/\n' % (
            app['MAINT_KIND'], {'template': 'the notice script is in ' + page, 'bar': "HestiaCP's bar on its pages",
                                'none': 'no notice on its pages'}[how],
            ' (setting: %s)' % notice if notice != 'auto' else ' (chosen automatically)', folder or '?'))


def page_has_tag(root, rel):
    try:
        with open(os.path.join(root, rel), encoding='utf-8', errors='replace') as f:
            return TAG in f.read()  # this version's tag (an older one is replaced)
    except OSError:
        return False


def retag(user, domain, app):
    """A built page that lost the script (built again outside Deploy): the script put back.
    Returns 'added', 'there', 'gone' (no such page any more: look at the app again) or ''."""
    if (app.get('MAINT_NOTICE') or 'auto') != 'auto' or app.get('MAINT_HOW') != 'template':
        return ''
    root, rel = app.get('ROOT', ''), app.get('MAINT_PAGE', '')
    if not rel or not os.path.isfile(os.path.join(root, rel)):
        return 'gone'
    if page_has_tag(root, rel):
        return 'there'
    return 'added' if add_tag(user, root, rel) else ''


def needs_look(app):
    """An app never looked at (made before this kit, or never deployed since)."""
    return not app.get('MAINT_KIND')


def effective(app):
    """bar when nginx should put its bar on the app's pages."""
    notice = app.get('MAINT_NOTICE') or 'auto'
    if notice == 'auto':
        return app.get('MAINT_HOW') or 'bar'
    return 'bar' if notice == 'bar' else 'none'


# ------------------------------------------------------------------ the components

HEAD = ('HestiaCP: planned server maintenance notice for this app. Written once by the server when\n'
        'the app was deployed; it is yours to place, restyle and change (it is never overwritten).\n'
        'It reads ' + JSON_URL + ' on this domain. On the Apps page, set "Notice to visitors"\n'
        'to "My app shows it" once it is in place, so HestiaCP adds nothing of its own.')


def react_component(ts):
    c = '// ' + HEAD.replace('\n', '\n// ') + '\n//\n'
    c += "// Use: import HestiaMaintenance from './hestia/HestiaMaintenance'; then <HestiaMaintenance /> in your layout.\n"
    c += "'use client';\nimport { useEffect, useState } from 'react';\n\n"
    if ts:
        c += ('export type HestiaNotice = { id: number; status: string; start: number; end: number; minutes: number;\n'
              '  restart: boolean; show_from: number; until: number };\n\n')
    c += '''const URL = '%s';

/** The notice to show now, or null; looked at again every 5 minutes. */
export function useHestiaMaintenance(every = 300000)%s {
  const [notice, setNotice] = useState%s(null);
  useEffect(() => {
    let live = true;
    const look = () =>
      fetch(URL, { cache: 'no-store' })
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          const now = Date.now() / 1000;
          const n = (d?.notices ?? []).find((x%s) => now < x.until && now >= x.show_from) ?? null;
          if (live) setNotice(n);
        })
        .catch(() => {});
    look();
    const t = setInterval(look, every);
    return () => { live = false; clearInterval(t); };
  }, [every]);
  return notice;
}

export default function HestiaMaintenance({ className = '' }%s) {
  const notice = useHestiaMaintenance();
  const [closed, setClosed] = useState(false);
  if (!notice || closed) return null;
  const now = notice.status === 'in-progress' || Date.now() / 1000 >= notice.start;
  const when = new Date(notice.start * 1000).toLocaleString(undefined, {
    weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
  });
  const text = now
    ? 'Server maintenance is in progress. This site may be unavailable for a few minutes.'
    : `Planned server maintenance on ${when} (about ${notice.minutes} minutes)` +
      (notice.restart ? ': this site will be unavailable for a few minutes.' : '. This site may be briefly unavailable.');
  return (
    <div role="status" className={className} style={{ display: 'flex', gap: 12, alignItems: 'center', padding: '10px 14px',
      borderRadius: 12, background: now ? '#7c4a03' : '#111827', color: '#fff', fontSize: 14 }}>
      <span style={{ flex: 1 }}>{text}</span>
      <button type="button" aria-label="Dismiss" onClick={() => setClosed(true)}
        style={{ border: 0, background: 'rgba(255,255,255,.15)', color: '#fff', borderRadius: 8, width: 28, height: 28, cursor: 'pointer' }}>
        ×
      </button>
    </div>
  );
}
''' % (JSON_URL, ': HestiaNotice | null' if ts else '', '<HestiaNotice | null>' if ts else '',
       ': HestiaNotice' if ts else '', ': { className?: string }' if ts else '')
    return c


def vue_component(ts):
    return '''<!--
%s
Use: import HestiaMaintenance from './hestia/HestiaMaintenance.vue' and put <HestiaMaintenance /> in your layout.
-->
<script setup%s>
import { computed, onMounted, onUnmounted, ref } from 'vue';

const notice = ref(null);
const closed = ref(false);
let timer;
function look() {
  fetch('%s', { cache: 'no-store' })
    .then((r) => (r.ok ? r.json() : null))
    .then((d) => {
      const now = Date.now() / 1000;
      notice.value = (d?.notices ?? []).find((x) => now < x.until && now >= x.show_from) ?? null;
    })
    .catch(() => {});
}
onMounted(() => { look(); timer = setInterval(look, 300000); });
onUnmounted(() => clearInterval(timer));
const live = computed(() => notice.value && (notice.value.status === 'in-progress' || Date.now() / 1000 >= notice.value.start));
const text = computed(() => {
  const n = notice.value;
  if (!n) return '';
  if (live.value) return 'Server maintenance is in progress. This site may be unavailable for a few minutes.';
  const when = new Date(n.start * 1000).toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' });
  return `Planned server maintenance on ${when} (about ${n.minutes} minutes)` +
    (n.restart ? ': this site will be unavailable for a few minutes.' : '. This site may be briefly unavailable.');
});
</script>

<template>
  <div v-if="notice && !closed" role="status" class="hestia-maintenance" :class="{ live }">
    <span>{{ text }}</span>
    <button type="button" aria-label="Dismiss" @click="closed = true">×</button>
  </div>
</template>

<style scoped>
.hestia-maintenance { display: flex; gap: 12px; align-items: center; padding: 10px 14px; border-radius: 12px; background: #111827; color: #fff; font-size: 14px; }
.hestia-maintenance.live { background: #7c4a03; }
.hestia-maintenance span { flex: 1; }
.hestia-maintenance button { border: 0; background: rgba(255, 255, 255, 0.15); color: #fff; border-radius: 8px; width: 28px; height: 28px; cursor: pointer; }
</style>
''' % (HEAD, ' lang="ts"' if ts else '', JSON_URL)


def svelte_component(ts):
    return '''<!--
%s
Use: import HestiaMaintenance from './hestia/HestiaMaintenance.svelte' and put <HestiaMaintenance /> in your layout.
-->
<script%s>
  import { onDestroy, onMount } from 'svelte';

  let notice = null;
  let closed = false;
  let timer;
  function look() {
    fetch('%s', { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        const now = Date.now() / 1000;
        notice = (d?.notices ?? []).find((x) => now < x.until && now >= x.show_from) ?? null;
      })
      .catch(() => {});
  }
  onMount(() => { look(); timer = setInterval(look, 300000); });
  onDestroy(() => clearInterval(timer));
  $: live = notice && (notice.status === 'in-progress' || Date.now() / 1000 >= notice.start);
  $: when = notice ? new Date(notice.start * 1000).toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }) : '';
</script>

{#if notice && !closed}
  <div role="status" class="hestia-maintenance" class:live>
    <span>
      {#if live}Server maintenance is in progress. This site may be unavailable for a few minutes.
      {:else}Planned server maintenance on {when} (about {notice.minutes} minutes){notice.restart ? ': this site will be unavailable for a few minutes.' : '. This site may be briefly unavailable.'}{/if}
    </span>
    <button type="button" aria-label="Dismiss" on:click={() => (closed = true)}>×</button>
  </div>
{/if}

<style>
  .hestia-maintenance { display: flex; gap: 12px; align-items: center; padding: 10px 14px; border-radius: 12px; background: #111827; color: #fff; font-size: 14px; }
  .hestia-maintenance.live { background: #7c4a03; }
  .hestia-maintenance span { flex: 1; }
  .hestia-maintenance button { border: 0; background: rgba(255, 255, 255, 0.15); color: #fff; border-radius: 8px; width: 28px; height: 28px; cursor: pointer; }
</style>
''' % (HEAD, ' lang="ts"' if ts else '', JSON_URL)


def html_snippet():
    return '''<!--
%s

The simplest way: put this one line in your page template (before </head> or </body>). It draws
the same bar HestiaCP would, and only while maintenance is planned:
-->
<script src="%s" defer data-hestia-maintenance></script>

<!--
Or your own look: fetch %s and show the first notice whose
show_from <= now < until (times are Unix seconds). Each notice has: id, status (scheduled or
in-progress), start, end, minutes, restart (true when the server restarts), show_from, until.
On the server, the same JSON is in the file named by the HESTIA_MAINTENANCE_FILE variable.
-->
''' % (HEAD, SCRIPT_URL, JSON_URL)


def readme(kind, folder):
    return '''# Planned server maintenance notice

%s

This app was taken for: **%s**.

- Component: the file next to this README. Put it in your layout (the top of it says how).
- No build step needed for the plain version: `<script src="%s" defer></script>` in a page.
- Data: `%s` on this domain (and the file in `$HESTIA_MAINTENANCE_FILE` on the server):
  `{"notices": [{"id", "status", "start", "end", "minutes", "restart", "show_from", "until"}]}`,
  times in Unix seconds; show a notice while `show_from <= now < until`.
- Before and after a planned restart the server can run commands of yours (Apps page, "Planned
  server maintenance"): to drain queues before, to check the app after.

This folder (`%s/`) can be committed or ignored; the server only writes files that aren't there.
''' % (HEAD, kind, SCRIPT_URL, JSON_URL, folder)
