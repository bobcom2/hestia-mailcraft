"""The risk score: what needs attention first, worked out from everything the kit knows (hcp_graph).

Every account, mailbox, device and website, and the server itself, gets a number from 0 to 100:

  score = weak x stake
  weak    how likely it is that somebody gets in: each known problem adds to it (urgent 0.7, serious 0.25,
          minor 0.05; two problems are more than one but never more than 1), and so does, by half, the weakest
          thing that opens it directly (an account is no safer than the lost laptop it is signed in on)
  stake   what they would have then: 1 when it leads to the server, else 0.6 to 0.95 by how much it opens

50 and more is high, 20 and more medium. The server's total is the average of its ten highest scores. The
numbers put things in order; they are not the chance of a break-in, and what nobody looked for isn't in them.

What is worth doing first is found by trying: each problem is taken away in turn, and what all the scores
drop by is what mending it is worth.

Once a day the scores are written down (/var/lib/hestia-risk), to show whether things get better."""
import json
import math
import os
import sqlite3
import time

import hcp_graph as graph

HOME = '/var/lib/hestia-risk'
WEIGHT = {'high': 0.7, 'medium': 0.25, 'low': 0.05}
SCORED = ('server', 'account', 'mailbox', 'device', 'website')
WORTH = ('account', 'mailbox', 'device', 'website', 'database', 'site')      # what counts as something to get at
TOP = 10
KEEP = 400          # days
SERVER = graph.SERVER


def band(n):
    return 'high' if n >= 50 else 'medium' if n >= 20 else 'low' if n >= 1 else ''


def _weak(reasons):
    left = 1.0
    for r in reasons:
        left *= 1 - WEIGHT.get(r['LEVEL'], 0)
    return 1 - left


class Risk:
    def __init__(self, days=30, now=None, g=None):
        self.now = int(now or time.time())
        self.g = g or graph.build(days, self.now)
        self.ahead, back = graph._opens(self.g)
        self.back = {i: list(dict(reversed(xs)).items()) for i, xs in back.items()}
        self.own = {i: _weak(r) for i, r in self.g.reasons.items()}
        self.things = [i for i, n in self.g.nodes.items() if n['KIND'] in SCORED]
        self.stake, self.opens = {}, {}
        for i in self.things:
            # (what has no problem of its own, and none next to it, is 0 whatever it opens)
            if i in self.own or any(a in self.own for a, _ in self.back.get(i, ())):
                self._stake(i)
        self.score = {i: self._score(i, self.own) for i in self.things}
        self.total = self._total(self.score)

    def _stake(self, i):
        reach = [] if i == SERVER else graph._walk(i, self.ahead)
        all_ = i == SERVER or any(r[0] == SERVER for r in reach)
        n = sum(1 for r in reach if self.g.nodes[r[0]]['KIND'] in WORTH)
        self.opens[i] = -1 if all_ else n
        self.stake[i] = 1.0 if all_ else 0.6 + 0.35 * min(1, math.log2(1 + n) / 5)

    def _via(self, i, own):
        """The weakest thing that opens I directly: (it, how)."""
        best = max(((own.get(a, 0), a, text) for a, text in self.back.get(i, ()) if a != SERVER), default=None)
        return best if best and best[0] > 0 else None

    def _score(self, i, own):
        via = self._via(i, own)
        weak = 1 - (1 - own.get(i, 0)) * (1 - (via[0] / 2 if via else 0))
        return round(100 * weak * self.stake[i]) if weak > 0 else 0

    def _total(self, scores):
        top = sorted(scores.values(), reverse=True)[:TOP]
        return round(sum(top) / len(top)) if top else 0

    def steps(self, most=12):
        """What to do first: each problem with what mending it takes off."""
        out = []
        for i, reasons in self.g.reasons.items():
            near = [j for j in {i} | {b for b, _ in self.ahead.get(i, ())} if self.score.get(j)]
            if not near:
                continue
            for r in reasons:
                own = dict(self.own)
                own[i] = _weak([x for x in reasons if x is not r])
                then = {j: self._score(j, own) for j in near}
                drop = sum(self.score[j] - then[j] for j in near)
                if drop > 0:
                    out.append(dict(r, NODE=self.brief(i), DROP=drop, OTHERS=sum(1 for j in near if j != i and then[j] < self.score[j]), TOTAL=self._total({**self.score, **then})))
        out.sort(key=lambda s: (-s['DROP'], s['NODE']['NAME'], s['TEXT']))
        return out[:most], len(out)

    def brief(self, i):
        n = self.g.nodes[i]
        return {'ID': i, 'KIND': n['KIND'], 'NAME': n['NAME'], 'SUB': n['SUB'], 'SCORE': self.score.get(i, 0), 'BAND': band(self.score.get(i, 0))}

    def why(self, i):
        rs = sorted(self.g.reasons.get(i, []), key=lambda r: graph.LEVELS.index(r['LEVEL']))
        via = self._via(i, self.own)
        return rs, {'NODE': self.brief(via[1]), 'BY': via[2], 'TEXT': min(self.g.reasons[via[1]], key=lambda r: graph.LEVELS.index(r['LEVEL']))['TEXT']} if via else None


# --- day by day -------------------------------------------------------------------------------

def connect():
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        db = sqlite3.connect(os.path.join(HOME, 'risk.db'), timeout=30)
        db.execute('CREATE TABLE IF NOT EXISTS days (day TEXT PRIMARY KEY, at INTEGER, total INTEGER, high INTEGER, medium INTEGER, low INTEGER, scores TEXT)')
        return db
    finally:
        os.umask(old)


def _count(scores):
    b = [band(x) for x in scores.values()]
    return {k: b.count(k) for k in ('high', 'medium', 'low')}


def record(r=None):
    """Today's scores written down. A day when something couldn't be read is left out: it would look like an
    improvement. Returns whether it was written."""
    r = r or Risk()
    if r.g.missing:
        return False
    c = _count(r.score)
    db = connect()
    try:
        db.execute('INSERT OR REPLACE INTO days VALUES (?, ?, ?, ?, ?, ?, ?)', (time.strftime('%Y-%m-%d', time.localtime(r.now)), r.now, r.total, c['high'], c['medium'], c['low'],
                                                                              json.dumps({i: s for i, s in r.score.items() if s})))
        db.execute('DELETE FROM days WHERE at < ?', (r.now - KEEP * 86400,))
        db.commit()
    finally:
        db.close()
    return True


def _days(now, most=90):
    if not os.path.exists(os.path.join(HOME, 'risk.db')):
        return []
    db = connect()
    try:
        return db.execute('SELECT at, total, high, medium, low, scores FROM days WHERE at >= ? ORDER BY at', (now - most * 86400,)).fetchall()
    finally:
        db.close()


def listing(r=None):
    r = r or Risk()
    days = _days(r.now)
    steps, more = r.steps()
    rows = []
    for i in r.things:
        rs, via = r.why(i)
        if r.score[i]:
            rows.append(dict(r.brief(i), WHY=rs[0]['TEXT'] if rs else '', VIA=via if not rs else None, PROBLEMS=len(rs)))
    rows.sort(key=lambda n: (-n['SCORE'], SCORED.index(n['KIND']), n['NAME'].lower()))
    out = {'TOTAL': r.total, 'BAND': band(r.total), 'COUNT': dict(_count(r.score), none=sum(1 for s in r.score.values() if not s)), 'STEPS': steps, 'MORE': more, 'THINGS': rows,
           'DAYS': [{'AT': d[0], 'TOTAL': d[1], 'HIGH': d[2], 'MEDIUM': d[3]} for d in days], 'SINCE': 0, 'CHANGED': [], 'MISSING': r.g.missing}
    # against the newest day that is a week old, or the first there is
    past = [d for d in days if d[0] <= r.now - 6.5 * 86400] or [d for d in days if d[0] <= r.now - 0.5 * 86400][:1]
    if past:
        d = past[-1]
        was = json.loads(d[5])
        out['SINCE'], out['WAS'] = d[0], d[1]
        moved = [dict(r.brief(i), WAS=was.get(i, 0)) for i in r.things if abs(r.score[i] - was.get(i, 0)) >= 5]
        out['CHANGED'] = sorted(moved, key=lambda m: (m['WAS'] - m['SCORE'], m['NAME'].lower()))
    return out


def one(i, r=None):
    """One thing with how its number comes about; None when it isn't there."""
    r = r or Risk()
    if i not in r.score:
        return None
    rs, via = r.why(i)
    if i not in r.stake:
        r._stake(i)
    return {'NODE': dict(r.brief(i), TO=r.g.nodes[i]['TO']), 'REASONS': [dict(x, POINTS=round(100 * WEIGHT.get(x['LEVEL'], 0))) for x in rs], 'VIA': dict(via, POINTS=round(50 * r._via(i, r.own)[0])) if via else None,
            'WEAK': round(100 * (1 - (1 - r.own.get(i, 0)) * (1 - (r._via(i, r.own)[0] / 2 if via else 0)))), 'STAKE': round(100 * r.stake[i]), 'OPENS': r.opens[i],
            'DAYS': [{'AT': d[0], 'TOTAL': json.loads(d[5]).get(i, 0)} for d in _days(r.now)], 'MISSING': r.g.missing}
