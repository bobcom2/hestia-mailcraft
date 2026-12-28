"""Attack paths: the likeliest ways from a known weakness to what matters most (for BezearOps).

Where somebody could start: anything with a known problem (hcp_graph's reasons, as hcp_risk weighs them): a
website with a hole, a mailbox whose password leaked, a lost laptop. From there each step follows what opens
what (hcp_graph._opens): an account can set a new password for its mailboxes, a mailbox gets the new-password
mail of an account, a device is signed in to its account, a website runs as the same account as the others.

What matters most: the server (whoever gets it has everything), every database, and every account.

A path's chance is that of its start times one for each step (a step that always works counts 1, one that
may not, less), and the likeliest path to each thing is found as the shortest one is (Dijkstra). The numbers
put paths in order; they are rough, and say what the setup allows, not that anybody did it.

What to break first is found by trying: each step that can be broken, and each start, is taken away in turn,
and what all the paths together lose is what breaking it is worth."""
import heapq

import hcp_graph as graph
import hcp_risk as risk

STEP = {'holds': 1.0, 'admin': 1.0, 'mailbox': 1.0, 'website': 1.0, 'database': 1.0, 'manages': 0.9, 'reset': 0.9, 'signs': 0.9, 'uses': 0.9,
        'on': 0.8, 'same': 0.8, 'reads': 0.7, 'forwards': 0.6, 'device': 0.5, 'browser': 0.5}
BREAK = {
    'admin': 'Ask whether this account needs to be an administrator.',
    'reset': 'Add an authenticator app or a passkey to the account, so its new-password mail alone is not enough.',
    'device': 'Sign the account out of this device where it is not needed.',
    'browser': 'Sign out of the panel in this browser.',
    'reads': 'Check that this mailbox still needs to be shared.',
    'manages': 'Check that this mailbox still needs to be shared.',
    'forwards': 'Check that this forwarding is still wanted.',
    'same': 'Move the website to an account of its own, so a break-in stays there.',
}
VALUE = {'server': 1.0, 'database': 0.8, 'account': 0.8}
NOT_A_START = ('address', 'program')
MOST, PER, LEAST = 20, 3, 0.01


def band(chance):
    return 'likely' if chance >= 35 else 'possible' if chance >= 10 else 'unlikely'


class Paths:
    def __init__(self, days=30, now=None, g=None):
        self.g = g or graph.build(days, now)
        ahead, _ = graph._opens(self.g, rels=True)
        self.ways = {}
        for a, xs in ahead.items():
            best = {}
            for b, text, rel in xs:
                if b not in best or STEP.get(rel, 0.5) > best[b][2]:
                    best[b] = (text, rel, STEP.get(rel, 0.5))
            self.ways[a] = [(b,) + v for b, v in best.items()]
        self.own = {i: w for i, w in ((i, risk._weak(r)) for i, r in self.g.reasons.items()) if w > 0 and i in self.g.nodes and self.g.nodes[i]['KIND'] not in NOT_A_START}
        self.targets = [i for i, n in self.g.nodes.items() if n['KIND'] in VALUE]
        # (whoever has the server has everything on it: from there one step to each, and nowhere else)
        self.ways[graph.SERVER] = [(t, 'holds it', 'holds', 1.0) for t in self.targets if t != graph.SERVER]

    def _search(self, starts, cut=frozenset()):
        best, prev, heap = {}, {}, []
        for i, p in starts.items():
            if p > best.get(i, 0):
                best[i], prev[i] = p, None
                heapq.heappush(heap, (-p, i))
        while heap:
            q, i = heapq.heappop(heap)
            q = -q
            if q < best.get(i, 0):
                continue
            for b, text, rel, s in self.ways.get(i, ()):
                p = q * s
                if (i, b) not in cut and p > best.get(b, 0) + 1e-12:
                    best[b], prev[b] = p, (i, text, rel)
                    heapq.heappush(heap, (-p, b))
        return best, prev

    def _value(self, i):
        return VALUE.get(self.g.nodes[i]['KIND'], 1)

    def _all(self, targets):
        found = []
        for e, w in self.own.items():
            best, prev = self._search({e: w})
            for t in targets:
                if best.get(t, 0) >= LEAST:
                    steps, i = [], t
                    while prev[i] is not None:
                        a, text, rel = prev[i]
                        steps.append((a, i, text, rel))
                        i = a
                    found.append((best[t] * self._value(t), best[t], e, t, steps[::-1]))
        found.sort(key=lambda x: (-x[0], len(x[4]), x[2], x[3]))
        return found

    def _pick(self, found, most, per, only):
        out, count, seqs = [], {}, []
        for v, p, e, t, steps in found:
            seq = [e] + [s[1] for s in steps]
            if count.get(t, 0) >= per or not only and any(seq[:len(o)] == o or o[:len(seq)] == seq for o in seqs):
                continue
            count[t] = count.get(t, 0) + 1
            seqs.append(seq)
            out.append((p, e, t, steps))
            if len(out) >= most:
                break
        return out

    def _danger(self, targets, starts=None, cut=frozenset()):
        best, _ = self._search(self.own if starts is None else starts, cut)
        return sum(best.get(t, 0) * self._value(t) for t in targets)

    def _cuts(self, shown, targets, most=8):
        base = self._danger(targets)
        if not base:
            return []
        links, starts = {}, {}
        for n, (p, e, t, steps) in enumerate(shown):
            starts.setdefault(e, set()).add(n)
            for a, b, text, rel in steps:
                if BREAK.get(rel):
                    links.setdefault((a, b, text, rel), set()).add(n)
        out = []
        for (a, b, text, rel), on in links.items():
            gain = base - self._danger(targets, cut=frozenset([(a, b)]))
            if gain > 1e-9:
                out.append({'KIND': 'link', 'FROM': self.brief(a), 'TO': self.brief(b), 'BY': text, 'BREAK': BREAK[rel], 'STOPS': len(on), 'SHARE': round(100 * gain / base)})
        for e, on in starts.items():
            gain = base - self._danger(targets, starts={i: w for i, w in self.own.items() if i != e})
            r = self.why(e)
            if gain > 1e-9:
                out.append({'KIND': 'start', 'FROM': self.brief(e), 'TEXT': r['TEXT'], 'FIX': r['FIX'], 'PAGE': r['TO'] or self.g.nodes[e]['TO'], 'MORE': len(self.g.reasons[e]) - 1, 'STOPS': len(on),
                            'SHARE': round(100 * gain / base)})
        out.sort(key=lambda c: (-c['SHARE'], -c['STOPS'], c['KIND'], c['FROM']['NAME']))
        return out[:most]

    def brief(self, i):
        return graph.brief(self.g.nodes[i])

    def why(self, i):
        return min(self.g.reasons[i], key=lambda r: graph.LEVELS.index(r['LEVEL']))

    def tell(self, p, e, t, steps):
        r = self.why(e)
        return {'ENTRY': self.brief(e), 'WHY': r['TEXT'], 'FIX': r['FIX'], 'TARGET': self.brief(t), 'CHANCE': round(100 * p), 'BAND': band(round(100 * p)),
                'STEPS': [{'NODE': self.brief(b), 'BY': text, 'REL': rel, 'BREAK': BREAK.get(rel, '')} for a, b, text, rel in steps]}


def listing(x=None, only=None):
    """The likeliest paths, to everything that matters (or to ONLY), and what to break first. None when ONLY isn't
    something paths lead to."""
    x = x or Paths()
    if only is not None and only not in x.targets:
        return None
    targets = [only] if only else x.targets
    found = x._all(targets)
    shown = x._pick(found, 12 if only else MOST, 12 if only else PER, only)
    ways = {}
    for v, p, e, t, steps in found:
        w = ways.setdefault(t, [0, 0])
        w[0], w[1] = w[0] + 1, max(w[1], round(100 * p))
    tops = [dict(x.brief(t), WAYS=n, BEST=b, BAND=band(b)) for t, (n, b) in ways.items()]
    tops.sort(key=lambda t: (-t['BEST'] * VALUE[t['KIND']], -t['WAYS'], t['NAME'].lower()))
    return {'PATHS': [x.tell(*s) for s in shown], 'CUTS': x._cuts(shown, targets), 'TARGETS': tops, 'ENTRIES': len(x.own), 'ALL': len(found),
            'TARGET': x.brief(only) if only else None, 'MISSING': x.g.missing}
