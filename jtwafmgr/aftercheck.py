"""Did an exclusion do its job? (0.5.62)

A false-positive alert is closed when the exclusion proposed for it is applied. That says the rule was written, not that
people can work again: an event names one matched field, and the same rule may go on refusing the request because of
another one. So the requests an applied exclusion was made for are watched for WATCH_DAYS:

- same site, method and path (the exclusion's own scope), refused by the CRS score;
- every rule that refused them had also refused requests in that scope during the days before the change: a new kind of
  request to the same path (an attack) is not the false positive coming back;
- from SETTLE seconds after the change on (nginx workers finish old connections with the old rules).

Seen again: a new false-positive alert that links to the change. What this cannot tell: a request the WAF neither
refuses nor logs leaves no event, so "none since" is not proof that somebody used the page -- the page says so.
Reads the database only; never changes a rule.
"""
import json
import re

from . import alerts, util

WATCH_DAYS = 7
BEFORE_DAYS = 14
SETTLE = 120
RECENT = 86400              # an alert is about now: an older refusal (seen first after an upgrade) is only on the change page
ROWS_MAX = 5000
OPS = ('add', 'modify', 'enable')


def _ids(s):
    return {int(x) for x in (s or '').split(',') if x.strip().isdigit()} - util.SCORING_RULES


def _test(cond):
    """A function value -> bool for a host / path condition of a specification; None when it cannot be told."""
    cond = cond or {}
    mode, v = cond.get('mode') or 'any', cond.get('value') or ''
    if mode == 'any':
        return lambda x: True
    if mode == 'exact':
        return lambda x: x == v
    if mode == 'prefix':
        return lambda x: x.startswith(v)
    if mode == 'regex':
        try:
            rx = re.compile(v)
        except re.error:
            return None
        return lambda x: bool(rx.search(x[:2000]))
    return None


def _host_test(cond):
    cond = dict(cond or {})
    v = (cond.get('value') or '').strip().lower()
    if (cond.get('mode') or 'any') == 'exact' and v.startswith('*.'):
        return lambda x: x.endswith(v[1:]) and '.' not in x[:-len(v) + 1]
    cond['value'] = v
    return _test(cond)


def scopes(change):
    """[(host test, path test, method, source)] of the exclusions a change puts in place."""
    try:
        spec = json.loads(change['spec'] or '{}')
    except ValueError:
        return []
    ops = spec.get('ops') or [] if change['op'] == 'bundle' else [{'op': change['op'], 'kind': change['kind'], 'spec': spec}]
    out = []
    for o in ops:
        s = o.get('spec') or {}
        if o.get('kind') != 'exclusion' or o.get('op') not in OPS or not isinstance(s, dict):
            continue
        h, p = _host_test(s.get('host')), _test(s.get('path'))
        if h and p:
            out.append((h, p, (s.get('method') or '').upper(), s.get('source') or 'all'))
    return out


def _applied_at(db, cid):
    r = db.one("SELECT MAX(ts) t FROM change_log WHERE change_id=? AND action='applied'", (cid,))
    return r['t'] if r else None


def _in_scope(sc, r):
    path = (r['path'] or '').split('?')[0]
    return any(h((r['host'] or '').lower()) and p(path) and (not m or m == r['method']) and
               (s not in ('external', 'internal') or s == r['origin']) for h, p, m, s in sc)


def _refused(db, sc, since, until):
    rows = db.q("SELECT id, ts, host, method, path, origin, rule_ids FROM events WHERE ts>=? AND ts<? AND outcome='blocked' "
                "AND decided_by='score' ORDER BY id DESC LIMIT ?", (since, until, ROWS_MAX))
    return [r for r in rows if _in_scope(sc, r)]


def report(db, change, now=None):
    """What the applied exclusions of a change did, or None when the change has none:
    {'applied_at', 'until', 'watching', 'before', 'after', 'host', 'path', 'last_event', 'last_at', 'rule_ids'}"""
    if change['state'] != 'applied' or change['direction'] != 'loosen':
        return None
    sc = scopes(change)
    at = _applied_at(db, change['id']) if sc else None
    if not at:
        return None
    now = now or util.now()
    until = at + WATCH_DAYS * 86400
    before = _refused(db, sc, at - BEFORE_DAYS * 86400, at)
    known = set()
    for r in before:
        known |= _ids(r['rule_ids'])
    after = [r for r in _refused(db, sc, at + SETTLE, min(now, until) + 1) if _ids(r['rule_ids']) and _ids(r['rule_ids']) <= known]
    out = {'applied_at': util.iso(at), 'until': util.iso(until), 'watching': now < until, 'before': len(before),
           'after': len(after), 'host': '', 'path': '', 'last_event': None, 'last_at': None, 'rule_ids': []}
    if after:
        last = after[0]
        out.update(host=last['host'], path=(last['path'] or '').split('?')[0][:300], last_event=last['id'],
                   last_at=util.iso(last['ts']), rule_ids=sorted({i for r in after for i in _ids(r['rule_ids'])})[:20])
    return out


def check(app, now=None):
    """Every minute (the notification job): an applied exclusion whose requests are still refused. Returns change ids."""
    db, now, raised = app.db, now or util.now(), []
    for ch in db.q("SELECT DISTINCT c.* FROM changes c JOIN change_log l ON l.change_id=c.id AND l.action='applied' "
                   "WHERE c.state='applied' AND c.direction='loosen' AND l.ts>=?", (now - WATCH_DAYS * 86400,)):
        rep = report(db, ch, now)
        if not rep or not rep['after']:
            continue
        # 0.5.63: the first run after the upgrade to 0.5.62 told refusals of days ago that a later exclusion had ended
        last = db.one('SELECT ts FROM events WHERE id=?', (rep['last_event'],))
        if not last or last['ts'] < now - RECENT:
            continue
        dedup = 'still_refused:%d' % ch['id']
        prev = db.one('SELECT details FROM alerts WHERE dedup=? ORDER BY id DESC LIMIT 1', (dedup,))
        try:
            seen = int((json.loads(prev['details']) if prev else {}).get('last_event') or 0)
        except (ValueError, TypeError):
            seen = 0
        if rep['last_event'] <= seen:
            continue                    # told already (an alert somebody handled comes back only for a new request)
        alerts.raise_alert(db, app.audit, 'system', 'false_positive', 'warning', dedup,
                           {'msg': 'still_refused', 'host': rep['host'], 'path': rep['path'], 'count': rep['after'],
                            'change_id': ch['id'], 'rule_ids': rep['rule_ids'], 'last_event': rep['last_event'],
                            'reason': 'change #%d is applied, but %d requests it was made for were refused since'
                                      % (ch['id'], rep['after'])}, link='/changes/%d' % ch['id'])
        raised.append(ch['id'])
    return raised
