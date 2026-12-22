"""The program's own background jobs (systemd units): whether one keeps failing.

Each job writes its own result (a search that failed, a list that was not downloaded), but one that cannot start at
all, or stops before it writes anything, leaves nothing: 0.5.60's check of nginx updates never ran on new hosts and
no page said so. The web service asks systemd every few minutes (reading only) and raises one alert per job:

- at once when systemd could not start the program (a missing directory, a wrong user: trying again changes nothing);
- otherwise after FAILS failed runs in a row, or two that are a day apart (one failed run is ordinary: a server that
  did not answer), and handles it by itself once the job has run.

The event analysis and the threat intelligence start often and mostly find that nothing is due, which systemd calls a
success: whether their real runs come to an end is read from the runs they write down.
"""
import json
import subprocess

from . import util

JOBS = ('analyst', 'apply', 'countries', 'crs', 'dns', 'geoip', 'hub', 'intel', 'iprep', 'nginx-aptrefresh', 'nginxup',
        'notify')
FAILS = 3
DAY = 86400
META = 'services.failing'
# jobs that write down each real run: (table, seconds after which a run without an end was stopped, which runs: the
# short ones between the searches say nothing about the searches)
RUNS = {'analyst': ('analyst_runs', 35 * 60, '1'),
        'intel': ('intel_runs', 65 * 60, "trigger NOT IN ('patch', 'submission')")}
NOTE = 'the background job ran again without an error'
PROPS = ('Id', 'LoadState', 'ActiveState', 'Result', 'ExecMainStatus', 'InvocationID')


def unit(job):
    return 'jt-waf-mgr-%s.service' % job


def read(run=subprocess.run):
    """{job: its unit's properties}; None when systemd cannot be asked (not installed, a container without it)."""
    try:
        r = run(['systemctl', 'show', '-p', ','.join(PROPS)] + [unit(j) for j in JOBS], capture_output=True, text=True,
                timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    by_unit = {}
    for block in r.stdout.split('\n\n'):
        d = dict(ln.split('=', 1) for ln in block.splitlines() if '=' in ln)
        if d.get('Id'):
            by_unit[d['Id']] = d
    out = {j: by_unit[unit(j)] for j in JOBS if by_unit.get(unit(j), {}).get('LoadState') == 'loaded'}
    return out or None


def cannot_start(status):
    """systemd's own exit statuses (200-245): the program was never run."""
    return 200 <= status <= 245


def _state(db):
    try:
        d = json.loads(db.get_meta(META) or '{}')
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def cut_short(db, job, now):
    """The latest runs of a RUNS job that never came to an end (killed at the time limit, crashed), in a row:
    {since, last, fails, run}, or None when the latest finished one did; and whether a run is still inside its limit."""
    table, limit, which = RUNS[job]
    ids, since, last, young = [], None, None, False
    for r in db.q('SELECT id, started_at, finished_at, error FROM %s WHERE %s ORDER BY id DESC LIMIT 50' % (table, which)):
        if r['finished_at'] is None and now - r['started_at'] < limit:
            young = True                            # running, or stopped just now
            continue
        if r['finished_at'] is not None and not (r['error'] or '').startswith('interrupted'):
            break
        ids.append(r['id'])
        since, last = r['started_at'], last or r['started_at']
    return ({'since': since, 'last': last, 'fails': len(ids), 'run': 'run %d' % ids[0]} if ids else None), young


def persistent(st):
    return bool(st.get('fails')) and (cannot_start(st['status']) or st['fails'] >= FAILS
                                      or (st['fails'] >= 2 and st['last'] - st['since'] >= DAY))


def failing(db):
    """The jobs that keep failing: [{job, since, fails, result, status}] (from the last check; asks nothing)."""
    return [dict(job=j, **{k: st[k] for k in ('since', 'fails', 'result', 'status')})
            for j, st in sorted(_state(db).items()) if persistent(st)]


def check(app, now=None, props=None):
    """Ask systemd, keep the failed runs in a row, raise and handle the alerts. Returns failing()."""
    from . import alerts
    db, now = app.db, now or util.now()
    props = props if props is not None else read()
    if props is None:
        return failing(db)
    old = _state(db)
    new = {j: st for j, st in old.items() if j in props}
    for job, p in props.items():
        inv = p.get('InvocationID') or ''
        if p.get('ActiveState') in ('activating', 'reloading', 'deactivating'):
            continue                                # running now: the run before it still counts
        bad = p.get('ActiveState') == 'failed' or p.get('Result') not in ('success', '', None)
        if job in RUNS and app.cfg[job]['enabled'] and (p.get('Result') == 'timeout' or not bad):
            cut, young = cut_short(db, job, now)
            if cut:
                new[job] = dict(cut, result='timeout', status=0)
                continue
            if bad and young:
                continue                            # that run is counted once its limit is over
        if bad:
            st = new.get(job)
            if st and st.get('run') == inv:
                continue                            # the same failed run as last time
            try:
                status = int(p.get('ExecMainStatus') or 0)
            except ValueError:
                status = 0
            new[job] = {'since': st['since'] if st else now, 'last': now, 'fails': (st['fails'] if st else 0) + 1, 'run': inv,
                        'result': util.clip(p.get('Result') or 'failed', 40), 'status': status}
        elif inv:                                   # (without one it has not run since the host started)
            new.pop(job, None)
    if new != old:
        db.set_meta(META, json.dumps(new))
    bad = failing(db)
    for f in bad:
        if new[f['job']] == old.get(f['job']):
            continue                                # said already
        u = unit(f['job'])
        alerts.raise_alert(db, app.audit, 'system', 'service_failing', 'warning', 'service:' + f['job'],
                           {'reason': 'the background job %s %s (%s, exit status %d): see "journalctl -u %s".' % (
                               u, 'cannot start' if cannot_start(f['status']) else 'has failed %d times in a row' % f['fails'],
                               f['result'], f['status'], u),
                            'msg': 'service_cannot_start' if cannot_start(f['status']) else 'service_failing',
                            'service': u, 'job': f['job'], 'fails': f['fails'], 'result': f['result'], 'exit_status': f['status'],
                            'since': util.iso(f['since'])}, link='/admin/system')
    names = {'service:' + f['job'] for f in bad}
    for a in db.q("SELECT id, dedup FROM alerts WHERE state='open' AND kind='service_failing'"):
        if a['dedup'] in names or a['dedup'][len('service:'):] in new:
            continue
        if db.x("UPDATE alerts SET state='handled', handled_by='system', handled_at=?, note=? WHERE id=? AND state='open'",
                (now, NOTE, a['id'])).rowcount == 1:
            app.audit.log('alert.handled', 'system', 'system', None, 'ok', alert_id=a['id'], kind='service_failing', note=NOTE)
    return bad
