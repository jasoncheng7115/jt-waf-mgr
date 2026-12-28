"""Who refused this visitor's requests, and why? (0.5.62)

"I cannot upload my file" is reported as "the WAF blocked me", but an event only exists when a ModSecurity rule
matched. nginx refuses requests on its own (a body over client_max_body_size, a country or address list, a rate
limit) and so does the application behind it. This reads the access logs for one address and says who answered:

- waf:      an event of the same address, path and moment that was blocked;
- nginx:    the log line has an upstream field and it is empty: nginx answered without asking the backend;
- backend:  the backend answered this status;
- no_backend: nginx answered 502 / 504 because the backend did not;
- unknown:  the log format has no upstream field (nginx's "combined"), so it cannot be told. Said, not guessed.

Reads the live access logs (and the one rotated last) from the end, for one address, on request: nothing is stored.
The query string is never returned, and the code of a share link is masked.
"""
import ipaddress
import json
import os
import re
import threading
import time

from . import traffic, util

HOURS_MAX = 48
ROWS_MAX = 50
TAIL_MAX = 48 * 1024 * 1024          # per file, from its end
BUDGET = 6.0                         # seconds for one request
# answers that stop somebody. Not 401 (a login is asked for), 404, 412, 499 (the visitor left)
STATUS = frozenset((400, 403, 405, 406, 408, 411, 413, 414, 415, 421, 429, 431, 444, 494, 495, 496, 497,
                    500, 501, 502, 503, 504, 507))
UPSTREAM_KEYS = ('upstream_response_time', 'upstream_addr', 'upstream_status')
SAME_MOMENT = 3                      # seconds between the event and the log line (written when the answer is sent)
_SHARE = re.compile(r'(/(?:s|public\.php/(?:web)?dav(?:/files)?|sharing|f|d)/)[A-Za-z0-9_-]{6,}(?=/|$)')
_COMBINED = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) ')
_busy = threading.Lock()


class Busy(Exception):
    pass


def clean_path(uri):
    path = str(uri or '').split('?', 1)[0].split('#', 1)[0]
    m = re.match(r'(?i)https?://[^/]*(/.*)?$', path)
    if m:
        path = m.group(1) or '/'
    return util.clip(_SHARE.sub(r'\1***', path), 200)


def parse(line):
    """{'ts', 'host', 'method', 'uri', 'status', 'ip', 'upstream' (None: the format does not say)} or None."""
    if line.startswith('{'):
        try:
            d = json.loads(line)
        except ValueError:
            return None
        if not isinstance(d, dict):
            return None
        ts = next((t for t in (traffic.parse_time(str(d[k])) for k in traffic.TIME_KEYS if d.get(k)) if t), None)
        try:
            status = int(d.get('http_status') or d.get('status') or 0)
        except (TypeError, ValueError):
            return None
        # $request is what the visitor asked for; $uri is where an error_page sent it
        parts = str(d.get('request') or '').split(' ')
        uri = parts[1] if len(parts) > 1 else str(d.get('path') or d.get('uri') or '')
        up = None
        for k in UPSTREAM_KEYS:
            if k in d:
                v = str(d[k] if d[k] is not None else '').strip()
                up = up or ('' if v == '-' else v)
        return {'ts': ts, 'host': str(d.get('vhost') or d.get('host') or '').lower(), 'status': status, 'uri': uri,
                'method': parts[0] if len(parts) > 1 else str(d.get('method') or ''), 'upstream': up,
                'ip': str(d.get('srcip') or d.get('remote_addr') or '')}
    m = _COMBINED.match(line)
    if not m:
        return None
    return {'ts': traffic.parse_time(m.group(2)), 'host': '', 'method': m.group(3), 'uri': m.group(4),
            'status': int(m.group(5)), 'ip': m.group(1), 'upstream': None}


def _files(cfg, since):
    out = []
    for f in traffic.files(cfg):
        for p in (f, f + '.1'):
            try:
                if os.stat(p).st_mtime >= since:
                    out.append((f, p))
            except OSError:
                pass
    return out


def _lines(path, needle, deadline):
    """The complete lines with the address in them, newest first."""
    try:
        with open(path, 'rb') as fh:
            size = fh.seek(0, os.SEEK_END)
            start = max(0, size - TAIL_MAX)
            fh.seek(start)
            data = fh.read(size - start)
    except OSError:
        return
    end = len(data)
    n = 0
    while end > 0:
        at = data.rfind(needle, 0, end)
        if at < 0:
            return
        a, b = data.rfind(b'\n', 0, at) + 1, data.find(b'\n', at)
        if b >= 0 and (a > 0 or start == 0):
            yield data[a:b].decode('utf-8', 'replace').strip()
        end = a
        n += 1
        if n % 500 == 0 and time.monotonic() > deadline:
            raise TimeoutError


# --- the body limit that applied -------------------------------------------------------------------------
def _own_limit(children):
    v = None
    for d in children or []:
        if d.name == 'client_max_body_size' and d.args:
            v = d.args[0]
    return v


def _location(children, path):
    """The top-level location nginx picks for a path: exact, else the longest prefix (^~ ends the search), else the
    first regular expression that matches, else that prefix."""
    best = None
    regex = []
    for d in children:
        if d.name != 'location' or d.children is None or not d.args:
            continue
        mod, pat = (d.args[0], d.args[1]) if len(d.args) > 1 else ('', d.args[0])
        if mod == '=':
            if pat == path:
                return d
        elif mod in ('~', '~*'):
            regex.append((mod, pat, d))
        elif not pat.startswith('@') and path.startswith(pat) and (best is None or len(pat) > len(best[1])):
            best = (mod, pat, d)
    if best and best[0] == '^~':
        return best[2]
    for mod, pat, d in regex:
        try:
            if re.search(pat, path, re.I if mod == '~*' else 0):
                return d
        except re.error:
            continue
    return best[2] if best else None


def body_limit(conf, host, path):
    """client_max_body_size as configured for a site and path ('25m'), or None when the site is not found."""
    h = conf.http() if conf else None
    if not h:
        return None
    base = _own_limit(h.children) or '1m'
    for s in h.children:
        if s.name != 'server' or s.children is None:
            continue
        names = {a.lower() for d in s.children if d.name == 'server_name' for a in d.args}
        if host in names:
            loc = _location(s.children, path)
            return (_own_limit(loc.children) if loc else None) or _own_limit(s.children) or base
    return None


# --- the answer --------------------------------------------------------------------------------------------
def _by(rec, event):
    if event:
        return 'waf'
    if rec['upstream'] is None:
        return 'unknown'
    if not rec['upstream']:
        return 'nginx'
    return 'no_backend' if rec['status'] in (502, 504) else 'backend'


def _event(events, rec):
    path = str(rec['uri']).split('?', 1)[0]
    for e in events:
        if abs(e['ts'] - rec['ts']) <= SAME_MOMENT and (e['path'] or '').split('?', 1)[0] == path:
            return e
    return None


def _why(rec, by, blocks):
    """What nginx's own refusal means, as far as the status and our own records tell: 'size', 'ip_block' (a temporary
    block of this address was in force), 'access' (a country or address rule of the site), 'rate'; None: not known."""
    if by != 'nginx':
        return None
    s = rec['status']
    if s == 413:
        return 'size'
    if s == 429:
        return 'rate'
    if s in (403, 444):
        return 'ip_block' if any(a <= rec['ts'] <= b for a, b in blocks) else 'access'
    return None


def recent(app, ip, hours=24, now=None):
    """The refused requests of one address, newest first: {'ip', 'hours', 'complete', 'total', 'counts',
    'rows': [{'at', 'host', 'method', 'path', 'status', 'by', 'why', 'event', 'limit'}]}"""
    ip = str(ipaddress.ip_address(ip))
    hours = max(1, min(int(hours), HOURS_MAX))
    now = now or util.now()
    since = now - hours * 3600
    if not _busy.acquire(timeout=2):
        raise Busy()
    try:
        deadline, complete, found = time.monotonic() + BUDGET, True, []
        needle = ip.encode()
        for live, p in _files(app.cfg, since):
            site = traffic.site_of(live)
            try:
                for line in _lines(p, needle, deadline):
                    rec = parse(line)
                    if not rec or not rec['ts'] or rec['ip'] != ip:
                        continue
                    if rec['ts'] < since:
                        break
                    if rec['status'] in STATUS:
                        rec['host'] = rec['host'] if traffic.HOST_RE.fullmatch(rec['host']) else (site or '')
                        found.append(rec)
            except TimeoutError:
                complete = False
            if time.monotonic() > deadline:
                complete = False
                break
    finally:
        _busy.release()
    # one request can be in two logs of a site (a JSON log and a combined one): the one that knows more
    found.sort(key=lambda r: (-int(r['ts']), r['upstream'] is None))
    events = app.db.q("SELECT id, ts, path FROM events WHERE src_ip=? AND ts>=? AND outcome='blocked' ORDER BY id DESC "
                      'LIMIT 2000', (ip, since - SAME_MOMENT))
    blocks = [(b['created_at'], b['ended_at'] or b['expires_at']) for b in app.db.q(
        'SELECT created_at, ended_at, expires_at FROM ip_blocks WHERE ip=?', (ip,))]
    try:
        conf = app.site.load()[0]
    except Exception:          # noqa: BLE001 -- no readable nginx configuration: the limit is not shown
        conf = None
    counts = {}
    rows = []
    for rec in found:
        ev = _event(events, rec)
        by = _by(rec, ev)
        counts[by] = counts.get(by, 0) + 1
        if len(rows) < ROWS_MAX:
            path = str(rec['uri']).split('?', 1)[0]
            limit = body_limit(conf, rec['host'], path) if rec['status'] == 413 and by in ('nginx', 'unknown') else None
            rows.append({'at': util.iso(rec['ts']), 'host': rec['host'], 'method': util.clip(rec['method'], 20),
                         'path': clean_path(rec['uri']), 'status': rec['status'], 'by': by, 'why': _why(rec, by, blocks),
                         'event': ev['id'] if ev else None, 'limit': limit})
    return {'ip': ip, 'hours': hours, 'complete': complete, 'total': len(found), 'counts': counts, 'rows': rows}
