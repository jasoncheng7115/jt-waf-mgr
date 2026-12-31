"""Temporary IP blocks (blocks.py).

- GET  /blocks                 viewer; token scope blocks:read
- POST /blocks                 approver (ranges up to /24 or /64, up to ui_max_ttl); token scope blocks:write
                               (single addresses, up to api_max_ttl, a per-token hourly limit)
- DELETE /blocks/{ip}?source=  token scope blocks:write: ends the token's own entries for that address
- POST /blocks/{id}/remove     approver, with a note: ends one entry, whoever made it
Every add, extension, removal and refusal is audited (block.add / extend / remove / refused / expired).
"""
import urllib.parse

from ..blocks import BlockError
from .server import ApiError, json_response

V = '/api/v1'


def _err(e):
    return ApiError(e.status, e.code, e.code, **e.extra)


def _caller(req):
    if req.user is not None:
        return req.user['username'], 'user', None, req.user['role']
    return req.token['name'], 'token', req.token['id'], None


def block_list(app, req):
    state = req.query.get('state', 'active')
    try:
        items = app.blocks.listing(state)
    except BlockError as e:
        raise _err(e)
    from . import api
    for it in items:                      # the country of the address (of the first address of a range)
        it['geo'] = api.geo(it['ip'].split('/')[0])
    _sites(app, items)
    return json_response(200, dict(app.blocks.status(), items=items))


def _sites(app, items):
    """Which sites a blocked address went for: its WAF events per site in the 7 days up to the block (the hourly
    counts, so the hour of the block is included). A range gets none (too many addresses to name one site)."""
    ids = [it['id'] for it in items if '/' not in it['ip']]
    if not ids:
        return
    made = {r['id']: r['created_at'] for r in app.db.q('SELECT id, created_at FROM ip_blocks WHERE id IN (%s)'
                                                       % ','.join('?' * len(ids)), tuple(ids))}
    for it in items:
        ts = made.get(it['id'])
        if ts is None:
            continue
        h = int(ts // 3600)
        try:
            rows = app.db.q('SELECT host, SUM(n) n FROM ev_hour_src WHERE src_ip=? AND hour>=? AND hour<=? GROUP BY host '
                            'ORDER BY n DESC, host LIMIT 4', (it['ip'], h - 7 * 24, h))
        except Exception:        # noqa: BLE001 -- no hourly counts yet: the column stays empty
            return
        it['sites'] = [{'host': r['host'], 'events': r['n']} for r in rows if r['n'] > 0]


def block_add(app, req):
    b = req.body()
    actor, via, tid, role = _caller(req)
    try:
        item = app.blocks.add(b.get('ip'), b.get('ttl'), b.get('source'), b.get('reason'), actor, via=via, token_id=tid,
                              role=role, src_ip=req.client_ip)
    except BlockError as e:
        raise _err(e)
    return json_response(201, item)


def block_delete(app, req):
    if req.user is not None:
        raise ApiError(400, 'bad_request', 'people end a block with POST /blocks/{id}/remove and a note')
    actor, via, tid, _ = _caller(req)
    ip = urllib.parse.unquote(req.params['ip'])
    try:
        n = app.blocks.remove(actor, via='token', ip=ip, source=req.query.get('source') or None, token_id=tid,
                              src_ip=req.client_ip)
    except BlockError as e:
        raise _err(e)
    return json_response(200, {'removed': n})


def block_remove(app, req):
    b = req.body()
    try:
        bid = int(req.params['id'])
    except ValueError:
        raise ApiError(404, 'not_found')
    try:
        n = app.blocks.remove(req.user['username'], via='user', block_id=bid, note=b.get('note'), src_ip=req.client_ip)
    except BlockError as e:
        raise _err(e)
    return json_response(200, {'removed': n})


def block_extend(app, req):
    """A person sets a later end for an active block (approver: up to the interface maximum; admin: "permanent")."""
    b = req.body()
    try:
        bid = int(req.params['id'])
    except ValueError:
        raise ApiError(404, 'not_found')
    ttl = b.get('ttl')
    if ttl != 'permanent' and not isinstance(ttl, int):
        raise ApiError(422, 'invalid_ttl', 'ttl: seconds or "permanent"')
    try:
        item = app.blocks.extend(bid, ttl, b.get('reason'), req.user['username'], req.user['role'], src_ip=req.client_ip)
    except BlockError as e:
        raise _err(e)
    return json_response(200, item)


def _gid(req):
    try:
        return int(req.params['id'])
    except ValueError:
        raise ApiError(404, 'not_found')


def attackers_list(app, req):
    """The attack groups seen lately, with their addresses and what the local LLM says of them."""
    from . import api
    from .. import attackers
    from ..analyst import llm_ready
    days = {'1': 1, '7': 7, '30': 30, '90': 90}.get(req.query.get('days', '7'))
    if days is None:
        raise ApiError(400, 'bad_request', 'days: 1, 7, 30 or 90')
    items = attackers.listing(app, days)
    for g in items:
        for m in g['members']:
            m['geo'] = api.geo(m['ip'])
    b = app.cfg['blocks']
    return json_response(200, {'items': items, 'days': days, 'blocks_enabled': bool(b['enabled']), 'auto': bool(b['enabled'] and b['auto_campaign']),
                               'min_probes': b['auto_campaign_paths'], 'default_ttl': b['default_ttl'], 'max_ttl': b['ui_max_ttl'],
                               'analyst': bool(app.cfg['analyst']['enabled']), 'llm_not_ready_reason': llm_ready(app.cfg)})


def attackers_state(app, req):
    from .. import attackers
    b = req.body()
    try:
        return json_response(200, attackers.set_state(app, _gid(req), b.get('state'), req.user['username'], b.get('note'), req.client_ip))
    except attackers.GroupError as e:
        raise ApiError(e.status, e.code, e.code)


def attackers_block(app, req):
    from .. import attackers
    b = req.body()
    try:
        return json_response(200, attackers.block_members(app, _gid(req), b.get('ips'), b.get('ttl'), req.user['username'],
                                                          req.user['role'], req.client_ip))
    except attackers.GroupError as e:
        raise ApiError(e.status, e.code, e.code)
    except BlockError as e:
        raise _err(e)


def register(router):
    R = router.add
    R('GET', V + '/attackers', attackers_list, ('role', 'viewer', 'events:read'))
    R('POST', V + '/attackers/{id}', attackers_state, ('role', 'approver', None))
    R('POST', V + '/attackers/{id}/block', attackers_block, ('role', 'approver', None))
    R('GET', V + '/blocks', block_list, ('role', 'viewer', 'blocks:read'))
    R('POST', V + '/blocks', block_add, ('role', 'approver', 'blocks:write'))
    R('DELETE', V + '/blocks/{ip}', block_delete, ('role', 'approver', 'blocks:write'))
    R('POST', V + '/blocks/{id}/remove', block_remove, ('role', 'approver', None))
    R('POST', V + '/blocks/{id}/extend', block_extend, ('role', 'approver', None))
