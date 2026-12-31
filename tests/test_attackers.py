"""Attack groups (attackers.py) and their blocks; the threats intel sets aside itself. Synthetic data only."""
import json
import os
import time
import unittest

from jtwafmgr import attackers, blocks, intel, llm, util
from jtwafmgr.app import App
from tests.helpers import wr
from tests.test_blocks import env_with_blocks

PROBES = ['/.env', '/.git/config', '/wp-content/x.php', '/backup.sql', '/old/shell.php', '/config.bak', '/id_rsa', '/.aws/credentials']


class FakeLLM:
    use, model = True, 'fake-model'

    def __init__(self, **over):
        self.over, self.seen = over, []

    def chat(self, msgs, **kw):
        self.seen.append(msgs)
        ids = [g['id'] for g in json.loads(msgs[1]['content'])['groups']]
        v = {'kind': 'secrets', 'adaptive': False, 'block': True, 'confidence': 0.95, 'summary': 'looks for secrets'}
        v.update(self.over)
        return json.dumps({'groups': [dict(v, id=i) for i in ids]}), {'total_tokens': 10}, 0.5


class Base(unittest.TestCase):
    def setUp(self):
        self.env = env_with_blocks(auto_campaign=True)
        self.addCleanup(self.env.cleanup)
        self.app = App(self.env.cfg)
        self.addCleanup(self.app.stop)
        self.db, self.now = self.app.db, util.now()
        # the block list counts as loaded by nginx in these tests
        self.app.blocks.status = lambda: {'enabled': True, 'included': True}
        self.app.blocks.sync = lambda *a, **k: None

    def ev(self, ip, path, ago=60, status=404, outcome='logged', rules=',930130,', host='www.example.com', origin='external'):
        cols = {r[1]: r for r in self.db.q('PRAGMA table_info(events)')}
        row = {'ts': self.now - ago, 'host': host, 'method': 'GET', 'path': path, 'src_ip': ip, 'status': status, 'outcome': outcome,
               'rule_ids': rules, 'families': ',lfi,', 'origin': origin}
        for name, c in cols.items():        # what the table insists on
            if c[3] and c[4] is None and not c[5] and name not in row:
                row[name] = ('u%d' % (self.db.one('SELECT COUNT(*) FROM events')[0])) if 'TEXT' in (c[2] or '').upper() else 0
        for k in ('uid', 'unique_id'):
            if k in cols:
                row[k] = 'u%s' % self.db.one('SELECT COUNT(*) FROM events')[0]
        self.db.x('INSERT INTO events(%s) VALUES (%s)' % (','.join(row), ','.join('?' * len(row))), tuple(row.values()))

    def attack(self, ip, ago=600, **k):
        for i, p in enumerate(PROBES):
            self.ev(ip, p, ago=ago - i * 5, **k)

    def judged(self, **over):
        client = FakeLLM(**over)
        attackers.judge(self.app, client, attackers.refresh(self.app, now=self.now, log=lambda *a: None), now=self.now, log=lambda *a: None)
        return client

    def auto(self, use=None):
        return attackers.auto_block(self.app, now=self.now, log=lambda *a: None, use=use or (lambda cfg, ips, **k: {i: False for i in ips}))


class GroupTest(Base):
    def test_same_list_is_one_group_and_stays_the_same_row(self):
        for ip in ('203.0.113.7', '203.0.113.8', '198.51.100.200'):
            self.attack(ip)
        for p in ('/a/actuator', '/b/solr', '/c/owa', '/d/hnap1', '/e/boaform'):
            self.ev('203.0.113.99', p)
        got = attackers.refresh(self.app, now=self.now, log=lambda *a: None)
        self.assertEqual(sorted(len(m) for _, m, _ in got), [1, 3])
        again = attackers.refresh(self.app, now=self.now, log=lambda *a: None)
        self.assertEqual({g for g, _, _ in got}, {g for g, _, _ in again})
        self.assertIn('many_sources', attackers.listing(self.app, now=self.now)[0]['traits'] + attackers.listing(self.app, now=self.now)[1]['traits'])

    def test_what_is_no_evidence(self):
        self.db.x("INSERT INTO managed_rules(rule_id, kind, state, spec, created_at, updated_at) VALUES (1000500,'country','active','{}',0,0)") \
            if {'spec', 'created_at', 'updated_at', 'state'} <= {r[1] for r in self.db.q('PRAGMA table_info(managed_rules)')} else None
        if attackers.country_rules(self.db):
            for i in range(12):
                self.ev('203.0.113.50', '/page%s' % 'abcdefghijkl'[i], rules=',1000500,', status=403, outcome='blocked')
        self.attack('192.168.77.5', origin='external')        # inside the never-blocked networks
        for _ in range(20):
            self.ev('203.0.113.51', '/')
        self.assertEqual(attackers.sources(self.app, self.now - 86400, self.now), {})

    def test_spellings(self):
        for a, b in (('/a/%2e%2e/etc', '/a/etc'), ('/A//b;x=1/./c', '/a/b/c'), ('/%252eenv', '/env'), ('/x\\y', '/x/y')):
            self.assertEqual(attackers.canonical(a).replace('/.env', '/env').replace('/../', '/'), attackers.canonical(b).replace('/.env', '/env'))
        for p in ('/admin/x.php', '//admin/x.php', '/admin/./x.php', '/%61dmin/x.php', '/admin;a/x.php'):
            self.ev('203.0.113.60', p)
        s = attackers.sources(self.app, self.now - 86400, self.now)['203.0.113.60']
        self.assertEqual((len(s.paths), s.respelled), (1, 4))

    def test_the_model_gets_no_address_and_its_answer_is_checked(self):
        self.attack('203.0.113.7')
        c = self.judged(kind='user', block=True)
        self.assertNotIn('203.0.113.7', json.dumps(c.seen))
        self.assertFalse(attackers.listing(self.app, now=self.now)[0]['block'])        # a user is never blocked
        self.assertEqual(attackers.clean({'groups': [{'id': 99, 'kind': 'secrets'}, {'id': 1, 'kind': 'nonsense'}, 'x', {'id': True, 'kind': 'secrets'}]}, {1}), {})
        self.assertEqual(attackers.clean({'groups': [{'id': 1, 'kind': 'secrets', 'block': 'true', 'confidence': 'nan'}]}, {1})[1]['block'], False)
        self.assertEqual(attackers.clean([], {1}), {})

    def test_read_once_until_it_grows(self):
        self.attack('203.0.113.7')
        self.assertEqual(len(self.judged().seen), 1)
        self.assertEqual(len(self.judged().seen), 0)
        self.attack('203.0.113.8')
        self.assertEqual(len(self.judged().seen), 1)

    def test_a_failing_model_never_fails_the_run(self):
        self.attack('203.0.113.7')

        class Bad(FakeLLM):
            def chat(self, *a, **k):
                raise llm.LLMError('http_502')
        st = {'usage': {}, 'llm_seconds': 0, 'error_log': []}
        self.assertIsNone(attackers.run(self.app, Bad(), st, log=lambda *a: None, now=self.now))
        self.assertEqual(st['error_log'][0]['code'], 'http_502')


    def test_adapts_needs_a_count_and_no_answer_waits(self):
        self.attack('203.0.113.7')
        self.judged(adaptive=True)
        self.assertEqual(attackers.listing(self.app, now=self.now)[0]['adaptive'], 'paced' in attackers.listing(self.app, now=self.now)[0]['traits'])
        self.db.x('DELETE FROM attack_groups')

        class Thinks(FakeLLM):
            def chat(self, msgs, max_tokens=0, **k):
                self.seen.append(max_tokens)
                raise llm.LLMError('output_truncated')
        c = Thinks()
        for _ in range(2):
            attackers.judge(self.app, c, attackers.refresh(self.app, now=self.now, log=lambda *a: None), now=self.now, log=lambda *a: None)
        self.assertEqual(c.seen, [4096, 8192])


class BlockTest(Base):
    def active(self):
        return {r['ip'] for r in self.db.q("SELECT ip FROM ip_blocks WHERE state='active'")}

    def test_a_known_list_blocks_a_new_address(self):
        self.attack('203.0.113.7')
        self.judged()
        self.attack('203.0.113.8', ago=300)
        self.assertEqual(set(self.auto()), {'203.0.113.7', '203.0.113.8'})
        self.assertEqual(self.active(), {'203.0.113.7', '203.0.113.8'})
        self.assertEqual(self.auto(), [])

    def test_what_holds_a_block_back(self):
        self.attack('203.0.113.7')
        self.judged()
        for users in ({'203.0.113.7': True}, {'203.0.113.7': None}, {}):
            self.assertEqual(self.auto(lambda cfg, ips, **k: users), [])
        self.env.cfg.data['blocks']['auto_campaign'] = False
        self.assertEqual(self.auto(), [])
        self.env.cfg.data['blocks']['auto_campaign'] = True
        self.ev('203.0.113.7', '/dump.sql', status=200)                  # one probe was answered with content
        self.assertEqual(self.auto(), [])

    def test_the_model_can_hold_back_but_not_cause(self):
        self.attack('203.0.113.7')
        self.judged(block=False)
        self.assertEqual(self.auto(), [])
        self.db.x('DELETE FROM attack_groups')
        self.judged(confidence=0.5)
        self.assertEqual(self.auto(), [])
        # three probes only: below the evidence, whatever the model says
        self.db.x('DELETE FROM attack_groups')
        self.judged()
        for p in PROBES[:3]:
            self.ev('203.0.113.9', p)
        self.assertNotIn('203.0.113.9', self.auto())

    def test_set_aside_by_a_person(self):
        self.attack('203.0.113.7')
        self.judged()
        g = attackers.listing(self.app, now=self.now)[0]
        with self.assertRaises(attackers.GroupError):
            attackers.set_state(self.app, g['id'], 'ignored', 'ann', '')
        attackers.set_state(self.app, g['id'], 'ignored', 'ann', 'our own scanner')
        self.assertEqual(self.auto(), [])
        self.assertEqual(len(self.judged().seen), 0)

    def test_ended_by_a_person_stays_ended(self):
        self.attack('203.0.113.7')
        self.judged()
        self.auto()
        self.db.x("UPDATE ip_blocks SET state='removed', ended_at=?, ended_by='ann'", (self.now,))
        self.assertEqual(self.auto(), [])

    def test_longer_for_repeaters(self):
        cfg, first = self.env.cfg, self.env.cfg['blocks']['auto_recon_ttl']
        seen = []
        for _ in range(4):
            seen.append(attackers.ttl_for(cfg, self.db, '203.0.113.7', self.now))
            self.app.blocks.add('203.0.113.7', 3600, 'test', 'x', 'system', via='system')
            self.db.x("UPDATE ip_blocks SET state='expired', ended_at=created_at")
        top = cfg['blocks']['ui_max_ttl']
        self.assertEqual(seen, [min(top, first * k) for k in (1, 3, 7, 7)])

    def test_by_hand_only_members(self):
        self.attack('203.0.113.7')
        self.judged()
        g = attackers.listing(self.app, now=self.now)[0]
        with self.assertRaises(attackers.GroupError):
            attackers.block_members(self.app, g['id'], ['203.0.113.77'], 3600, 'ann', 'approver')
        r = attackers.block_members(self.app, g['id'], ['203.0.113.7'], 3600, 'ann', 'approver')
        self.assertEqual((r['blocked'], r['group']['blocked']), (['203.0.113.7'], 1))


class NormalUseTest(Base):
    def test_access_logs(self):
        logs = attackers.AccessLogs(self.env.cfg)
        when = time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(self.now - 3600))

        def d(ip, method, uri, status):
            return {'ip': ip, 'method': method, 'uri': uri, 'status': status, 'host': 'www.example.com', 'time': when}
        rows = [d('203.0.113.1', 'GET', '/p%d' % i, '200') for i in range(3)] + [d('203.0.113.2', 'POST', '/soap', '200'),
                d('203.0.113.3', 'GET', '/.env', '404'), d('203.0.113.3', 'POST', '/login', '403')] + [
                dict(d('203.0.113.3', 'GET', p, '200'), host=h) for h in ('a.example.com', 'b.example.com') for p in ('/', '/robots.txt', '/a', '/b', '/.env')]

        class Logs:
            def __init__(self, cfg): pass
            def files(self): return ['x']
            def lines(self, deadline=None, ips=None, since=None): return (r for r in rows if r['ip'] in ips)
        self.assertTrue(hasattr(logs, 'lines'))
        old, attackers.AccessLogs = attackers.AccessLogs, Logs
        self.addCleanup(setattr, attackers, 'AccessLogs', old)
        got = attackers.normal_use(self.env.cfg, ['203.0.113.1', '203.0.113.2', '203.0.113.3'], now=self.now)
        self.assertEqual(got, {'203.0.113.1': True, '203.0.113.2': True, '203.0.113.3': False})
        got = attackers.normal_use(self.env.cfg, ['203.0.113.1', '203.0.113.3'], seconds=-1, now=self.now)
        self.assertIsNone(got['203.0.113.3'])            # not read to the end: not known
        got = attackers.normal_use(self.env.cfg, ['203.0.113.4'], now=self.now)
        self.assertIsNone(got['203.0.113.4'])            # never named in the logs: not known

    def test_log_lines_of_chosen_addresses(self):
        p = os.path.join(self.env.dir, 'x.access.log')
        line = '%s - - [31/Dec/2026:10:00:00 +0800] "GET /%s HTTP/1.1" 200 5 "-" "ua"\n'
        wr(p, line % ('203.0.113.1', 'a') + line % ('203.0.113.10', 'b')
           + json.dumps({'srcip': '203.0.113.1', 'remote_addr': '192.0.2.1', 'request': 'GET /c HTTP/1.1', 'http_status': 200}) + '\n'
           + json.dumps({'srcip': '203.0.113.2', 'request': 'GET /d HTTP/1.1', 'http_status': 200}) + '\n')
        self.env.cfg.data['evidence']['access_logs'] = [p]
        logs = attackers.AccessLogs(self.env.cfg)
        self.assertEqual([d['uri'] for d in logs.lines(time.time() + 9, ips={'203.0.113.1'})], ['/a', '/c'])
        self.assertEqual((logs.read, len(list(logs.lines(time.time() + 9)))), (4, 4))
        self.assertEqual(list(logs.lines(time.time() + 9, since=time.time() + 60)), [])

class SettleTest(Base):
    def threat(self, cve, affected='no', ours='1.2.3', met='unknown', exploited=0, status='open', by=''):
        return self.db.x('INSERT INTO intel_threats(cve, product, first_seen, last_seen, last_run, affected, exploited, severity, status, status_by, details) '
                         'VALUES (?,?,?,?,1,?,?,?,?,?,?)', (cve, 'Example App', self.now, self.now, affected, exploited, 'high', status, by,
                                                            json.dumps({'our_version': ours, 'conditions_met': met}))).lastrowid

    def state(self, i):
        r = self.db.one('SELECT status, status_by FROM intel_threats WHERE id=?', (i,))
        return r['status'], r['status_by']

    def test_settle_and_reopen(self):
        q = lambda *a: None       # noqa: E731
        no, unknown, yes = self.threat('CVE-2026-0001'), self.threat('CVE-2026-0002', ours='unknown'), self.threat('CVE-2026-0003', affected='yes')
        hot, hot2 = self.threat('CVE-2026-0004', exploited=1), self.threat('CVE-2026-0005', exploited=1, met='no')
        person = self.threat('CVE-2026-0006', status='ignored', by='ann')
        self.assertEqual(intel.settle_not_affected(self.app, log=q), [no, hot2])
        self.assertEqual(self.state(no), ('ignored', 'intel'))
        for i in (unknown, yes, hot):
            self.assertEqual(self.state(i)[0], 'open')
        self.assertEqual(intel.reopen_affected(self.app, log=q), [])
        self.db.x("UPDATE intel_threats SET affected='yes', last_seen=? WHERE id IN (?,?)", (util.now() + 60, no, person))
        self.assertEqual(intel.reopen_affected(self.app, log=q), [no])
        self.assertEqual(self.state(no), ('open', ''))
        self.assertEqual(self.state(person), ('ignored', 'ann'))


if __name__ == '__main__':
    unittest.main()
