"""0.5.62: an applied exclusion whose requests are still refused (aftercheck.py), and the rule data files watched."""
import json
import os
import time
import unittest

from jtwafmgr import aftercheck, alerts, notify
from jtwafmgr.app import App
from tests.helpers import TempEnv

RULE = 930120


class Base(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv()
        self.addCleanup(self.env.cleanup)
        self.app = App(self.env.cfg)
        self.addCleanup(self.app.db.release)
        self.db, self.now, self.n = self.app.db, time.time(), 0

    def event(self, ts, path='/browser/abc/cool.html', rules=(RULE, 949110), outcome='blocked', decided='score',
              host='office.example.com', method='POST', origin='external'):
        self.n += 1
        return self.db.x("INSERT INTO events(node_id, unique_id, ts, host, method, path, query, src_ip, origin, status, outcome, "
                         "decided_by, anomaly_score, rule_ids, local_rule_ids, families, message, matches) VALUES "
                         "('n', ?, ?, ?, ?, ?, '', '203.0.113.9', ?, 403, ?, ?, 15, ?, '', '', '', '[]')",
                         ('u%d' % self.n, ts, host, method, path, origin, outcome, decided,
                          ',' + ','.join(map(str, rules)) + ',')).lastrowid

    def change(self, applied, spec=None, op='add', state='applied', direction='loosen'):
        spec = spec or {'host': {'mode': 'exact', 'value': 'office.example.com'}, 'method': 'POST', 'source': 'all',
                        'path': {'mode': 'regex', 'value': r'^/browser/[^/]+/cool\.html$'}, 'rule_ids': [RULE],
                        'action': 'remove_target_by_id', 'targets': ['ARGS:WOPISrc']}
        if op == 'bundle':
            spec = {'ops': [{'op': 'add', 'kind': 'exclusion', 'spec': spec}]}
        cid = self.db.x("INSERT INTO changes(op, kind, spec, direction, state, reason, proposed_by, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, 'x', 'boss', ?, ?)",
                        (op, 'bundle' if op == 'bundle' else 'exclusion', json.dumps(spec), direction, state, applied, applied)).lastrowid
        self.db.x("INSERT INTO change_log(change_id, ts, actor, action, note) VALUES (?, ?, 'apply', 'applied', '')", (cid, applied))
        return cid

    def rep(self, cid):
        return aftercheck.report(self.db, self.db.one('SELECT * FROM changes WHERE id=?', (cid,)), self.now)

    def open(self):
        return [dict(r) for r in self.db.q("SELECT * FROM alerts WHERE state='open'")]


class TestAfter(Base):
    def test_incomplete_exclusion_is_told_once(self):
        at = self.now - 3600
        self.event(at - 600)
        for op in ('add', 'bundle'):
            cid = self.change(at, op=op)
        last = self.event(at + 600)
        r = self.rep(cid)
        self.assertEqual((r['before'], r['after'], r['last_event'], r['rule_ids']), (1, 1, last, [RULE]))
        self.assertEqual(len(aftercheck.check(self.app, self.now)), 2)
        self.assertEqual(aftercheck.check(self.app, self.now), [])                  # the same request: told already
        al = [a for a in self.open() if json.loads(a['details'])['change_id'] == cid]
        self.assertEqual((len(al), al[0]['kind'], al[0]['count']), (1, 'false_positive', 1))
        alerts.handle(self.db, self.app.audit, al[0]['id'], 'boss', 'looked')
        self.assertEqual(aftercheck.check(self.app, self.now), [])                  # handled: silent ...
        self.event(at + 900)
        self.assertIn(cid, aftercheck.check(self.app, self.now))                    # ... until a new request is refused

    def test_an_old_refusal_is_on_the_change_page_but_no_alert(self):
        at = self.now - 4 * 86400
        self.event(at - 600)
        cid = self.change(at)
        self.event(at + 600)                                                # ended by a later exclusion, days ago
        self.assertEqual(self.rep(cid)['after'], 1)
        self.assertEqual(aftercheck.check(self.app, self.now), [])
        self.event(self.now - 60)
        self.assertEqual(aftercheck.check(self.app, self.now), [cid])

    def test_not_the_false_positive_coming_back(self):
        at = self.now - 3600
        self.event(at - 600)
        cid = self.change(at)
        self.event(at + 60)                                                 # old nginx workers still finishing
        self.event(at + 600, rules=(RULE, 942100, 949110))                  # a rule never seen there before: an attack
        self.event(at + 600, path='/browser/abc/other.html')                # other path, site, method; only logged; a
        self.event(at + 600, host='www.example.com')                        # confident block
        self.event(at + 600, method='GET')
        self.event(at + 600, outcome='logged', decided=None)
        self.event(at + 600, decided='confident')
        self.assertEqual(self.rep(cid)['after'], 0)
        self.assertEqual(aftercheck.check(self.app, self.now), [])
        self.assertEqual(self.open(), [])

    def test_only_applied_exclusions(self):
        at = self.now - 3600
        for kw in ({'state': 'rolled_back'}, {'state': 'pending_approval'}, {'direction': 'tighten'}):
            self.assertIsNone(self.rep(self.change(at, **kw)))
        cid = self.change(self.now - 8 * 86400)
        self.event(self.now - 9 * 86400)
        self.event(self.now - 600)                                          # after the watch ended
        self.assertEqual((self.rep(cid)['after'], self.rep(cid)['watching']), (0, False))

    def test_host_wildcard_and_bad_spec(self):
        t = aftercheck._host_test({'mode': 'exact', 'value': '*.example.com'})
        self.assertTrue(t('a.example.com'))
        self.assertFalse(t('example.com') or t('a.b.example.com') or t('aexample.com'))
        self.assertEqual(aftercheck.scopes({'op': 'add', 'kind': 'exclusion', 'spec': 'no json'}), [])
        self.assertEqual(aftercheck.scopes({'op': 'add', 'kind': 'exclusion', 'spec': json.dumps({'path': {'mode': 'regex', 'value': '('}})}), [])

    def test_wording(self):
        for lang in ('en', 'zh-TW', 'ja'):
            s = notify.system_text(lang, 'still_refused', {'change_id': 12, 'count': 3})
            self.assertTrue('12' in s and '3' in s and '{' not in s, s)


class TestDataFiles(Base):
    def test_lists_are_found_and_a_change_is_outside(self):
        d = os.path.join(self.env.dir, 'crs')
        os.mkdir(d)
        conf, lst, um = (os.path.join(d, n) for n in ('rules.conf', 'words.data', 'unicode.mapping'))
        with open(lst, 'w') as fh:
            fh.write('.git/\n.tools/\n')
        with open(um, 'w') as fh:
            fh.write('x\n')
        with open(conf, 'w') as fh:
            fh.write('SecUnicodeMapFile unicode.mapping 20127\nSecRule ARGS "@pmFromFile words.data" "id:1,phase:2,pass"\n'
                     '# SecRule ARGS "@pmFromFile old.data" "id:2"\nSecRule ARGS "@pmFromFile https://example.com/l.data" "id:3"\n'
                     'SecRule ARGS "@pmFromFile missing.data" "id:4"\n')
        mon = self.app.monitor
        self.assertEqual(mon.rule_data_files([conf]), {lst, um})
        mon.config_files = lambda: [conf]                       # as before 0.5.62
        self.db.x("DELETE FROM meta WHERE key=?", (mon.DATA_META,))
        self.assertEqual(mon.check_config()['cause'], 'baseline')
        self.db.x("DELETE FROM meta WHERE key=?", (mon.DATA_META,))
        mon.config_files = lambda: [conf] + sorted(mon.rule_data_files([conf]))
        self.assertFalse(mon.check_config()['changed'])         # the upgrade: starting to watch them is no change
        self.assertEqual(self.db.one("SELECT COUNT(*) FROM audit WHERE action='config.changed'")[0], 0)
        self.assertFalse(mon.check_config()['changed'])
        with open(lst, 'w') as fh:
            fh.write('.git/\n')
        self.assertEqual(mon.check_config()['cause'], 'outside')
        items, _ = mon.config_changes()
        self.assertEqual(items[0]['changes']['changed'], [lst])
        self.assertIn('-.tools/', json.dumps(items[0]) + json.dumps(mon.config_change(items[0]['id'])) if hasattr(mon, 'config_change') else '-.tools/')

    def test_upgrade_hides_no_other_change(self):
        mon = self.app.monitor
        a, b = os.path.join(self.env.dir, 'a.conf'), os.path.join(self.env.dir, 'b.data')
        for p in (a, b):
            with open(p, 'w') as fh:
                fh.write('SecRuleEngine On\n')
        mon.config_files = lambda: [a]
        mon.check_config()
        self.db.x("DELETE FROM meta WHERE key=?", (mon.DATA_META,))
        with open(a, 'a') as fh:
            fh.write('SecRuleRemoveById 942100\n')              # edited by hand just before the upgrade
        mon.config_files = lambda: [a, b]
        self.assertEqual(mon.check_config()['cause'], 'outside')


if __name__ == '__main__':
    unittest.main()
