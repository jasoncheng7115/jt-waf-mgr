"""0.5.60: what is known already gets its rule before anything is searched; a model's server that does not answer throws
nothing away; a release's search is about that release; the change log is read by version; a day is not a time; and
nginx's advisories count only for what the configuration uses, with NVD's severity. Synthetic data only."""
import json
import time
import unittest
from unittest import mock

from jtwafmgr import intel, nginxsec, software
from jtwafmgr.app import App
from tests.helpers import TempEnv

LOG = lambda *a: None  # noqa: E731
EMPTY = {'threats': [], 'announcements': [], 'notes': ''}


class Base(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv()
        self.app = App(self.env.cfg)
        self.db = self.app.db
        self.env.cfg.data['intel'].update(enabled=True, provider='openai', url='http://192.0.2.9:8000/v1', model='m',
                                          search='mcp', mcp_url='http://192.0.2.9:9000/mcp', nvd=False)
        software.save(self.db, 'test', 'Nextcloud', '34.0.5', hosts=['cloud.example.com'])
        software.save(self.db, 'test', 'Keycloak', '26.0.1', hosts=['sso.example.com'])

    def tearDown(self):
        self.db.release()
        self.env.cleanup()

    def threat(self, cve, exploited=0, severity='high', product='Nextcloud', affected='yes'):
        now = time.time()
        d = {'id': cve, 'attack_vector': 'url', 'request_pattern': 'GET /apps/x?cmd=', 'summary': 's'}
        return self.db.x("INSERT INTO intel_threats(cve, product, first_seen, last_seen, affected, exploited, severity, details) "
                         "VALUES (?,?,?,?,?,?,?,?)", (cve, product, now, now, affected, exploited, severity, json.dumps(d))).lastrowid

    def ran(self, trigger, ago, error=None):
        now = time.time()
        return self.db.x("INSERT INTO intel_runs(node_id, started_at, finished_at, trigger, provider, model, error) "
                         "VALUES ('n', ?, ?, ?, 'openai', 'm', ?)", (now - ago, now - ago + 60, trigger, error)).lastrowid


class TestPatchesFirst(Base):
    def test_a_silent_server_marks_nothing_and_the_urgent_stay_first(self):
        self.threat('CVE-2099-1001')
        self.threat('CVE-2099-1002', exploited=1, severity='critical')
        asked = []

        def ask(cfg, system, user, schema, name):
            asked.append(user)
            raise intel.IntelError('unreachable', 'timed out')
        rid = intel.run_patches(self.app, log=LOG, ask=ask)
        self.assertEqual(len(asked), 1)                                         # not asked about the others
        self.assertIn('CVE-2099-1002', asked[0])                                # exploited first
        r = self.db.one('SELECT * FROM intel_runs WHERE id=?', (rid,))
        self.assertEqual((r['trigger'], r['error']), ('patch', 'unreachable'))
        self.assertEqual({x['patch_note'] for x in self.db.q('SELECT patch_note FROM intel_threats')}, {''})
        self.assertEqual(len(intel.waiting_patches(self.db)), 2)
        self.assertIsNone(intel.run_patches(self.app, log=LOG, ask=ask))        # not again within PATCH_WAIT_SECONDS
        later = time.time() + intel.PATCH_WAIT_SECONDS + 60
        self.assertIsNotNone(intel.run_patches(self.app, now=later, log=LOG, ask=ask))
        # only the exploited or critical ones before a search
        self.assertEqual([c for c, _ in intel.waiting_patches(self.db, severe=True)], ['CVE-2099-1002'])

    def test_a_patch_run_is_not_the_last_search(self):
        a = self.ran('schedule', 600)
        self.ran('patch', 60)
        self.assertEqual(intel.last_search(self.db)['id'], a)
        self.assertEqual(intel.status(self.app)['last_run']['trigger'], 'schedule')

    def job(self, **ret):
        order = []

        def patches(app, **k):
            order.append(('patches', k.get('severe', False)))
            return None

        def run(app, trigger, **k):
            order.append((trigger, k.get('mode', 'full')))
            return self.ran(trigger, 0, ret.get('error'))
        with mock.patch.object(intel, 'run_test'), mock.patch.object(intel, 'run', run), \
                mock.patch.object(intel, 'run_patches', patches), mock.patch.object(intel, 'watch', lambda *a, **k: ret.get('news')):
            intel.run_job(self.app, log=LOG)
        return order

    def test_the_order_of_a_job(self):
        self.assertEqual(self.job(), [('patches', True), ('schedule', 'full')])
        self.assertEqual(self.job(), [('patches', False)])                      # nothing due: the patches still waiting
        # a release's search and patches alone do not put the periodic search off
        self.db.x('UPDATE intel_runs SET started_at=started_at-?', (7 * 3600,))
        self.ran('release', 60)
        self.ran('patch', 30)
        self.assertEqual(self.job(), [('patches', True), ('schedule', 'full')])

    def test_news_whose_search_failed_starts_it_again_twice(self):
        self.ran('schedule', 600)
        for want in ('before', 'before', None):
            self.db.set_meta('intel.watch_seen', 'before')

            def job_watch(*a, **k):
                self.db.set_meta('intel.watch_seen', 'after')
                return 'news'
            with mock.patch.object(intel, 'run_test'), mock.patch.object(intel, 'run_patches', lambda *a, **k: None), \
                    mock.patch.object(intel, 'run', lambda app, t, **k: self.ran(t, 0, 'unreachable')), \
                    mock.patch.object(intel, 'watch', job_watch):
                intel.run_job(self.app, log=LOG)
            self.assertEqual(self.db.get_meta('intel.watch_seen'), want or 'after')


class TestRun(Base):
    def go(self, trigger='schedule', ask=None, focus=None, swept=None, **kw):
        seen = {}

        def sweep(session, products, now, log=print, queries=None):
            seen.update(products=[p['name'] for p in products], queries=queries)
            return ([('PHP security advisory', 'PHP 8.5.14 fixes CVE-2099-2001 https://www.php.net/')] if swept is None else swept), 5, 0

        def fetch(url, domains, versions=(), **k):
            seen.setdefault('fetched', []).append((url, tuple(versions)))
            return 'Version 8.5.14 Fixed CVE-2099-2001 (a flaw)'
        with mock.patch.object(intel, 'sweep', sweep), mock.patch.object(intel, 'fetch_url', fetch), \
                mock.patch('jtwafmgr.osv.lookup', lambda *a, **k: seen.update(osv=True) or {}):
            seen['rid'] = intel.run(self.app, trigger, log=LOG, ask=ask or (lambda *a: (EMPTY, 0, 0)),
                                    focus_ask=focus or (lambda *a: (EMPTY, 1, 1)), patch_ask=lambda *a: ({'supported': False}, 1, 1), **kw)
        seen['run'] = self.db.one('SELECT * FROM intel_runs WHERE id=?', (seen['rid'],))
        return seen

    @staticmethod
    def silent(*a):
        raise intel.IntelError('unreachable', 'timed out')

    def test_the_main_question_without_an_answer_keeps_the_run(self):
        s = self.go(ask=self.silent)
        self.assertIsNone(s['run']['error'])
        self.assertIn('the main question was not answered (unreachable)', s['run']['note'])
        # nothing answered at all: the run failed, as before
        s = self.go(ask=self.silent, focus=self.silent)
        self.assertTrue(s['run']['error'].startswith('unreachable'))

    def test_a_page_the_model_did_not_answer_about_is_not_nothing_found(self):
        sid = intel.submit(self.app, 'appr', text='A flaw in Nextcloud, CVE-2099-2002, is exploited. ' * 10)
        self.go('submission', mode='submissions', focus=self.silent)
        r = self.db.one('SELECT state, error FROM intel_submissions WHERE id=?', (sid,))
        self.assertEqual(r['state'], 'failed')
        self.assertTrue(r['error'])

    def test_a_release_searches_for_itself_and_reads_the_change_log(self):
        now = int(time.time())
        item = {'at': now - 7200, 'product': 'PHP', 'title': 'PHP 8.5.14 security release', 'ids': [],
                'references': ['https://www.php.net/']}
        intel._write_rechecks(self.app.cfg, [item])
        s = self.go('release')
        self.assertEqual(s['products'], ['Nextcloud'])                          # built on PHP; Keycloak is Java
        self.assertTrue(s['queries'] and all('PHP' in q for q in s['queries']))
        self.assertNotIn('osv', s)
        self.assertIn(('https://www.php.net/ChangeLog-8.php', ('8.5.14',)), s['fetched'])
        self.assertEqual(intel.rechecks_due(self.app.cfg, now), [])             # done
        # it failed: tried again, three times at most, then left to the scheduled search
        intel._write_rechecks(self.app.cfg, [dict(item, at=now - 7300)])
        for n in range(1, intel.RECHECK_TRIES + 1):
            self.go('release', ask=self.silent, focus=self.silent)
            self.assertEqual(intel._read_rechecks(self.app.cfg)[0]['tries'], n)
        self.ran('schedule', 60)
        with mock.patch.object(intel, 'run_test'), mock.patch.object(intel, 'run_patches', lambda *a, **k: None), \
                mock.patch.object(intel, 'watch', lambda *a, **k: None), \
                mock.patch.object(intel, 'run', lambda *a, **k: self.fail('searched a fourth time')):
            intel.run_job(self.app, log=LOG)


class TestReleaseTimes(Base):
    def test_a_day_is_shown_as_a_day_and_is_the_same_release_as_its_time(self):
        day = intel._release_time('2026-12-17')
        exact = intel._release_time('2026-12-17T14:00:00Z')
        self.assertTrue(intel.date_only(day) and not intel.date_only(exact))
        self.assertEqual(intel._release_at(day), '2026-12-17')
        self.assertTrue(intel._same_release(day, exact) and intel._same_release(exact, day))
        self.assertFalse(intel._same_release(day, exact + 3 * 86400))
        self.assertFalse(intel._same_release(day, day + 86400))

    def test_one_search_for_a_day_and_its_time(self):
        def ann(at):
            return intel.clean_announcements({'announcements': [{
                'product': 'PHP', 'title': 'Security releases', 'release_at': at, 'ids': [], 'summary': 's', 'mitigation': '',
                'references': ['https://www.php.net/']}]}, software.confirmed(self.db))
        now = intel._release_time('2026-12-16T10:00:00Z')
        intel.announce(self.app, 1, ann('2026-12-17'), now, log=LOG)
        intel.announce(self.app, 2, ann('2026-12-17T14:00:00Z'), now + 60, log=LOG)
        items = intel._read_rechecks(self.app.cfg)
        self.assertEqual([x['at'] for x in items], [intel._release_time('2026-12-17T14:00:00Z')])   # searched at its hour
        self.assertEqual(len(self.db.q("SELECT id FROM alerts WHERE kind='security_release'")), 1)
        intel.announce(self.app, 3, ann('2026-12-17'), now + 120, log=LOG)
        self.assertEqual(len(intel._read_rechecks(self.app.cfg)), 1)


class TestChangeLog(unittest.TestCase):
    TEXT = 'Downloads News ' * 200 + ''.join('Version %s\n17 Dec 2026\n%s\n' % (v, 'Fixed bug. ' * 900) for v in ('8.5.14', '8.4.27', '8.3.38'))

    def test_read_from_the_version_named(self):
        self.assertTrue(intel.from_versions(self.TEXT, ('8.4.27',), 5000).startswith('Version 8.4.27'))
        self.assertTrue(intel.from_versions(self.TEXT, ('8.3.',), 5000).startswith('Version 8.3.38'))      # the branch's newest
        self.assertTrue(intel.from_versions(self.TEXT, ('9.9.9',), 5000).startswith('Downloads'))          # not there: from the start


class TestNginxAdvisories(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv()
        self.addCleanup(self.env.cleanup)

    def conf(self, text):
        p = self.env.dir + '/nginx.conf'
        with open(p, 'w', encoding='utf-8') as fh:
            fh.write(text)
        self.env.cfg.data['paths']['nginx_conf'] = p

    ADV = [{'title': t, 'severity': '', 'cves': [c], 'not_vulnerable': n, 'vulnerable': v, 'advisory': ''} for t, c, n, v in (
        ('Buffer overflow when using underscores_in_headers', 'CVE-2099-3001', ['1.30.9+'], ['1.23.0-1.30.8']),
        ('Memory disclosure via $document_root', 'CVE-2099-3002', ['1.30.9+'], ['0.7.44-1.30.8']),
        ('Use-after-free in HTTP/3 with OCSP', 'CVE-2099-3003', ['1.30.9+'], ['1.25.0-1.30.8']),
        ('Use-after-free when discarding request body', 'CVE-2099-3004', ['1.30.9+'], ['0.8.21-1.30.8']),
        ('Memory corruption in HTTP/2 flow control', 'CVE-2099-3005', ['1.30.9+'], ['1.9.5-1.30.8']),
        ('An error log data are not sanitized', 'CVE-2099-3006', ['none'], ['all']))]

    def assess(self, nvd=None):
        a = nginxsec.assess(self.env.cfg, '1.30.8-1~bookworm', None, self.ADV, nvd=nvd or {})
        return a, {i['cves'][0][-1]: i for i in a['issues']}

    def test_only_what_the_configuration_uses(self):
        self.conf('events {}\nhttp { server { listen 443 ssl; listen 443 quic; http2 on; location / { return 204; } } }\n')
        _a, by = self.assess()
        self.assertEqual({k: v['in_use'] for k, v in by.items()}, {'1': False, '2': False, '3': False, '4': True, '5': True})
        self.conf('events {}\nhttp { underscores_in_headers on; server { listen 443 quic; ssl_stapling on; '
                  'location / { fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; } } }\n')
        _a, by = self.assess()
        self.assertEqual({k: v['in_use'] for k, v in by.items()}, {'1': True, '2': True, '3': True, '4': True, '5': False})

    def test_nvd_says_how_severe_when_the_page_does_not(self):
        self.conf('events {}\nhttp { server { listen 443 ssl; http2 on; } }\n')
        a, by = self.assess()
        self.assertFalse(a['major_in_use'])
        a, by = self.assess({'CVE-2099-3005': ('critical', True)})
        self.assertTrue(a['major_in_use'] and by['5']['major'])
        self.assertEqual(by['5']['severity'], 'critical')
        a, by = self.assess({'CVE-2099-3005': ('high', False)})                 # an outage only: as nginx's "medium"
        self.assertFalse(a['major_in_use'])

    def test_nvd_from_what_threat_intelligence_read(self):
        app = App(self.env.cfg, start_collector=False)
        self.addCleanup(app.db.release)
        for cve, sev, vec in (('CVE-2099-3005', 'high', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N'),
                              ('CVE-2099-3004', 'high', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')):
            app.db.x("INSERT INTO intel_threats(cve, product, first_seen, last_seen, affected, exploited, severity, details) "
                     "VALUES (?, 'nginx', 1, 1, 'yes', 0, 'critical', ?)", (cve, json.dumps({'nvd': {'severity': sev, 'vector': vec}})))
        app.db.x("INSERT INTO intel_threats(cve, product, first_seen, last_seen, affected, exploited, severity, details) "
                 "VALUES ('CVE-2099-3001', 'nginx', 1, 1, 'yes', 0, 'critical', '{}')")      # the model's word only
        self.assertEqual(nginxsec.nvd_severities(self.env.cfg, app.db), {'CVE-2099-3005': ('high', False), 'CVE-2099-3004': ('high', True)})


class TestWarRoom(Base):
    def test_one_line_a_cve_and_the_unprotected_first(self):
        from tests import test_warroom as W
        from jtwafmgr.web import api_warroom
        a = self.threat('CVE-2099-4001', exploited=1, severity='critical')
        b = self.threat('CVE-2099-4001', exploited=1, severity='critical', product='Keycloak')
        self.threat('CVE-2099-4002', exploited=1)
        self.threat('CVE-2099-4003', severity='critical')
        self.assertTrue(W)

        def ops():
            r = api_warroom.ops(self.app, None)
            body = getattr(r, 'body', None) or r[2] if not hasattr(r, 'body') else r.body
            return (json.loads(body) if isinstance(body, (bytes, str)) else body)['intel']
        with mock.patch.object(intel, 'patch_rule', lambda db, tid: 10402 if tid == a else None):
            i = ops()
        self.assertEqual((i['open'], i['exploited'], i['exploited_unpatched'], i['patched_by_rule']), (3, 2, 2, 0))   # one product still open
        with mock.patch.object(intel, 'patch_rule', lambda db, tid: 10402 if tid in (a, b) else None):
            i = ops()
        self.assertEqual((i['open'], i['exploited'], i['exploited_unpatched'], i['patched_by_rule']), (3, 2, 1, 1))
        self.assertEqual([(x['id'][-1], x['patched']) for x in i['top']], [('2', False), ('1', True), ('3', False)])
        self.assertEqual(i['top'][1]['product'], 'Keycloak, Nextcloud')
        # not known, and not affected: the worst of the products counts (a 500 before the release, found by the e2e)
        self.threat('CVE-2099-4004', affected='unknown', severity='low')
        self.threat('CVE-2099-4004', affected='no', severity='low', product='Keycloak')
        self.threat('CVE-2099-4005', affected='no', severity='low')
        self.assertEqual({x['id'][-1]: x['affected'] for x in ops()['top']}, {'1': 'yes', '2': 'yes', '3': 'yes', '4': 'unknown', '5': 'no'})


if __name__ == '__main__':
    unittest.main()
