"""services.py: a background job that keeps failing raises one alert, and handles it once it runs. Synthetic data only."""
import json
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from jtwafmgr import compliance, health, notify, services
from jtwafmgr.app import App
from tests.helpers import TempEnv

T0 = 1_800_000_000


def ok(run='r0'):
    return {'LoadState': 'loaded', 'ActiveState': 'inactive', 'Result': 'success', 'ExecMainStatus': '0', 'InvocationID': run}


def bad(run, status='1', result='exit-code'):
    return {'LoadState': 'loaded', 'ActiveState': 'failed', 'Result': result, 'ExecMainStatus': status, 'InvocationID': run}


class TestServices(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv()
        self.addCleanup(self.env.cleanup)
        self.app = App(self.env.cfg, start_collector=False)
        self.addCleanup(self.app.stop)

    def alerts(self, state='open'):
        return [dict(r) for r in self.app.db.q("SELECT * FROM alerts WHERE kind='service_failing' AND state=?", (state,))]

    def test_every_service_unit_is_watched(self):
        import glob
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        found = {os.path.basename(p)[len('jt-waf-mgr-'):-len('.service')]
                 for p in glob.glob(os.path.join(root, 'deploy', 'jt-waf-mgr-*.service'))}
        self.assertEqual(found - set(services.JOBS), {'nginxswap'})         # run by hand, not a background job

    def test_a_job_that_cannot_start_is_said_at_once_and_handled_when_it_runs(self):
        got = services.check(self.app, T0, {'nginxup': bad('a', '226')})
        self.assertEqual([(g['job'], g['status'], g['fails']) for g in got], [('nginxup', 226, 1)])
        a = self.alerts()
        self.assertEqual(len(a), 1)
        d = json.loads(a[0]['details'])
        self.assertEqual((d['msg'], d['service']), ('service_cannot_start', 'jt-waf-mgr-nginxup.service'))
        for lang in ('zh-TW', 'en', 'ja'):
            text = notify.system_text(lang, d['msg'], d)
            self.assertIn('jt-waf-mgr-nginxup.service', text)
            self.assertNotIn('{', text)
        h = {c['name']: c for c in health.health(self.app)['checks']}['services']
        self.assertEqual((h['status'], h['jobs']), ('warning', ['jt-waf-mgr-nginxup.service']))
        with mock.patch.object(compliance, '_installed', lambda app: True):
            j = compliance._check_jobs(self.app)
        self.assertEqual(j['status'], 'fail')
        services.check(self.app, T0 + 600, {'nginxup': bad('a', '226')})     # the same run: not counted, not said again
        self.assertEqual(services.failing(self.app.db)[0]['fails'], 1)
        services.check(self.app, T0 + 1200, {'nginxup': ok('b')})
        self.assertEqual((services.failing(self.app.db), self.alerts(), len(self.alerts('handled'))), ([], [], 1))

    def test_an_ordinary_failure_needs_three_in_a_row(self):
        for i in range(2):
            self.assertEqual(services.check(self.app, T0 + i * 600, {'intel': bad('r%d' % i)}), [])
        self.assertEqual(self.alerts(), [])
        self.assertEqual({c['name']: c for c in health.health(self.app)['checks']}['services']['status'], 'ok')
        self.assertEqual(services.check(self.app, T0 + 1200, {'intel': bad('r2')})[0]['fails'], 3)
        self.assertEqual(json.loads(self.alerts()[0]['details'])['msg'], 'service_failing')

    def test_runs_stopped_at_the_time_limit_count_though_the_starts_between_them_succeed(self):
        # the timers start these two often and mostly nothing is due: systemd's last result is then a success
        db = self.app.db

        self.app.cfg.data['analyst']['enabled'] = self.app.cfg.data['intel']['enabled'] = True

        def run(job, t, end=None, error=None, trigger='schedule'):
            db.x('INSERT INTO %s(node_id, started_at, finished_at, trigger, error, model, %s) VALUES (?,?,?,?,?,?,?)' % (
                services.RUNS[job][0], 'window_hours' if job == 'analyst' else 'provider'), ('waf1', t, end, trigger, error, 'm', 24))
        idle = {'analyst': ok('a'), 'intel': ok('b')}
        run('analyst', T0, T0 + 60, 'llm: unreachable')         # ended, with an error it wrote down: not this check's
        for i in range(1, 3):
            run('analyst', T0 + i * 3600)
            self.assertEqual(services.check(self.app, T0 + i * 3600 + 2400, idle), [])
        run('analyst', T0 + 3 * 3600)
        self.assertEqual(services.check(self.app, T0 + 3 * 3600 + 600, idle), [])       # still running
        got = services.check(self.app, T0 + 3 * 3600 + 2400, idle)
        self.assertEqual([(g['job'], g['fails'], g['result'], g['since']) for g in got], [('analyst', 3, 'timeout', T0 + 3600)])
        timeout = {'analyst': bad('c', '15', 'timeout'), 'intel': ok('b')}      # the same run, seen by systemd too
        self.assertEqual(services.check(self.app, T0 + 3 * 3600 + 2500, timeout)[0]['fails'], 3)
        self.assertEqual(len(self.alerts()), 1)
        run('analyst', T0 + 4 * 3600, T0 + 4 * 3600 + 60)
        self.assertEqual(services.check(self.app, T0 + 4 * 3600 + 300, idle), [])
        self.assertEqual((self.alerts(), len(self.alerts('handled'))), ([], 1))
        for i in range(3):                                      # the intelligence closes such a run itself
            run('intel', T0 + i * 21600 - 60, T0 + i * 21600 - 1, None, 'patch')       # short ones between: say nothing
            run('intel', T0 + i * 21600, T0 + i * 21600 + 4000, 'interrupted: stopped before it ended (time limit or restart)')
        self.assertEqual([g['job'] for g in services.check(self.app, T0 + 90000, idle)], ['intel'])
        self.app.cfg.data['intel']['enabled'] = False           # switched off: nothing to do any more
        self.assertEqual(services.check(self.app, T0 + 90600, idle), [])

    def test_a_job_stopped_before_it_wrote_a_run_down_counts(self):
        self.app.cfg.data['intel']['enabled'] = True
        for i in range(3):
            got = services.check(self.app, T0 + i * 3600, {'intel': bad('r%d' % i, '15', 'timeout')})
        self.assertEqual([(g['job'], g['fails']) for g in got], [('intel', 3)])

    def test_two_failures_a_day_apart_count_and_a_good_run_between_does_not(self):
        services.check(self.app, T0, {'crs': bad('a')})
        self.assertEqual(len(services.check(self.app, T0 + 86400, {'crs': bad('b')})), 1)
        services.check(self.app, T0, {'dns': bad('a')})
        services.check(self.app, T0 + 100, {'dns': ok('b')})
        self.assertEqual([f['job'] for f in services.check(self.app, T0 + 86400, {'dns': bad('c')})], [])

    def test_a_running_job_and_a_restarted_host_change_nothing(self):
        services.check(self.app, T0, {'geoip': bad('a', '203')})
        run = dict(ok('b'), ActiveState='activating')
        self.assertEqual(len(services.check(self.app, T0 + 1, {'geoip': run})), 1)
        self.assertEqual(len(services.check(self.app, T0 + 2, {'geoip': ok('')})), 1)
        self.assertEqual(len(self.alerts()), 1)

    def test_reading_systemd(self):
        out = ('Id=jt-waf-mgr-intel.service\nLoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=1\nInvocationID=ab\n\n'
               'Id=jt-waf-mgr-hub.service\nLoadState=not-found\nActiveState=inactive\nResult=success\n')
        got = services.read(lambda *a, **k: NS(returncode=0, stdout=out))
        self.assertEqual(list(got), ['intel'])
        self.assertIsNone(services.read(lambda *a, **k: NS(returncode=1, stdout='')))

        def missing(*a, **k):
            raise FileNotFoundError('systemctl')
        self.assertIsNone(services.read(missing))
