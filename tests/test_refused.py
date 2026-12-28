"""Who refused a visitor's requests (refused.py): the WAF, nginx itself or the application. Synthetic data only."""
import json
import os
import re
import time
import unittest

from jtwafmgr import refused
from jtwafmgr.app import App
from jtwafmgr.nginxconf import NginxConfig
from tests.helpers import TempEnv, wr

IP = '203.0.113.7'
CONF = '''
events {}
http {
  client_max_body_size 5m;
  server { server_name mail.example.com webmail.example.com; client_max_body_size 25m;
    location / { proxy_pass http://192.0.2.10; }
    location ^~ /service/upload { client_max_body_size 100m; proxy_pass http://192.0.2.10; }
    location ~ \\.bin$ { client_max_body_size 7m; }
    location = /exact.bin { client_max_body_size 9m; } }
  server { server_name plain.example.com; }
}
'''


def jline(ts, status, uri='/x', ip=IP, up='0.010', host='mail.example.com', method='GET', **more):
    d = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(ts)), 'vhost': host, 'remote_addr': ip,
         'http_status': status, 'request': '%s %s HTTP/2.0' % (method, uri), 'path': '/jt-blocked.html'}
    if up is not None:
        d['upstream_response_time'] = up
    d.update(more)
    return json.dumps(d)


class LimitTest(unittest.TestCase):
    def test_the_limit_of_the_location_nginx_picks(self):
        env = TempEnv()
        self.addCleanup(env.cleanup)
        p = os.path.join(env.dir, 'n.conf')
        wr(p, CONF)
        c = NginxConfig(p)
        for host, path, want in (('mail.example.com', '/', '25m'), ('webmail.example.com', '/service/upload', '100m'),
                                 ('mail.example.com', '/service/upload/a.bin', '100m'),      # ^~ ends the search
                                 ('mail.example.com', '/a.bin', '7m'), ('mail.example.com', '/exact.bin', '9m'),
                                 ('plain.example.com', '/', '5m'), ('other.example.com', '/', None)):
            self.assertEqual(refused.body_limit(c, host, path), want, (host, path))


class RecentTest(unittest.TestCase):
    def setUp(self):
        self.env = TempEnv()
        self.addCleanup(self.env.cleanup)
        self.log = os.path.join(self.env.dir, 'mail.example.com.access.log')
        self.env.cfg.data['traffic']['logs'] = [os.path.join(self.env.dir, '*access.log')]
        self.app = App(self.env.cfg)
        self.addCleanup(self.app.stop)
        self.now = int(time.time())

    def event(self, ts, path, outcome='blocked'):
        self.app.db.x("INSERT INTO events(node_id, unique_id, ts, host, method, path, query, src_ip, origin, status, engine, "
                      "outcome, decided_by, rule_ids, local_rule_ids, families, message, matches) VALUES ('n', ?, ?, 'mail.example.com', "
                      "'GET', ?, '', ?, 'external', 403, 'On', ?, 'score', ',930120,', '', '', '', '[]')", ('u%s%s' % (ts, path), ts, path, IP, outcome))

    def run_(self, lines, **kw):
        wr(self.log, '\n'.join(lines) + '\n')
        return refused.recent(self.app, IP, now=self.now + 1, **kw)

    def test_who_answered(self):
        n = self.now
        self.event(n - 50, '/index.php')
        r = self.run_([
            jline(n - 90, 200, '/ok'), jline(n - 85, 404, '/missing'), jline(n - 84, 401, '/login'),     # nobody was stopped
            jline(n - 80, 413, '/service/upload?fmt=x', up='', method='POST'),
            jline(n - 70, 403, '/admin', up='-'),
            jline(n - 60, 403, '/app', up='0.2'),
            jline(n - 50, 403, '/index.php?a=1', up=''),
            jline(n - 40, 502, '/down', up='1.0'),
            jline(n - 30, 500, '/crash', up='0.4'),
            jline(n - 20, 403, '/nofield', up=None),
            jline(n - 10, 403, '/else', ip='203.0.113.77', up='')])
        got = {x['path']: (x['by'], x['why'], x['status']) for x in r['rows']}
        self.assertEqual(got, {'/service/upload': ('nginx', 'size', 413), '/admin': ('nginx', 'access', 403),
                               '/app': ('backend', None, 403), '/index.php': ('waf', None, 403),
                               '/down': ('no_backend', None, 502), '/crash': ('backend', None, 500),
                               '/nofield': ('unknown', None, 403)})
        self.assertEqual(r['total'], 7)
        self.assertEqual(r['rows'][0]['path'], '/nofield')                 # newest first
        self.assertTrue(r['complete'])
        self.assertTrue([x for x in r['rows'] if x['by'] == 'waf'][0]['event'])

    def test_an_event_that_was_only_logged_did_not_refuse(self):
        self.event(self.now - 50, '/a', outcome='logged')
        self.assertEqual(self.run_([jline(self.now - 50, 403, '/a', up='0.1')])['rows'][0]['by'], 'backend')

    def test_a_temporary_block_is_named(self):
        self.app.db.x('INSERT INTO ip_blocks(ip, source, reason, created_by, created_at, expires_at, via) VALUES (?,?,?,?,?,?,?)',
                      (IP, 'test', 'x', 'alice', self.now - 60, self.now + 600, 'user'))
        r = self.run_([jline(self.now - 100, 403, '/before', up=''), jline(self.now - 30, 403, '/during', up='')])
        self.assertEqual({x['path']: x['why'] for x in r['rows']}, {'/before': 'access', '/during': 'ip_block'})

    def test_nothing_private_leaves(self):
        r = self.run_([jline(self.now - 9, 413, '/s/AbCdEf123456789?password=hunter2', up=''),
                       jline(self.now - 8, 403, 'https://x.example.com/index.php/s/ZyXwVu98765/download?t=1', up='')])
        s = json.dumps(r)
        for secret in ('AbCdEf', 'ZyXwVu', 'hunter2', 'password', 't=1'):
            self.assertNotIn(secret, s)
        self.assertEqual([x['path'] for x in r['rows']], ['/index.php/s/***/download', '/s/***'])

    def test_combined_log_says_unknown_and_an_address_in_the_url_is_not_the_visitor(self):
        t = time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(self.now - 5))
        r = self.run_(['%s - - [%s] "POST /up HTTP/1.1" 413 10 "-" "x"' % (IP, t),
                       '198.51.100.9 - - [%s] "GET /%s HTTP/1.1" 403 10 "-" "x"' % (t, IP)])
        self.assertEqual([(x['by'], x['host']) for x in r['rows']], [('unknown', 'mail.example.com')])

    def test_window_and_rotated_file(self):
        wr(self.log + '.1', jline(self.now - 3600, 403, '/yesterday', up='') + '\n')
        old = jline(self.now - 30 * 3600, 403, '/too-old', up='')
        r = self.run_([old, jline(self.now - 5, 403, '/now', up='')])
        self.assertEqual([x['path'] for x in r['rows']], ['/now', '/yesterday'])

    def test_bad_lines_do_not_stop_it(self):
        r = self.run_(['{broken ' + IP, '[1] ' + IP, IP, jline(self.now - 5, 403, '/a', up='')])
        self.assertEqual(r['total'], 1)

    def test_only_one_read_at_a_time(self):
        self.assertTrue(refused._busy.acquire(timeout=1))
        try:
            with self.assertRaises(refused.Busy):
                refused.recent(self.app, IP)
        finally:
            refused._busy.release()


if __name__ == '__main__':
    unittest.main()
