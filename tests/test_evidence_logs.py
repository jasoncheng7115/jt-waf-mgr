"""Which site an access log line belongs to (0.5.12: nginx's shared access.log.38.gz was listed as a site)."""
import gzip
import os
import tempfile
import time
import unittest

from jtwafmgr import evidence

LINE = '203.0.113.7 - - [20/Nov/2026:04:00:00 +0800] "GET /assets/config.json HTTP/1.1" 404 10 "-" "curl/8"\n'


class TestLogSite(unittest.TestCase):
    def test_names(self):
        for name, site in (('access.log', '(default)'), ('access.log.38.gz', '(default)'), ('access.log.1', '(default)'),
                           ('Cloud.example.com.access.log.3.gz', 'cloud.example.com'), ('a.example.com.access.log', 'a.example.com'),
                           ('b.example.com.combined.log.2', 'b.example.com')):
            self.assertEqual(evidence.log_site('/var/log/nginx/' + name), site, name)

    def test_lines_of_a_rotated_shared_log(self):
        with tempfile.TemporaryDirectory() as d:
            with gzip.open(os.path.join(d, 'access.log.38.gz'), 'wt') as fh:
                fh.write(LINE)
            with open(os.path.join(d, 'shop.example.com.access.log'), 'w') as fh:
                fh.write(LINE)
            logs = evidence.AccessLogs({'evidence': {'access_logs': [os.path.join(d, '*')]}})
            self.assertEqual(sorted(x['host'] for x in logs.lines(time.time() + 60)), ['(default)', 'shop.example.com'])

    def test_lines_of_one_site_only(self):
        # 0.5.64: hosts= passes over the other sites' lines, and never a line whose site is one of them
        js = '{"vhost": "%s", "request": "GET %s HTTP/1.1", "http_status": 200, "srcip": "203.0.113.7", "http_referer": "%s"}\n'
        with tempfile.TemporaryDirectory() as d:
            def put(name, text):
                with (gzip.open if name.endswith('.gz') else open)(os.path.join(d, name), 'wt') as fh:
                    fh.write(text)
            put('shop.example.com.access.log', LINE + js % ('shop.example.com', '/own', '-'))
            put('other.example.com.access.log.2.gz', LINE + js % ('other.example.com', '/no', '-')
                + js % ('Shop.example.com', '/elsewhere', '-') + js % ('other.example.com', '/link', 'https://shop.example.com/'))
            put('access.log', LINE + js % ('shop.example.com', '/shared', '-') + js % ('shop.example.com.', '/dot', '-'))
            logs = evidence.AccessLogs({'evidence': {'access_logs': [os.path.join(d, '*')]}})
            rx = evidence._Rx(r'^shop\.example\.com\.?(?::[0-9]*)?$')
            mine = lambda ls: sorted(x['uri'] for x in ls if rx.search(x['host'].encode()))
            every = mine(logs.lines(time.time() + 60))
            some = list(logs.lines(time.time() + 60, hosts={'shop.example.com'}))
            self.assertEqual((mine(some), logs.read), (every, 9))
            self.assertEqual(every, ['/assets/config.json', '/dot', '/elsewhere', '/own', '/shared'])
            self.assertNotIn('/no', [x['uri'] for x in some])
        one = evidence.Evidence._one_site
        self.assertEqual([one(h) for h in ({'mode': 'exact', 'value': ' Shop.example.com '}, {'mode': 'exact', 'value': '*.example.com'},
                                           {'mode': 'regex', 'value': '^shop'}, {'mode': 'any'}, None)],
                         ['shop.example.com', None, None, None, None])


if __name__ == '__main__':
    unittest.main()
