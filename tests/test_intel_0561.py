"""0.5.61: an answer without an end is cut short and asked once more, it holds up neither the other questions nor the
other hosts; and the page says why a vulnerability gets no virtual patch. Synthetic data only."""
import http.server
import json
import threading
import time
import unittest
from unittest import mock

from jtwafmgr import intel
from tests.test_intel_0560 import LOG, Base

SCHEMA = {'type': 'object'}


class Server:
    """An OpenAI-compatible server: each request gets the next answer, (HTTP status, JSON); the last one repeats."""

    def __init__(self, *answers):
        self.answers, self.bodies = list(answers), []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                outer.bodies.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
                st, d = outer.answers.pop(0) if len(outer.answers) > 1 else outer.answers[0]
                raw = json.dumps(d).encode()
                self.send_response(st)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.url = 'http://127.0.0.1:%d/v1' % self.http.server_address[1]
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()


def chat(content='{"a": 1}', finish='stop', tin=100, tout=10, calls=None):
    return 200, {'choices': [{'finish_reason': finish, 'message': {'content': content, 'tool_calls': calls or []}}],
                 'usage': {'prompt_tokens': tin, 'completion_tokens': tout}}


CUT = (502, {'error': {'code': 'structured_output_failed', 'message': 'invalid JSON: EOF, finish_reason=length'}})


class TestAnswerWithoutEnd(Base):
    def serve(self, *answers):
        s = Server(*answers)
        self.addCleanup(s.close)
        self.env.cfg.data['intel'].update(url=s.url, timeout_seconds=600)
        return s

    def test_a_server_without_room_for_the_limit_is_asked_without_it(self):
        full = (400, {'error': {'message': "'max_tokens' is too large: 12000. This model's maximum context length is 8192 tokens"}})
        s = self.serve(full, chat())
        self.assertEqual(intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)[0], {'a': 1})
        self.assertEqual(['max_tokens' in b for b in s.bodies], [True, False])
        s = self.serve((400, {'error': {'message': 'unknown model'}}))      # another refusal is not asked twice
        with self.assertRaises(intel.IntelError):
            intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)
        self.assertEqual(len(s.bodies), 1)

    def test_answers_without_an_end_count_toward_the_token_limit(self):
        self.serve(chat('{"a', 'length', 100, 12000))
        with self.assertRaises(intel.IntelError) as e:
            intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)
        self.assertEqual((e.exception.code, e.exception.tokens), ('answer_too_long', (200, 24000)))

    def test_the_limit_goes_to_ones_own_server_only(self):
        s = self.serve(chat())
        self.assertEqual(intel.ask_json(self.app.cfg, 's', 'u', SCHEMA), ({'a': 1}, 100, 10))
        self.assertEqual((s.bodies[0]['max_tokens'], s.bodies[0]['temperature']), (12000, 0))
        for base in (intel.OPENAI_URL, intel.GEMINI_URL):
            self.assertEqual(intel._length_limit(self.app.cfg, base), {})
        self.app.cfg['intel']['timeout_seconds'] = 60
        self.assertEqual(intel._length_limit(self.app.cfg, s.url), {'max_tokens': 2000})
        self.app.cfg['intel']['timeout_seconds'] = 3600
        self.assertEqual(intel._length_limit(self.app.cfg, s.url), {'max_tokens': 32000})

    def test_cut_off_is_asked_once_more_less_rigidly(self):
        for cut in (CUT, chat('{"a": ', 'length')):
            s = self.serve(cut, chat())
            self.assertEqual(intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)[0], {'a': 1})
            self.assertEqual([b['temperature'] for b in s.bodies], [0, intel.AGAIN_TEMPERATURE])
        # the tokens of both tries count
        self.serve(chat('{', 'length', 100, 12000), chat())
        self.assertEqual(intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)[1:], (200, 12010))

    def test_twice_without_an_end_or_no_time_left(self):
        s = self.serve(CUT)
        t0 = time.monotonic()
        with self.assertRaises(intel.IntelError) as cm:
            intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)
        self.assertEqual((cm.exception.code, len(s.bodies)), ('answer_too_long', 2))      # a 502 is not retried here
        self.assertLess(time.monotonic() - t0, 4)
        s = self.serve(CUT)
        with mock.patch.object(intel.time, 'monotonic', side_effect=iter(range(0, 100000, 400)).__next__):
            with self.assertRaises(intel.IntelError):
                intel.ask_json(self.app.cfg, 's', 'u', SCHEMA)
        self.assertEqual(len(s.bodies), 1)

    def session(self):
        m = mock.Mock(tokens_in=1, tokens_out=2)
        m.out_of_time.return_value = False
        m.openai_tools.return_value = []
        m.run_tool.return_value = 'page'
        return m

    def test_the_search(self):
        done = chat(json.dumps({'threats': [], 'announcements': [], 'notes': ''}))
        call = [{'id': 'c1', 'function': {'name': 'web_search', 'arguments': '{}'}}]
        # a round cut off: the JSON alone is asked for at once
        s = self.serve(chat('thinking', 'length'), done)
        self.assertEqual(intel.ask_openai(self.app.cfg, self.session(), 's', 'u')[0]['threats'], [])
        self.assertEqual([('tools' in b, b['max_tokens']) for b in s.bodies], [(True, 19200), (False, 19200)])
        # much read already: no further round
        s = self.serve(chat('', tin=intel.CONTEXT_FULL + 1, calls=call), done)
        intel.ask_openai(self.app.cfg, self.session(), 's', 'u')
        self.assertEqual(['tools' in b for b in s.bodies], [True, False])
        self.assertEqual(s.bodies[1]['messages'][-2]['role'], 'tool')
        s = self.serve(chat('', tin=5000, calls=call), done)
        intel.ask_openai(self.app.cfg, self.session(), 's', 'u')
        self.assertEqual(['tools' in b for b in s.bodies], [True, True])


class TestPatches(Base):
    def test_one_question_does_not_hold_up_the_others(self):
        a = self.threat('CVE-2099-3001', exploited=1, severity='critical')
        self.threat('CVE-2099-3002')
        asked = []

        def ask(cfg, system, user, schema, name):
            asked.append('3001' if 'CVE-2099-3001' in user else '3002')
            if asked[-1] == '3001':
                raise intel.IntelError('answer_too_long')
            return {'possible': False}, 1, 1
        note = lambda: self.db.one('SELECT patch_note FROM intel_threats WHERE id=?', (a,))[0]  # noqa: E731
        intel.propose_patches(self.app, 1, ask=ask, log=LOG)
        self.assertEqual((asked, note()), (['3001', '3002'], ''))
        intel.propose_patches(self.app, 2, ask=ask, log=LOG)
        self.assertEqual((asked[2:], note()), (['3001'], ''))
        self.assertEqual(self.db.one("SELECT COUNT(*) FROM alerts WHERE dedup LIKE 'intel-patch:CVE-2099-3001%'")[0], 0)
        intel.propose_patches(self.app, 3, ask=ask, log=LOG)
        self.assertEqual(note(), 'answer_too_long')                             # the answer by now: a person decides
        self.assertEqual(self.db.one("SELECT COUNT(*) FROM alerts WHERE dedup LIKE 'intel-patch:CVE-2099-3001%'")[0], 1)
        intel.propose_patches(self.app, 4, ask=ask, log=LOG)
        self.assertEqual(len(asked), 4)

    def test_the_page_says_why_there_is_no_patch(self):
        def state(i):
            return next(t['patch_state'] for t in intel.threats(self.db) if t['threat_id'] == i)

        def details(i, **k):
            d = json.loads(self.db.one('SELECT details FROM intel_threats WHERE id=?', (i,))[0])
            self.db.x('UPDATE intel_threats SET details=? WHERE id=?', (json.dumps(dict(d, **k)), i))
        i = self.threat('CVE-2099-3003', exploited=1)
        self.assertEqual(state(i), 'waiting')
        for change, want in (({'attack_vector': 'body'}, 'waiting'), ({'attack_vector': 'unknown'}, 'vector_unknown'),
                             ({'attack_vector': ''}, 'vector_unknown'), ({'attack_vector': 'other'}, 'other'),
                             ({'attack_vector': 'url', 'request_pattern': ''}, 'pattern_unknown')):
            details(i, **change)
            self.assertEqual(state(i), want, change)
            self.assertEqual(len(intel.waiting_patches(self.db)), int(want == 'waiting'))
        self.assertEqual(state(self.threat('CVE-2099-3004', severity='medium')), 'not_severe')
        self.assertEqual(state(self.threat('CVE-2099-3005', affected='no')), 'not_needed')
        self.db.x("UPDATE intel_threats SET patch_note='not_possible' WHERE id=?", (i,))
        self.assertEqual(state(i), '')


if __name__ == '__main__':
    unittest.main()
