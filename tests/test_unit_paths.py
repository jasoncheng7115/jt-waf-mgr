"""A systemd unit whose ReadWritePaths names a missing directory never starts (status=226/NAMESPACE)."""
import glob
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAR = '/var/lib/jt-waf-mgr/'


class UnitPaths(unittest.TestCase):
    def test_every_state_directory_a_unit_names_is_created_by_the_installer(self):
        with open(os.path.join(ROOT, 'install.sh'), encoding='utf-8') as fh:
            text = fh.read()
        made = set(re.findall(r'install -d [^\n]*?(?:"\$VAR/|/var/lib/jt-waf-mgr/)([\w-]+)', text))
        named = {}
        for path in glob.glob(os.path.join(ROOT, 'deploy', '*.service')):
            with open(path, encoding='utf-8') as fh:
                for line in fh:
                    if line.startswith(('ReadWritePaths=', 'ReadOnlyPaths=', 'BindPaths=')):
                        for p in line.split('=', 1)[1].split():
                            if p.lstrip('-+').startswith(VAR):
                                named[p.lstrip('-+')[len(VAR):].split('/')[0]] = os.path.basename(path)
        self.assertIn('nginxup', named)
        self.assertEqual({}, {d: u for d, u in named.items() if d not in made})


if __name__ == '__main__':
    unittest.main()
