"""Exercise only the proposed selector in an isolated shallow Git history. No network, CI or checkout edits."""
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

from build_replay.catalog import ROOT
from build_replay.plan import BASE_DIRS, WORKFLOW

PATCH = ROOT/'build_replay/proposals/push-range.patch'
URL = 'https://github.com/elyue-0/opd2511-build.git'
FILES = (WORKFLOW, 'm1/link.py', 'm1/diagnostic.py')


class Proposal(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.origin, self.shallow = self.root/'origin', self.root/'shallow'
        self.origin.mkdir()
        # Git only accepts file transport. Route the exact fetch inside the candidate
        # script to a disposable file mirror. Never contact the public URL.
        self.env = dict(PATH=os.environ['PATH'], HOME=str(self.root), GIT_ALLOW_PROTOCOL='file',
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0',
                        GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0=f'url.{self.origin.as_uri()}.insteadOf',
                        GIT_CONFIG_VALUE_0=URL, GIT_AUTHOR_NAME='Fixture',
                        GIT_AUTHOR_EMAIL='fixture@example.invalid', GIT_COMMITTER_NAME='Fixture',
                        GIT_COMMITTER_EMAIL='fixture@example.invalid')
        self.git('init', '--object-format=sha1', '-q')
        for name in FILES:
            path = self.origin/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT/name).read_bytes())
        self.git('apply', '--check', PATCH)
        self.git('apply', PATCH)
        self.yaml = (self.origin/WORKFLOW).read_text()
        code = self.yaml.split('          repo="$RUNNER_TEMP/b40-intel-orchestration"\n', 1)[1]
        self.script = 'set -euo pipefail\nrepo="$PWD"\n' + textwrap.dedent(code.split('          shasum -a', 1)[0])
        self.initial = self.commit('m1/entry_log/bootstrap.inc', 'initial')
        self.revision = self.origin

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.origin, env=self.env, text=True).strip()

    def commit(self, filename, text):
        path = self.origin/filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        self.git('add', '--all')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def run_selector(self, before='', event='push', requested='', success=True):
        outputs = self.root/'outputs'
        outputs.write_text('')
        env = dict(self.env, BEFORE=before, GITHUB_EVENT_NAME=event, GITHUB_OUTPUT=str(outputs),
                   DISPATCH_LOGGER=requested)
        proc = subprocess.run(['bash', '-c', self.script], cwd=self.revision, env=env,
                              text=True, capture_output=True, timeout=15)
        self.assertIs(proc.returncode == 0, success, proc.stderr)
        if not success:
            self.assertEqual(outputs.read_text(), '')
            return
        result = dict(s.split('=', 1) for s in outputs.read_text().splitlines())
        self.assertEqual(set(result), {'link', 'entrylog'})
        env['OPD_ENTRYLOG'] = result['entrylog']
        out = subprocess.check_output([sys.executable, '-I', '-B', '-c',
                'import sys;sys.path.insert(0,"m1");import diagnostic;print(diagnostic.requested())'],
                cwd=self.revision, env=env, text=True)
        self.assertEqual(out.strip().lower(), result['entrylog'])
        return result['link'], result['entrylog']

    def test_shallow_multicommit_then_docs(self):
        self.commit('m1/entry_log/bootstrap.inc', 'changed')
        self.commit('README.md', 'docs')
        # The frozen HEAD^ selector misses the total change.
        self.git('diff', '--quiet', 'HEAD^', 'HEAD', '--', 'm1/entry_log/', 'm1/diagnostic.py')
        self.git('clone', '-q', '--depth=2', self.origin.as_uri(), self.shallow)
        self.revision = self.shallow
        probe = ['git', 'cat-file', '-e', self.initial+'^{commit}']
        self.assertNotEqual(subprocess.run(probe, env=self.env, cwd=self.shallow,
                                          capture_output=True).returncode, 0)
        self.assertEqual(self.run_selector(self.initial), ('true', 'true'))
        subprocess.run(probe, env=self.env, cwd=self.shallow, check=True)

    def test_peripheral_only_then_mixed(self):
        self.commit('peripherals/a', 'first')
        self.commit('peripherals/b', 'second')
        self.assertEqual(self.run_selector(self.initial), ('false', 'false'))
        self.commit('b35/locks.json', 'changed recipe')
        self.assertEqual(self.run_selector(self.initial), ('true', 'false'))

    def test_reverted_logger(self):
        self.commit('m1/entry_log/bootstrap.inc', 'changed')
        self.commit('README.md', 'docs')
        self.commit('m1/entry_log/bootstrap.inc', 'initial')
        self.assertEqual(self.run_selector(self.initial), ('true', 'false'))

    def test_dispatch_and_new_ref(self):
        for requested in ('true', 'false'):
            self.assertEqual(self.run_selector(event='workflow_dispatch', requested=requested),
                             ('true', requested))
        self.assertEqual(self.run_selector('0'*40), ('true', 'true'))
        self.run_selector(event='workflow_dispatch', requested='invalid', success=False)

    def test_invalid_and_unavailable_tips(self):
        for tip in ('', 'HEAD^', '-h', 'z'*40, 'f'*40):
            with self.subTest(tip=tip):
                self.run_selector(tip, success=False)

    def test_job_wiring_and_complete_selected_modes(self):
        prefix = self.yaml.split('  workflow_dispatch:')[0]
        for name in BASE_DIRS:
            self.assertIn(f'      - "{name}**"', prefix)
        self.assertIn('OPD_ENTRYLOG="$' + '{{ steps.inputs.outputs.entrylog }}" python3 -Bu link.py', self.yaml)
        self.assertIn('type: boolean', self.yaml)
        module = ast.parse((self.origin/'m1/link.py').read_bytes())
        main, = [node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == 'main']
        assign, = [node for node in main.body if isinstance(node, ast.Assign) and
                   ast.unparse(node.targets[0]) == "report['status']"]
        expr = compile(ast.Expression(assign.value), '<proposed summary>', 'eval')
        for first, second, expected in (('PASS','PASS','PASS'), ('HOLD','PASS','HOLD'),
                                        ('PASS','HOLD','HOLD'), ('HOLD','HOLD','HOLD')):
            links = {'collection': {'status': first}, 'standalone': {'status': second}}
            context = {'__builtins__': {'all': all}, 'report': {'links': links}, 'modes': list(links)}
            self.assertEqual(eval(expr, context), expected)


if __name__ == '__main__':
    unittest.main()
