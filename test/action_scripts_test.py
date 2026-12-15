"""The GitHub Action's scripts as they behave without `pr-comment`: the aegis
options each input becomes, the step outputs, the annotations, the SARIF
paths and the job summary.

aegis itself is replaced by a small script that writes prepared reports, so
this needs only bash and Python.
"""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ACTION = Path(__file__).resolve().parents[1] / 'action'
spec = importlib.util.spec_from_file_location('report', ACTION / 'scripts/report.py')
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


def finding(message='a problem', file=None, line=None, **more):
    value = {'ruleId': 'AEG-X01', 'message': message}
    if file:
        value['file'] = file
    if line:
        value['line'] = line
    value.update(more)
    return value


def rule(id='AEG-X01', severity='high', findings=(), status='failed', title='A title'):
    return {'id': id, 'title': title, 'status': status, 'severity': severity,
            'findings': list(findings)}


def annotations(rules, project='.'):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        report.annotate({'rules': rules}, project)
    return out.getvalue().splitlines()


class ReportTests(unittest.TestCase):
    def outputs(self, value):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'output'
            before = os.environ.get('GITHUB_OUTPUT')
            os.environ['GITHUB_OUTPUT'] = str(target)
            try:
                report.write_outputs(value)
            finally:
                if before is None:
                    del os.environ['GITHUB_OUTPUT']
                else:
                    os.environ['GITHUB_OUTPUT'] = before
            return dict(x.split('=', 1) for x in target.read_text().splitlines())

    def test_outputs_count_only_new_findings_of_failed_rules(self):
        got = self.outputs({
            'score': {'value': 84, 'grade': 'B'},
            'summary': {'critical': 1, 'high': 2, 'medium': 3, 'low': 4},
            'rules': [
                rule(findings=[finding(), finding(baselined=True), finding(outsideChange=True)]),
                rule(status='passed', findings=[finding()]),
            ],
        })
        self.assertEqual(got, {
            'score': '84', 'grade': 'B', 'new-findings': '1',
            'critical': '1', 'high': '2', 'medium': '3', 'low': '4',
        })

    def test_outputs_of_an_empty_report(self):
        got = self.outputs({})
        self.assertEqual(got['score'], '')
        self.assertEqual(got['new-findings'], '0')

    def test_annotation_levels_and_places(self):
        lines = annotations([
            rule(severity='critical', findings=[finding(file='lib/a.dart', line=3)]),
            rule(severity='medium', findings=[finding(file='lib/a.dart')]),
            rule(severity='low', findings=[finding()]),
            rule(severity='high', findings=[finding(file='app.apk!/AndroidManifest.xml')]),
        ], 'apps/one')
        self.assertEqual(lines, [
            '::error file=apps/one/lib/a.dart,line=3,title=AEG-X01 A title::a problem',
            '::warning file=apps/one/lib/a.dart,title=AEG-X01 A title::a problem',
            '::notice title=AEG-X01 A title::a problem',
            '::error title=AEG-X01 A title::a problem (app.apk!/AndroidManifest.xml)',
        ])

    def test_annotations_skip_known_and_unchanged_findings(self):
        self.assertEqual(annotations([
            rule(findings=[finding(baselined=True), finding(outsideChange=True)]),
            rule(status='passed', findings=[finding()]),
        ]), [])

    def test_annotations_are_capped(self):
        lines = annotations([rule(findings=[finding() for _ in range(53)])])
        self.assertEqual(len(lines), 51)
        self.assertEqual(lines[-1], '::notice title=aegis::3 more findings are in the report.')

    def test_text_cannot_start_another_workflow_command(self):
        lines = annotations([rule(title='a,b:c', findings=[finding('x\n::set-output name=a::b 100%')])])
        self.assertEqual(lines, [
            '::error title=AEG-X01 a%2Cb%3Ac::x%0A::set-output name=a::b 100%25'])

    def test_paths_are_relative_to_the_repository(self):
        self.assertEqual(report.in_repository('.', 'lib/a.dart'), 'lib/a.dart')
        self.assertEqual(report.in_repository('apps/one', 'lib/a.dart'), 'apps/one/lib/a.dart')
        for path in [None, '', '/etc/passwd', 'app.apk!/classes.dex']:
            self.assertIsNone(report.in_repository('apps/one', path))

    def test_sarif_paths_are_moved_for_a_project_in_a_subfolder(self):
        def sarif(uri):
            return {'runs': [{'results': [{'locations': [
                {'physicalLocation': {'artifactLocation': {'uri': uri}}}]}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.sarif'
            for project, uri, expected in [
                ('apps/one', 'lib/a.dart', 'apps/one/lib/a.dart'),
                ('.', 'lib/a.dart', 'lib/a.dart'),
                ('apps/one', 'app.apk!/x', 'app.apk!/x'),
                # aegis writes the URI encoded; the folder must be too.
                ('my apps/one', 'lib/a%20b.dart', 'my%20apps/one/lib/a%20b.dart'),
                ('تطبيق', 'lib/a.dart', '%D8%AA%D8%B7%D8%A8%D9%8A%D9%82/lib/a.dart'),
            ]:
                path.write_text(json.dumps(sarif(uri)))
                report.relocate_sarif(str(path), project)
                self.assertEqual(json.loads(path.read_text()), sarif(expected))
            report.relocate_sarif(str(Path(tmp) / 'missing.sarif'), 'apps/one')


FAKE_AEGIS = '''import json, os, sys
from pathlib import Path
args = sys.argv[1:]
Path(os.environ['FAKE_ARGS']).write_text(json.dumps(args))
out = args[args.index('--output') + 1]
for kind, text in json.loads(Path(os.environ['FAKE_REPORTS']).read_text()).items():
    Path(out + '.' + kind).write_text(text)
sys.exit(int(os.environ.get('FAKE_CODE', '0')))
'''

REPORT = {
    'score': {'value': 84, 'grade': 'B'}, 'summary': {'high': 1},
    'rules': [rule(findings=[finding(file='lib/a.dart', line=3)])],
}


@unittest.skipIf(shutil.which('bash') is None, 'needs bash')
class AuditScriptTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name).resolve()
        self.workspace = self.tmp / 'workspace'
        self.workspace.mkdir()
        (self.tmp / 'aegis.py').write_text(FAKE_AEGIS)

    def run_audit(self, reports=None, script=None, **env):
        if reports is None:
            reports = {'json': json.dumps(REPORT), 'sarif': '{}', 'md': '# The report\n', 'html': 'x'}
        for name in ['output', 'summary', 'args']:
            (self.tmp / name).unlink() if (self.tmp / name).exists() else None
        base = {k: v for k, v in os.environ.items()
                if not k.startswith(('AEGIS_', 'GITHUB_', 'FAKE_'))}
        base.update({
            'AEGIS_SKIP_INSTALL': '1',
            'AEGIS_COMMAND': '%s %s' % (sys.executable, self.tmp / 'aegis.py'),
            'GITHUB_WORKSPACE': str(self.workspace),
            'GITHUB_OUTPUT': str(self.tmp / 'output'),
            'GITHUB_STEP_SUMMARY': str(self.tmp / 'summary'),
            'FAKE_ARGS': str(self.tmp / 'args'),
            'FAKE_REPORTS': str(self.tmp / 'reports'),
        })
        # In a file: Linux limits the length of a variable.
        (self.tmp / 'reports').write_text(json.dumps(reports))
        base.update(env)
        result = subprocess.run(['bash', str(script or ACTION / 'scripts/audit.sh')],
                                cwd=self.workspace, env={k: v for k, v in base.items() if v is not None},
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        self.log = result.stdout.decode()
        return result.returncode

    def args(self):
        return json.loads((self.tmp / 'args').read_text())

    def outputs(self):
        return dict(x.split('=', 1) for x in (self.tmp / 'output').read_text().splitlines())

    def test_defaults(self):
        self.assertEqual(self.run_audit(), 0, self.log)
        out = self.workspace / 'aegis-report'
        self.assertEqual(self.args(), [
            '.', '--format', 'console,json,sarif,md,html', '--output', str(out / 'aegis'), '--lang', 'en'])
        self.assertEqual(self.outputs(), {
            'exit-code': '0', 'report-dir': str(out),
            'json-file': str(out / 'aegis.json'), 'sarif-file': str(out / 'aegis.sarif'),
            'html-file': str(out / 'aegis.html'), 'md-file': str(out / 'aegis.md'),
            'score': '84', 'grade': 'B', 'new-findings': '1',
            'critical': '0', 'high': '1', 'medium': '0', 'low': '0',
        })
        self.assertIn('::error file=lib/a.dart,line=3,title=AEG-X01 A title::a problem', self.log)
        self.assertEqual((self.tmp / 'summary').read_text(), '# The report\n')

    def test_every_input_becomes_its_option(self):
        self.run_audit(
            AEGIS_PATH='apps/one', AEGIS_PROFILE='l2', AEGIS_APK='a.apk', AEGIS_IPA='a.ipa',
            AEGIS_FAIL_ON='high', AEGIS_MIN_SCORE='70', AEGIS_BASELINE='b.json', AEGIS_STRICT='true',
            AEGIS_OFFLINE='true', AEGIS_PUB_GET='false', AEGIS_LANG='ar', AEGIS_PDF='true',
            AEGIS_OUTPUT_DIR='reports', AEGIS_ARGS='--ignore-baseline --verbose')
        self.assertEqual(self.args(), [
            'apps/one', '--format', 'console,json,sarif,md,html,pdf',
            '--output', str(self.workspace / 'reports/aegis'), '--lang', 'ar',
            '--profile', 'l2', '--apk', 'a.apk', '--ipa', 'a.ipa', '--fail-on', 'high',
            '--min-score', '70', '--baseline', 'b.json', '--strict', '--offline', '--no-pub-get',
            '--ignore-baseline', '--verbose'])

    def test_the_exit_code_of_aegis_is_an_output(self):
        for code in ['1', '2']:
            self.assertEqual(self.run_audit(FAKE_CODE=code), 0, self.log)
            self.assertEqual(self.outputs()['exit-code'], code)

    def test_no_reports(self):
        self.assertEqual(self.run_audit(reports={}, FAKE_CODE='2'), 0, self.log)
        self.assertEqual(self.outputs(), {
            'exit-code': '2', 'report-dir': str(self.workspace / 'aegis-report')})
        self.assertFalse((self.tmp / 'summary').exists())

    def test_annotations_and_summary_can_be_turned_off(self):
        self.run_audit(AEGIS_ANNOTATIONS='false', AEGIS_JOB_SUMMARY='false')
        self.assertNotIn('::error', self.log)
        self.assertFalse((self.tmp / 'summary').exists())
        self.assertEqual(self.outputs()['score'], '84')

    def test_a_long_summary_is_cut(self):
        self.run_audit(reports={'md': 'x' * 1_000_100})
        summary = (self.tmp / 'summary').read_text()
        self.assertTrue(summary.startswith('x' * 1_000_000 + '\n\n…The report is cut here.'))

    def test_changed_only_needs_a_pull_request(self):
        self.run_audit(AEGIS_CHANGED_ONLY='true')
        self.assertNotIn('--changed-since', self.args())
        self.assertIn('changed-only works on pull requests', self.log)
        self.run_audit(AEGIS_CHANGED_ONLY='true', GITHUB_BASE_REF='main')
        self.assertEqual(self.args()[-2:], ['--changed-since', 'origin/main'])

    def test_installs_the_version_of_the_action_release(self):
        shutil.copytree(ACTION, self.tmp / 'action')
        dart = self.tmp / 'dart'
        dart.write_text('#!/bin/sh\necho "dart $*"\n')
        dart.chmod(0o755)
        script = self.tmp / 'action/scripts/audit.sh'
        install = dict(script=script, AEGIS_SKIP_INSTALL=None, AEGIS_DART=str(dart))
        self.run_audit(**install)
        self.assertIn('dart pub global activate aegis\n', self.log)
        (self.tmp / 'action/aegis-version.txt').write_text('9.8.7\n')
        self.run_audit(**install)
        self.assertIn('dart pub global activate aegis 9.8.7\n', self.log)
        self.run_audit(AEGIS_VERSION='1.2.3', **install)
        self.assertIn('dart pub global activate aegis 1.2.3\n', self.log)


if __name__ == '__main__':
    unittest.main()
