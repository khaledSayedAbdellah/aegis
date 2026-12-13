import 'package:aegis/src/engine.dart';
import 'package:aegis/src/model.dart';
import 'package:aegis/src/reporters/json.dart';
import 'package:test/test.dart';

void main() {
  test('the JSON report has each rule title in both languages', () async {
    final report = await runAudit('example/vulnerable_app', offline: true);
    final rules = (reportToJson(report)['rules'] as List).cast<Map>();
    expect(rules, hasLength(report.results.length));
    for (final (i, result) in report.results.indexed) {
      final title = result.status == RuleStatus.passed
          ? result.meta.passTitle
          : result.meta.title;
      expect(rules[i]['title'], title.en);
      expect(rules[i]['titleAr'], title.ar);
    }
    final failed = rules.firstWhere((r) => r['status'] == 'failed');
    expect(failed['titleAr'], matches(RegExp('[؀-ۿ]')));
    expect(failed['titleAr'], isNot(failed['title']));
  });
}
