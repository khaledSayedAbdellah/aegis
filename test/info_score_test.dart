import 'package:aegis/aegis.dart';
import 'package:aegis/src/scoring.dart' show computeScore;
import 'package:test/test.dart';

import 'scoring_test.dart' show failed, passed;

/// An `info` finding is a note, not a problem: it costs nothing, so an app
/// whose only open findings are `info` scores 100, as when it has none.
void main() {
  test('only info findings: 100, with no band', () {
    final score = computeScore([
      passed('AEG-D02'),
      failed('AEG-D08', Severity.info),
    ]);
    expect(score.value, 100);
    expect(score.worst, isNull);
    expect(score.blockingRules, isEmpty);
    expect(score.band, isNull);
  });

  test('info next to a low problem changes nothing', () {
    final low = computeScore([failed('AEG-A07', Severity.low)]);
    final both = computeScore([
      failed('AEG-A07', Severity.low),
      failed('AEG-D08', Severity.info),
    ]);
    expect(both.value, low.value);
    expect(both.worst, Severity.low);
    expect(both.blockingRules, ['AEG-A07']);
  });

  test('the category of an info finding stays at 100', () {
    final score = computeScore([failed('AEG-D08', Severity.info)]);
    final storage = score.categories.values
        .firstWhere((c) => c.failedRuleIds.contains('AEG-D08'));
    expect(storage.score, 100);
    expect(storage.worst, isNull);
  });

  test('a low problem alone stays below 100', () {
    expect(computeScore([failed('AEG-A07', Severity.low)]).value, 99);
  });
}
