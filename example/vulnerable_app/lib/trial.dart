import 'dart:math';

// Temporary, for the pull request comment trial.
final trialUrl = Uri.parse('http://trial.example.com/login');
String trialToken() => Random().nextInt(1 << 32).toString();
