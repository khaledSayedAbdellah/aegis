import 'dart:io';

import 'package:args/args.dart';

import 'arguments.dart';
import 'commands/audit.dart';
import 'commands/doctor.dart';
import 'commands/fix.dart';
import 'commands/init.dart';
import 'commands/probe.dart';
import 'commands/setup.dart';

Future<void> runCli(List<String> arguments) async {
  final parser = rootParser();
  final ArgResults root;
  try {
    root = parser.parse(arguments);
    if (_misplacedOption(root, parser) case final problem?) {
      throw FormatException(problem);
    }
  } on FormatException catch (e) {
    stderr.writeln(e.message);
    stderr.writeln('Run "aegis --help" for usage.');
    exit(2);
  }

  if (root.command?.name == 'init') {
    await initCommand(root.command!);
    return;
  }
  if (root.command?.name == 'doctor') {
    exit(await doctorCommand(root.command!));
  }
  if (root.command?.name == 'setup') {
    exit(await setupCommand(root.command!));
  }
  if (root.command?.name == 'probe') {
    exit(await probeCommand(root.command!));
  }
  if (root.command?.name == 'fix') {
    exit(await fixCommand(root.command!));
  }
  await auditCommand(root, parser);
}

/// args gives an option written before the command, or one the command does
/// not know, to the main parser. Nothing would read it there, so
/// `aegis --fail-on high run` would pass whatever it found.
String? _misplacedOption(ArgResults root, ArgParser parser) {
  final command = root.command?.name;
  if (command == null) return null;
  final known = parser.commands[command]!.options;
  for (final option in root.options) {
    if (!root.wasParsed(option)) continue;
    return known.containsKey(option)
        ? 'Write --$option after "$command": aegis $command --$option ...'
        : '"aegis $command" has no option "--$option".';
  }
  return null;
}
