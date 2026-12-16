import 'dart:io';

import 'architecture/architecture_checker.dart';

void main(List<String> arguments) {
  if (arguments.isNotEmpty) {
    stderr.writeln('Usage: dart run scripts/check_architecture.dart');
    exitCode = 64;
    return;
  }

  try {
    final report = ArchitectureChecker(Directory.current.absolute).run();
    report.writeTo(stdout: stdout, stderr: stderr);
    if (report.violations.isNotEmpty) {
      exitCode = 1;
    }
  } on Object catch (error) {
    stderr.writeln('ARCHITECTURE CONFIG ERROR: $error');
    exitCode = 2;
  }
}
