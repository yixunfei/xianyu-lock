// Stable entry point for the abstract, secret-free P0.5 commit model.

import 'veracrypt_commit_model/verifier.dart';

void main() {
  final report = verifyCommitModel();
  // A command-line verifier intentionally writes its single report to stdout.
  // ignore: avoid_print
  print(report.describe());
}
