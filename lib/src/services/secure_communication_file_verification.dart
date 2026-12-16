import 'dart:io';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:flutter/foundation.dart';

import '../features/secure_communication/application/communication_artifact_receiver.dart';
import 'secure_communication_recorded_file_save.dart';

/// Uses the actual destination, with bounded reads. An inaccessible provider
/// URL is not evidence of a successful save and never falls back to a cache.
Future<bool> verifyCommunicationSavedPath(
  String path,
  Uint8List expected,
  bool Function() isCurrent,
) async {
  if (!isCurrent() ||
      !File(path).isAbsolute ||
      Uri.tryParse(path)?.scheme == 'content') {
    return false;
  }
  final actual = await readCommunicationArtifactStream(
    File(path).openRead(),
    isCurrent: isCurrent,
  );
  try {
    return isCurrent() &&
        actual.length == expected.length &&
        listEquals(
          communicationFileDigest(actual),
          communicationFileDigest(expected),
        );
  } finally {
    wipeSensitiveListBestEffort(actual);
  }
}
