import 'dart:io';

import 'secure_communication_artifact_io.dart';

final class AttachmentExportVerificationFailed implements Exception {
  const AttachmentExportVerificationFailed();
}

/// Success requires both native publication and local verification. The
/// session owner renders failures from this same operation in its banner.
Future<String> exportVerifiedAttachment({
  required String? destination,
  required int? plaintextBytes,
  required Future<void> Function(String) publish,
}) async {
  if (destination == null) {
    throw SecureCommunicationArtifactSaveFailure.cancelled;
  }
  try {
    await publish(destination);
    if (await FileSystemEntity.type(destination, followLinks: false) !=
            FileSystemEntityType.file ||
        (plaintextBytes != null &&
            await File(destination).length() != plaintextBytes)) {
      throw const AttachmentExportVerificationFailed();
    }
    return destination;
  } on AttachmentExportVerificationFailed {
    rethrow;
  } on Object {
    throw SecureCommunicationArtifactSaveFailure.indeterminate;
  }
}
