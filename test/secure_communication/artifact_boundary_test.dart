import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_runner.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'communication artifact preserves exact bytes and rejects ambiguous fields',
    () {
      final bytes = Uint8List.fromList([0, 255, 1, 254]);
      final artifact = SecureCommunicationArtifact(
        kind: 'message',
        generation: Uint8List.fromList(List.filled(16, 3)),
        senderRole: 1,
        slot: 15,
        bytes: bytes,
      );
      bytes[0] = 9;
      final decoded = SecureCommunicationArtifact.decode(artifact.encode());
      expect(decoded.bytes, [0, 255, 1, 254]);
      final altered =
          jsonDecode(utf8.decode(artifact.encode())) as Map<String, dynamic>;
      altered['senderRole'] = 1.5;
      expect(
        () => SecureCommunicationArtifact.decode(
          Uint8List.fromList(utf8.encode(jsonEncode(altered))),
        ),
        throwsFormatException,
      );
      expect(
        () => SecureCommunicationArtifact.decode(
          Uint8List(SecureCommunicationArtifact.maximumFileBytes + 1),
        ),
        throwsFormatException,
      );
    },
  );

  test('failure codes alone cannot assert rollback', () {
    for (final outcome in SecureCommunicationCommitOutcome.values) {
      final failure = SecureCommunicationDurableJobFailure(
        operation: SecureCommunicationDurableJobOperation.applicationSend,
        status: SecureCommunicationDurableJobStatus.failed,
        errorCode: 4,
        commitOutcome: outcome,
      );
      expect(
        failure.requiresRecovery,
        outcome == SecureCommunicationCommitOutcome.committed ||
            outcome == SecureCommunicationCommitOutcome.recoveryRequired,
      );
    }
    expect(
      () => SecureCommunicationCommitOutcome.fromNative(4),
      throwsArgumentError,
    );
  });
}
