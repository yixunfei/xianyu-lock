import 'durable_identity_ports.dart';
import 'identity_recovery_ports.dart';
import 'communication_operation_result.dart';

abstract interface class ProtectedIdentityRecoveryKey {
  void dispose();
}

/// Ciphertext and a native credential handle are deliberately separate. The
/// key has no Dart string/byte representation and must be disposed by its owner.
final class ProtectedIdentityRecoveryExport {
  const ProtectedIdentityRecoveryExport({
    required this.artifact,
    required this.recoveryKey,
  });

  final IdentityRecoveryArtifact artifact;
  final ProtectedIdentityRecoveryKey recoveryKey;
}

abstract interface class SecureCommunicationProtectedIdentityRecoveryGateway {
  Future<ProtectedIdentityRecoveryExport> exportProtected({
    required SecureCommunicationDurableIdentityHandle identity,
  });

  Future<SecureCommunicationDurableIdentityHandle> importProtected({
    required String directoryPath,
    required IdentityRecoveryArtifact artifact,
    required ProtectedIdentityRecoveryKey recoveryKey,
  });
}

/// Publishes a portable package only after protected display succeeds. Each
/// asynchronous boundary rechecks admission; the key is destroyed on every exit.
final class SecureCommunicationProtectedIdentityRecovery {
  const SecureCommunicationProtectedIdentityRecovery(this.gateway);

  final SecureCommunicationProtectedIdentityRecoveryGateway gateway;

  Future<void> export({
    required SecureCommunicationDurableIdentityHandle identity,
    required Future<void> Function() revalidate,
    required Future<bool> Function(ProtectedIdentityRecoveryKey key) showKey,
    required Future<void> Function(IdentityRecoveryArtifact artifact)
    saveArtifact,
  }) async {
    await revalidate();
    final result = await gateway.exportProtected(identity: identity);
    try {
      await revalidate();
      if (!await showKey(result.recoveryKey)) {
        throw CommunicationOperationIssue.cancelled;
      }
      await revalidate();
      await saveArtifact(result.artifact);
      await revalidate();
    } finally {
      result.recoveryKey.dispose();
    }
  }
}
