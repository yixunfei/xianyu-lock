import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_identity_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_identity_recovery.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'publishes ciphertext after native key display and destroys the handle',
    () async {
      final gateway = _Gateway();
      final order = <String>[];
      await SecureCommunicationProtectedIdentityRecovery(gateway).export(
        identity: _Identity(),
        revalidate: () async => order.add('admit'),
        showKey: (key) async {
          expect(identical(key, gateway.key), isTrue);
          expect(gateway.key.disposed, isFalse);
          order.add('protected-display');
          return true;
        },
        saveArtifact: (artifact) async {
          expect(artifact.bytes, [1, 2, 3]);
          order.add('save-ciphertext');
        },
      );
      expect(order, [
        'admit',
        'admit',
        'protected-display',
        'admit',
        'save-ciphertext',
        'admit',
      ]);
      expect(gateway.key.disposed, isTrue);
    },
  );

  test('revocation after generation destroys the key without display or publication', () async {
    final gateway = _Gateway();
    var admission = 0;
    await expectLater(
      SecureCommunicationProtectedIdentityRecovery(gateway).export(
        identity: _Identity(),
        revalidate: () async {
          if (++admission == 2) throw StateError('revoked');
        },
        showKey: (_) async => fail('must not reveal after revocation'),
        saveArtifact: (_) async => fail('must not publish after revocation'),
      ),
      throwsStateError,
    );
    expect(gateway.key.disposed, isTrue);
  });

  test('a cancelled native reveal cannot publish a recovery package', () async {
    final gateway = _Gateway();
    await expectLater(
      SecureCommunicationProtectedIdentityRecovery(gateway).export(
        identity: _Identity(),
        revalidate: () async {},
        showKey: (_) async => false,
        saveArtifact: (_) async =>
            fail('cancelled key display must not publish'),
      ),
      throwsA(CommunicationOperationIssue.cancelled),
    );
    expect(gateway.key.disposed, isTrue);
  });

  test('save failure still releases the native recovery key', () async {
    final gateway = _Gateway();
    await expectLater(
      SecureCommunicationProtectedIdentityRecovery(gateway).export(
        identity: _Identity(),
        revalidate: () async {},
        showKey: (_) async => true,
        saveArtifact: (_) async => throw StateError('save failed'),
      ),
      throwsStateError,
    );
    expect(gateway.key.disposed, isTrue);
  });
}

final class _Gateway
    implements SecureCommunicationProtectedIdentityRecoveryGateway {
  final key = _Credential();

  @override
  Future<ProtectedIdentityRecoveryExport> exportProtected({
    required SecureCommunicationDurableIdentityHandle identity,
  }) async => ProtectedIdentityRecoveryExport(
    artifact: IdentityRecoveryArtifact(Uint8List.fromList([1, 2, 3])),
    recoveryKey: key,
  );

  @override
  Future<SecureCommunicationDurableIdentityHandle> importProtected({
    required String directoryPath,
    required IdentityRecoveryArtifact artifact,
    required ProtectedIdentityRecoveryKey recoveryKey,
  }) => throw UnimplementedError();
}

final class _Credential implements ProtectedIdentityRecoveryKey {
  bool disposed = false;
  @override
  void dispose() => disposed = true;
}

final class _Identity implements SecureCommunicationDurableIdentityHandle {
  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() => 23);
  @override
  SecureCommunicationDurableIdentityFacts get facts =>
      throw UnimplementedError();
  @override
  Uint8List exportCertificate() => throw UnimplementedError();
  @override
  Uint8List exportRootPublicKey() => throw UnimplementedError();
  @override
  void dispose() {}
}
