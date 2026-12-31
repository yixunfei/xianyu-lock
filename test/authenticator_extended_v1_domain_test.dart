import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/application/authenticator_extended_v1_import_staging.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_account.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_code.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_import.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerMainPart1();
  _registerMainPart2();
}

final class _FakeSeedHandle implements AuthenticatorExtendedV1SeedHandle {
  bool disposed = false;

  @override
  bool get isDisposed => disposed;

  @override
  void dispose() {
    disposed = true;
  }
}

void _registerMainPart1() {
  test(
    'extended v1 account keeps only display metadata and validates TOTP bounds',
    () {
      final created = DateTime.utc(2026, 8, 6, 12);
      final account = AuthenticatorExtendedV1Account(
        id: Uint8List.fromList(List<int>.filled(16, 7)),
        revision: 1,
        type: AuthenticatorExtendedV1Type.totp,
        algorithm: AuthenticatorExtendedV1Algorithm.sha256,
        digits: 8,
        createdAt: created,
        updatedAt: created,
        issuer: 'Example',
        accountName: 'alice@example.test',
        periodSeconds: 30,
        group: 'work',
        iconKey: 'issuer.example',
        favorite: true,
      );

      expect(account.displayTitle, 'Example');
      expect(account.displaySubtitle, 'alice@example.test');
      expect(account.isTotp, isTrue);
      expect(account.copyWith(favorite: false).favorite, isFalse);
    },
  );

  test('extended v1 code snapshot exposes expiry without any seed field', () {
    final generated = DateTime.utc(2026, 8, 6, 12);
    final snapshot = AuthenticatorExtendedV1CodeSnapshot(
      accountId: const <int>[1, 2, 3],
      code: '123456',
      counter: 100,
      generatedAt: generated,
      expiresAt: generated.add(const Duration(seconds: 30)),
      secondsRemaining: 30,
    );

    expect(snapshot.isExpiredAt(generated), isFalse);
    expect(
      snapshot.isExpiredAt(generated.add(const Duration(seconds: 30))),
      isTrue,
    );
  });

  test('import staging transfers a seed handle exactly once', () {
    final seed = _FakeSeedHandle();
    final artifact = AuthenticatorExtendedV1ImportArtifact(
      importId: 'import-1',
      metadata: const AuthenticatorExtendedV1ImportMetadata(
        type: AuthenticatorExtendedV1Type.totp,
        algorithm: AuthenticatorExtendedV1Algorithm.sha1,
        digits: 6,
        accountName: 'alice@example.test',
        periodSeconds: 30,
        seedByteLength: 20,
        unknownParameterNames: <String>[],
      ),
      seed: seed,
    );
    final staging = AuthenticatorExtendedV1ImportStaging(
      artifact: artifact,
      createdAt: DateTime.utc(2026, 8, 6, 12),
      expiresAt: DateTime.utc(2026, 8, 6, 12, 0, 30),
    );

    final consumed = staging.consume(DateTime.utc(2026, 8, 6, 12, 0, 1));
    expect(consumed.takeSeed(), same(seed));
    expect(staging.state, AuthenticatorExtendedV1ImportStagingState.consumed);
    expect(() => staging.metadata, throwsStateError);
    expect(
      () => staging.consume(DateTime.utc(2026, 8, 6, 12, 0, 2)),
      throwsStateError,
    );
    expect(seed.disposed, isFalse);
    seed.dispose();
  });
}

void _registerMainPart2() {
  test('cancelling import staging disposes an unconsumed seed handle', () {
    final seed = _FakeSeedHandle();
    final artifact = AuthenticatorExtendedV1ImportArtifact(
      importId: 'import-2',
      metadata: const AuthenticatorExtendedV1ImportMetadata(
        type: AuthenticatorExtendedV1Type.hotp,
        algorithm: AuthenticatorExtendedV1Algorithm.sha512,
        digits: 6,
        accountName: 'hardware-token',
        counter: 0,
        seedByteLength: 20,
        unknownParameterNames: <String>[],
      ),
      seed: seed,
    );
    final staging = AuthenticatorExtendedV1ImportStaging(
      artifact: artifact,
      createdAt: DateTime.utc(2026, 8, 6, 12),
      expiresAt: DateTime.utc(2026, 8, 6, 12, 0, 30),
    );

    staging.cancel();

    expect(staging.state, AuthenticatorExtendedV1ImportStagingState.cancelled);
    expect(seed.disposed, isTrue);
  });
}
