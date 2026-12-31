import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/application/authenticator_extended_v1_import_staging_coordinator.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/application/authenticator_extended_v1_import_staging.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/application/authenticator_extended_v1_import_use_case.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/application/authenticator_extended_v1_ports.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_account.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_code.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_import.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'second import and lifecycle invalidation dispose the previous handle',
    () {
      final first = _artifact('first');
      final second = _artifact('second');
      final coordinator = AuthenticatorExtendedV1ImportStagingCoordinator();
      coordinator.begin(
        artifact: first.artifact,
        createdAt: _now,
        expiresAt: _now.add(const Duration(minutes: 1)),
        scannerRouteId: 'route-a',
        workspaceId: 'workspace-a',
        operationEpoch: 3,
      );
      coordinator.begin(
        artifact: second.artifact,
        createdAt: _now,
        expiresAt: _now.add(const Duration(minutes: 1)),
        scannerRouteId: 'route-b',
        workspaceId: 'workspace-a',
        operationEpoch: 3,
      );

      expect(first.seed.disposed, isTrue);
      coordinator.onLifecycleChanged(
        AuthenticatorExtendedV1ImportLifecycle.paused,
      );
      expect(second.seed.disposed, isTrue);
      expect(coordinator.active, isNull);
    },
  );

  test('commit probes duplicates before consuming and closes on persistence failure', () async {
    final artifact = _artifact('commit');
    final staging = AuthenticatorExtendedV1ImportStaging(
      artifact: artifact.artifact,
      createdAt: _now,
      expiresAt: _now.add(const Duration(minutes: 1)),
      scannerRouteId: 'route',
      workspaceId: 'workspace',
      operationEpoch: 4,
    );
    staging.setReview(
      const AuthenticatorExtendedV1ImportReview(accepted: true),
    );
    final workspace = _FakeWorkspace();
    final useCase = AuthenticatorExtendedV1ImportUseCase(
      workspace: workspace,
      duplicateProbe: (_) async => false,
      persist: () async => throw StateError('disk failure'),
    );

    await expectLater(
      useCase.commit(
        staging: staging,
        nowUtc: _now,
        workspaceId: 'workspace',
        operationEpoch: 4,
        scannerRouteId: 'route',
      ),
      throwsStateError,
    );
    expect(workspace.closed, isTrue);
    expect(staging.state, AuthenticatorExtendedV1ImportStagingState.consumed);
    expect(artifact.seed.disposed, isTrue);
  });
}

final _now = DateTime.utc(2026, 8, 6, 12);

_ArtifactWithSeed _artifact(String id) {
  final seed = _FakeSeed();
  return _ArtifactWithSeed(
    AuthenticatorExtendedV1ImportArtifact(
      importId: id,
      metadata: const AuthenticatorExtendedV1ImportMetadata(
        type: AuthenticatorExtendedV1Type.totp,
        algorithm: AuthenticatorExtendedV1Algorithm.sha1,
        digits: 6,
        accountName: 'alice',
        periodSeconds: 30,
        seedByteLength: 20,
        unknownParameterNames: <String>[],
      ),
      seed: seed,
    ),
    seed,
  );
}

final class _ArtifactWithSeed {
  _ArtifactWithSeed(this.artifact, this.seed);

  final AuthenticatorExtendedV1ImportArtifact artifact;
  final _FakeSeed seed;
}

final class _FakeSeed implements AuthenticatorExtendedV1SeedHandle {
  bool disposed = false;

  @override
  bool get isDisposed => disposed;

  @override
  void dispose() => disposed = true;
}

final class _FakeWorkspace implements AuthenticatorExtendedV1WorkspacePort {
  bool closed = false;

  @override
  bool get isClosed => closed;

  @override
  AuthenticatorExtendedV1TrustState get trust =>
      AuthenticatorExtendedV1TrustState.trusted;

  @override
  List<AuthenticatorExtendedV1Account> get accounts =>
      const <AuthenticatorExtendedV1Account>[];

  @override
  Future<AuthenticatorExtendedV1Account> importAccount({
    required AuthenticatorExtendedV1ImportArtifact artifact,
    required String group,
    required String iconKey,
    required bool favorite,
  }) async {
    artifact.takeSeed().dispose();
    return AuthenticatorExtendedV1Account(
      id: Uint8List.fromList(List<int>.filled(16, 1)),
      revision: 1,
      type: AuthenticatorExtendedV1Type.totp,
      algorithm: AuthenticatorExtendedV1Algorithm.sha1,
      digits: 6,
      createdAt: _now,
      updatedAt: _now,
      issuer: null,
      accountName: 'alice',
      periodSeconds: 30,
    );
  }

  @override
  Future<void> updateAccount({
    required AuthenticatorExtendedV1Account account,
    String? group,
    String? iconKey,
    bool? favorite,
  }) async {}

  @override
  Future<void> removeAccount(AuthenticatorExtendedV1Account account) async {}

  @override
  Future<List<AuthenticatorExtendedV1CodeSnapshot>> refreshTotpCodes({
    required DateTime nowUtc,
    required Set<String> accountIds,
  }) async => const <AuthenticatorExtendedV1CodeSnapshot>[];

  @override
  Future<AuthenticatorExtendedV1CodeSnapshot> consumeHotp({
    required AuthenticatorExtendedV1Account account,
    required DateTime nowUtc,
  }) => throw UnimplementedError();

  @override
  Future<void> close() async => closed = true;
}
