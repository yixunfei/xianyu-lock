import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_biometric_identity_policy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const policy = PasswordVaultV1BiometricIdentityPolicy();

  test('accepts only the exact authenticated binding identity', () {
    final lineage = _lineage();

    expect(
      policy.validateUnlock(
        authenticatedVaultId: lineage.vaultId,
        viewId: lineage.viewId,
        credentialGeneration: lineage.credentialGeneration,
        openedLineage: lineage,
      ),
      PasswordVaultV1BiometricIdentityDecision.accepted,
    );
  });

  test('classifies a credential generation change as stale', () {
    final lineage = _lineage(credentialGeneration: 4);

    expect(
      policy.validateUnlock(
        authenticatedVaultId: lineage.vaultId,
        viewId: lineage.viewId,
        credentialGeneration: 3,
        openedLineage: lineage,
      ),
      PasswordVaultV1BiometricIdentityDecision.staleCredential,
    );
  });

  test('rejects a cross-vault or cross-view credential', () {
    final lineage = _lineage();

    expect(
      policy.validateUnlock(
        authenticatedVaultId: 'other-vault',
        viewId: lineage.viewId,
        credentialGeneration: lineage.credentialGeneration,
        openedLineage: lineage,
      ),
      PasswordVaultV1BiometricIdentityDecision.identityMismatch,
    );
    expect(
      policy.validateUnlock(
        authenticatedVaultId: lineage.vaultId,
        viewId: 'other-view',
        credentialGeneration: lineage.credentialGeneration,
        openedLineage: lineage,
      ),
      PasswordVaultV1BiometricIdentityDecision.identityMismatch,
    );
  });

  test('reauthentication requires the same committed snapshot', () {
    final expected = _lineage();

    expect(
      policy.isSameAuthenticatedSnapshot(
        expected: expected,
        actual: _lineage(),
      ),
      isTrue,
    );
    expect(
      policy.isSameAuthenticatedSnapshot(
        expected: expected,
        actual: _lineage(commitIdHex: 'different-commit'),
      ),
      isFalse,
    );
    expect(
      policy.isSameAuthenticatedSnapshot(
        expected: expected,
        actual: _lineage(generation: expected.generation + 1),
      ),
      isFalse,
    );
  });
}

PasswordVaultV1Lineage _lineage({
  int generation = 7,
  int credentialGeneration = 3,
  String commitIdHex = 'commit',
}) => PasswordVaultV1Lineage(
  vaultId: 'vault',
  viewId: 'view',
  generation: generation,
  credentialGeneration: credentialGeneration,
  commitIdHex: commitIdHex,
  parentCommitIdHex: 'parent',
  partitionRootHex: 'root',
  partitionLength: 4,
);
