import '../../../services/password_vault_v1/password_vault_v1_native.dart';

enum PasswordVaultV1BiometricIdentityDecision {
  accepted,
  staleCredential,
  identityMismatch,
}

final class PasswordVaultV1BiometricIdentityPolicy {
  const PasswordVaultV1BiometricIdentityPolicy();

  PasswordVaultV1BiometricIdentityDecision validateUnlock({
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
    required PasswordVaultV1Lineage openedLineage,
  }) {
    if (authenticatedVaultId != openedLineage.vaultId ||
        viewId != openedLineage.viewId) {
      return PasswordVaultV1BiometricIdentityDecision.identityMismatch;
    }
    if (credentialGeneration != openedLineage.credentialGeneration) {
      return PasswordVaultV1BiometricIdentityDecision.staleCredential;
    }
    return PasswordVaultV1BiometricIdentityDecision.accepted;
  }

  bool isSameAuthenticatedSnapshot({
    required PasswordVaultV1Lineage expected,
    required PasswordVaultV1Lineage actual,
  }) =>
      expected.vaultId == actual.vaultId &&
      expected.viewId == actual.viewId &&
      expected.generation == actual.generation &&
      expected.credentialGeneration == actual.credentialGeneration &&
      expected.commitIdHex == actual.commitIdHex &&
      expected.partitionRootHex == actual.partitionRootHex &&
      expected.partitionLength == actual.partitionLength;
}
