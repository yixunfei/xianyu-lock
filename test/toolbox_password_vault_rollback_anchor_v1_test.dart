import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_rollback_anchor.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Password Vault v1 rollback lineage', () {
    test('accepts a direct child whose variable container length changed', () {
      final trusted = _identity(generation: 4, length: 800, commit: '11');
      final candidate = _identity(
        generation: 5,
        length: 1200,
        commit: '22',
        parent: '11',
      );

      expect(
        ToolboxPasswordVaultRollbackAnchorService.classify(
          candidate: candidate,
          trustedAnchor: trusted,
        ),
        ToolboxPasswordVaultRollbackVerdict.directForward,
      );
    });

    test('accepts a same-generation credential successor', () {
      final trusted = _identity(generation: 4, length: 800, commit: '11');
      final candidate = _identity(
        generation: 4,
        credentialGeneration: 2,
        length: 800,
        commit: '22',
        parent: '11',
        root: '33',
      );

      expect(
        ToolboxPasswordVaultRollbackAnchorService.classify(
          candidate: candidate,
          trustedAnchor: trusted,
        ),
        ToolboxPasswordVaultRollbackVerdict.credentialForward,
      );
    });

    test('rejects a same-commit identity with a different length', () {
      final trusted = _identity(generation: 4, length: 800, commit: '11');
      final candidate = _identity(generation: 4, length: 801, commit: '11');

      expect(
        ToolboxPasswordVaultRollbackAnchorService.classify(
          candidate: candidate,
          trustedAnchor: trusted,
        ),
        ToolboxPasswordVaultRollbackVerdict.fork,
      );
    });
  });
}

ToolboxPasswordVaultRollbackAnchorIdentity _identity({
  required int generation,
  int credentialGeneration = 1,
  required int length,
  required String commit,
  String? parent,
  String root = '44',
}) {
  return ToolboxPasswordVaultRollbackAnchorIdentity(
    formatVersion: 1,
    vaultId: 'AQEBAQEBAQEBAQEBAQEBAQ',
    viewId: 'AgICAgICAgICAgICAgICAg',
    generation: generation,
    credentialGeneration: credentialGeneration,
    length: length,
    commitIdHex: commit * 32,
    parentCommitIdHex: parent == null ? null : parent * 32,
    partitionRootHex: root * 32,
  );
}
