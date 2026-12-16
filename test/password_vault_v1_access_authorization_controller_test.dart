import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_access_authorization_controller.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('authorization expires after thirty seconds', () {
    var now = DateTime.utc(2026, 8, 13);
    final controller = PasswordVaultV1AccessAuthorizationController(
      clock: () => now,
    );
    final lineage = _lineage();

    controller.authorize(lineage);
    expect(controller.isAuthorized(lineage), isTrue);
    now = now.add(const Duration(seconds: 29));
    expect(controller.isAuthorized(lineage), isTrue);
    now = now.add(const Duration(seconds: 1));
    expect(controller.isAuthorized(lineage), isFalse);
  });

  test('authorization is bound to the exact committed snapshot', () {
    final controller = PasswordVaultV1AccessAuthorizationController();
    controller.authorize(_lineage());

    expect(controller.isAuthorized(_lineage()), isTrue);
    expect(controller.isAuthorized(_lineage(viewId: 'other')), isFalse);
    controller.authorize(_lineage());
    expect(controller.isAuthorized(_lineage(generation: 8)), isFalse);
    controller.authorize(_lineage());
    expect(controller.isAuthorized(_lineage(commitIdHex: 'changed')), isFalse);
  });

  test('explicit invalidation immediately revokes authorization', () {
    final controller = PasswordVaultV1AccessAuthorizationController();
    final lineage = _lineage();
    controller.authorize(lineage);
    controller.invalidate();
    expect(controller.isAuthorized(lineage), isFalse);
  });
}

PasswordVaultV1Lineage _lineage({
  String viewId = 'view',
  int generation = 7,
  String commitIdHex = 'commit',
}) => PasswordVaultV1Lineage(
  vaultId: 'vault',
  viewId: viewId,
  generation: generation,
  credentialGeneration: 3,
  commitIdHex: commitIdHex,
  parentCommitIdHex: 'parent',
  partitionRootHex: 'root',
  partitionLength: 4,
);
