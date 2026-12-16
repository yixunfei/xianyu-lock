import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_inbox_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_runtime_revocation.dart';

void main() {
  test('shipped public reception ABI rejects revoked access without creating storage', () async {
    final root = await Directory.systemTemp.createTemp('cvt-public-inbox-abi-');
    addTearDown(() => root.delete(recursive: true));
    revokeSecureCommunicationRuntime();
    const catalog = SecureCommunicationNativeInboxCatalog.publicReception();
    final failure = throwsA(
      isA<SecureCommunicationNativeException>().having(
        (e) => e.code,
        'code',
        12,
      ),
    );
    await expectLater(
      catalog.read('${root.path}/public-reception-records'),
      failure,
    );
    await expectLater(
      catalog.compareAndWrite(
        directory: '${root.path}/public-reception-records',
        expectedGeneration: 0,
        bytes: Uint8List.fromList([1]),
      ),
      failure,
    );
    expect(await root.list().toList(), isEmpty);
  }, skip: !Platform.isWindows);
}
