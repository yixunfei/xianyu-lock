import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_send_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_runtime_revocation.dart';

void main() {
  test(
    'shipped send catalog ABI rejects revoked reads and writes without IO',
    () async {
      final root = await Directory.systemTemp.createTemp('cvt-catalog-abi-');
      addTearDown(() => root.delete(recursive: true));
      final directory = '${root.path}/send-records';
      revokeSecureCommunicationRuntime();
      const catalog = SecureCommunicationNativeSendCatalog();
      final unavailable = throwsA(
        isA<SecureCommunicationNativeException>().having(
          (error) => error.code,
          'native code',
          12,
        ),
      );
      await expectLater(catalog.read(directory), unavailable);
      await expectLater(
        catalog.compareAndWrite(
          directory: directory,
          expectedGeneration: 0,
          bytes: Uint8List.fromList([1]),
        ),
        unavailable,
      );
      expect(await root.list().toList(), isEmpty);
    },
    skip: !Platform.isWindows,
  );
}
