import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_transfer_staging.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'stager materializes an opaque CAS source and removes its session',
    () async {
      final root = await Directory.systemTemp.createTemp('pv1_staging_test_');
      addTearDown(() => root.delete(recursive: true));
      final stager = PlatformPasswordVaultV1ImportStager(
        temporaryDirectoryProvider: () async => root,
      );
      final bytes = Uint8List.fromList(<int>[1, 2, 3, 4, 5]);

      final staged = await stager.stage(bytes);
      final stagedPath = staged.source.path;
      expect(await staged.source.readAsBytes(), bytes);
      expect(
        staged.source.uri.pathSegments.last,
        matches(r'^[0-9a-f]{32}\.blob$'),
      );

      expect(await staged.dispose(), isTrue);
      expect(
        await FileSystemEntity.type(stagedPath, followLinks: false),
        FileSystemEntityType.notFound,
      );
      expect(staged.isDisposed, isTrue);
    },
  );
}
