import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_store.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_extended_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_authenticator_repository_file_store.dart';

void main() {
  _registerFullSizeRoundTrips();
  test('stores and unwraps the extended v1 file envelope', () async {
    final root = await Directory.systemTemp.createTemp('cvt-auth-v1-');
    addTearDown(() => root.delete(recursive: true));
    final store = AuthenticatorExtendedV1Store(
      directoryProvider: () async => root,
    );
    final file = await store.resolveFile();
    final container = Uint8List.fromList(<int>[1, 2, 3, 4]);
    final written = await store.create(
      file: file,
      encryptedContainer: container,
    );
    expect(written.version.length, greaterThan(container.length));
    final physical = await file.readAsBytes();
    expect(
      physical.sublist(0, AuthenticatorExtendedV1Store.fileMagic.length),
      AuthenticatorExtendedV1Store.fileMagic,
    );
    final loaded = await store.read(file);
    expect(loaded.bytes, container);
  });

  test('does not open a legacy unwrapped file', () async {
    final root = await Directory.systemTemp.createTemp('cvt-auth-v1-');
    addTearDown(() => root.delete(recursive: true));
    final store = AuthenticatorExtendedV1Store(
      directoryProvider: () async => root,
    );
    final file = await store.resolveFile();
    await file.writeAsBytes(<int>[0x43, 0x56, 0x54, 0x56, 0x4c, 0x54, 0x31]);
    expect(
      () => store.read(file),
      throwsA(
        isA<ToolboxAuthenticatorRepositoryFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxAuthenticatorRepositoryFileStoreError.corrupt,
        ),
      ),
    );
  });
}

// Exercise the physical file limit and the two-copy transaction reservation.
// The store treats encrypted containers as opaque bytes.
void _registerFullSizeRoundTrips() {
  for (final extended in [false, true]) {
    test(
      'extended=$extended stores and updates a full-size encrypted container',
      () async {
        final root = await Directory.systemTemp.createTemp('cvt-auth-full-');
        addTearDown(() => root.delete(recursive: true));
        final standard = AuthenticatorV1Store(
          directoryProvider: () async => root,
        );
        final expanded = AuthenticatorExtendedV1Store(
          directoryProvider: () async => root,
        );
        final file = !extended
            ? await standard.resolveFile()
            : await expanded.resolveFile();
        final container = Uint8List(
          AuthenticatorExtendedV1Store.maximumContainerBytes,
        );
        container[0] = 31;
        container[container.length - 1] = 47;
        final written = !extended
            ? await standard.create(file: file, encryptedContainer: container)
            : await expanded.create(file: file, encryptedContainer: container);
        expect(written.version.length, container.length + (extended ? 8 : 0));
        container[0] = 53;
        if (!extended) {
          await standard.update(
            file: file,
            encryptedContainer: container,
            expectedSource: written.version,
          );
        } else {
          var previous = written;
          for (var marker = 50; marker <= 53; marker++) {
            container[0] = marker;
            previous = await expanded.update(
              file: file,
              encryptedContainer: container,
              expectedSource: previous.version,
            );
          }
          final backup = await file.parent
              .list()
              .where((entity) => entity.path.endsWith('.recovery'))
              .single;
          expect((await expanded.read(File(backup.path))).bytes[0], 52);
        }
        final loaded = !extended
            ? (await standard.read(file)).bytes
            : (await expanded.read(file)).bytes;
        expect(loaded.length, container.length);
        expect(loaded[0], 53);
        expect(loaded[loaded.length - 1], 47);
      },
    );
  }
}
