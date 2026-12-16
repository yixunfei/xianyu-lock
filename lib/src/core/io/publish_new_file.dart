import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

@Native<Int32 Function(Pointer<Uint8>, IntPtr, Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_publish_file_no_replace',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external int _publish(
  Pointer<Uint8> source,
  int length,
  Pointer<Uint8> target,
  int targetLength,
);

File publishNewFile(File pending, File target) => using((arena) {
  final from = utf8.encode(pending.absolute.path);
  final to = utf8.encode(target.absolute.path);
  final source = arena<Uint8>(from.length)
    ..asTypedList(from.length).setAll(0, from);
  final destination = arena<Uint8>(to.length)
    ..asTypedList(to.length).setAll(0, to);
  final status = _publish(source, from.length, destination, to.length);
  // NativeError::Conflict precedes publication. On Darwin it can also mean
  // that the pending path changed, so confirm the destination before retrying.
  if (status == 13 &&
      FileSystemEntity.typeSync(target.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
    throw PathExistsException(target.path, const OSError('Destination exists'));
  }
  if (status != 0) {
    throw FileSystemException(
      'Could not publish the new file',
      target.path,
      OSError('Native file transaction', status),
    );
  }
  return target;
});
