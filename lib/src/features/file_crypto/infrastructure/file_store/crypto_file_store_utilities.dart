import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as hash;
import 'package:meta/meta.dart';

@internal
class FileCryptoDigestSink implements Sink<hash.Digest> {
  hash.Digest? _value;

  hash.Digest get value {
    final result = _value;
    if (result == null) {
      throw StateError('File digest is not available.');
    }
    return result;
  }

  @override
  void add(hash.Digest data) {
    if (_value != null) {
      throw StateError('File digest was emitted more than once.');
    }
    _value = data;
  }

  @override
  void close() {}
}

@internal
Sink<List<int>> fileCryptoSha256Input(FileCryptoDigestSink sink) {
  return hash.sha256.startChunkedConversion(sink);
}

@internal
Future<void> fileCryptoCloseQuietly(RandomAccessFile? handle) async {
  if (handle == null) {
    return;
  }
  try {
    await handle.close();
  } on Object {
    // Preserve the primary operation failure.
  }
}

@internal
Future<void> fileCryptoDeleteLeafQuietly(File file) async {
  try {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await file.delete();
    } else if (type == FileSystemEntityType.link) {
      await Link(file.path).delete();
    }
  } on Object {
    // Cleanup remains best-effort when the filesystem is untrusted.
  }
}
