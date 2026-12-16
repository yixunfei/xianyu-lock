import 'dart:convert';
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

import '../crypto_native/crypto_native.dart';

final class SecureClipboardFallbackProof {
  const SecureClipboardFallbackProof();

  String createRequestId() {
    final bytes = randomBytes(18);
    try {
      return base64Url.encode(bytes).replaceAll('=', '');
    } finally {
      wipeBytes(bytes);
    }
  }

  String clipboardMac(String text, List<int> key) {
    final encoded = Uint8List.fromList(utf8.encode(text));
    final ownedKey = Uint8List.fromList(key);
    Uint8List? tag;
    try {
      tag = CryptoNative.hmac(
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        key: ownedKey,
        input: encoded,
      );
      return _hex(tag);
    } finally {
      _wipeIntList(encoded);
      _wipeIntList(ownedKey);
      _wipeIntList(tag);
    }
  }

  bool constantTimeEquals(String left, String right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left.codeUnitAt(index) ^ right.codeUnitAt(index);
    }
    return difference == 0;
  }

  Uint8List randomBytes(int length) {
    return CryptoNative.randomBytes(length);
  }

  void wipeBytes(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }

  void wipeRecord(SecureClipboardFallbackRecord? record) {
    wipeBytes(record?.macKey);
  }

  void _wipeIntList(List<int>? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }

  String _hex(Uint8List bytes) {
    return bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
  }
}

final class SecureClipboardFallbackRecord {
  const SecureClipboardFallbackRecord({
    required this.ownershipId,
    required this.expectedMac,
    required this.macKey,
  });

  final String ownershipId;
  final String expectedMac;
  final Uint8List macKey;
}
