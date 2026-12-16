import 'dart:typed_data';

import '../../../../services/crypto_native/crypto_native.dart';

import 'package:meta/meta.dart';

import 'veracrypt_contracts.dart';

@internal
class VeraCryptHeaderUnlockWorkProduct {
  factory VeraCryptHeaderUnlockWorkProduct({
    required ToolboxVeraCryptHeaderUnlockResult result,
    CryptoNativeVeraCryptSession? nativeSession,
  }) {
    return VeraCryptHeaderUnlockWorkProduct._(result, nativeSession);
  }

  VeraCryptHeaderUnlockWorkProduct._(this.result, this._nativeSession);

  final ToolboxVeraCryptHeaderUnlockResult result;
  CryptoNativeVeraCryptSession? _nativeSession;

  bool get hasNativeSession => _nativeSession != null;

  void cryptInPlace(
    Uint8List bytes, {
    required int dataUnitStart,
    required bool encrypt,
  }) {
    final session = _nativeSession;
    if (session == null) {
      throw StateError('VeraCrypt native session is unavailable.');
    }
    session.cryptInPlace(bytes, dataUnitStart: dataUnitStart, encrypt: encrypt);
  }

  /// Transfers session ownership to a longer-lived owner exactly once.
  CryptoNativeVeraCryptSession takeNativeSession() {
    final session = _nativeSession;
    if (session == null) {
      throw StateError('VeraCrypt native session is unavailable.');
    }
    _nativeSession = null;
    return session;
  }

  void dispose() {
    final session = _nativeSession;
    _nativeSession = null;
    session?.dispose();
  }

  void zeroSensitiveBytes() => dispose();
}
