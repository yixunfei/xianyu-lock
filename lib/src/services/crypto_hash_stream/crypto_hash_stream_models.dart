import 'dart:async';

enum ToolboxCryptoStreamHashAlgorithm {
  md5,
  sha1,
  sha256,
  sha384,
  sha512,
  sha3_256,
  sha3_512,
  blake2b256,
  blake2b512,
  whirlpool,
  sm3,
}

extension ToolboxCryptoStreamHashAlgorithmInfo
    on ToolboxCryptoStreamHashAlgorithm {
  String get id => switch (this) {
    ToolboxCryptoStreamHashAlgorithm.md5 => 'md5',
    ToolboxCryptoStreamHashAlgorithm.sha1 => 'sha1',
    ToolboxCryptoStreamHashAlgorithm.sha256 => 'sha256',
    ToolboxCryptoStreamHashAlgorithm.sha384 => 'sha384',
    ToolboxCryptoStreamHashAlgorithm.sha512 => 'sha512',
    ToolboxCryptoStreamHashAlgorithm.sha3_256 => 'sha3_256',
    ToolboxCryptoStreamHashAlgorithm.sha3_512 => 'sha3_512',
    ToolboxCryptoStreamHashAlgorithm.blake2b256 => 'blake2b_256',
    ToolboxCryptoStreamHashAlgorithm.blake2b512 => 'blake2b_512',
    ToolboxCryptoStreamHashAlgorithm.whirlpool => 'whirlpool',
    ToolboxCryptoStreamHashAlgorithm.sm3 => 'sm3',
  };

  String get label => switch (this) {
    ToolboxCryptoStreamHashAlgorithm.md5 => 'MD5',
    ToolboxCryptoStreamHashAlgorithm.sha1 => 'SHA-1',
    ToolboxCryptoStreamHashAlgorithm.sha256 => 'SHA-256',
    ToolboxCryptoStreamHashAlgorithm.sha384 => 'SHA-384',
    ToolboxCryptoStreamHashAlgorithm.sha512 => 'SHA-512',
    ToolboxCryptoStreamHashAlgorithm.sha3_256 => 'SHA3-256',
    ToolboxCryptoStreamHashAlgorithm.sha3_512 => 'SHA3-512',
    ToolboxCryptoStreamHashAlgorithm.blake2b256 => 'BLAKE2b-256',
    ToolboxCryptoStreamHashAlgorithm.blake2b512 => 'BLAKE2b-512',
    ToolboxCryptoStreamHashAlgorithm.whirlpool => 'Whirlpool',
    ToolboxCryptoStreamHashAlgorithm.sm3 => 'SM3',
  };
}

class ToolboxCryptoStreamHashResult {
  const ToolboxCryptoStreamHashResult({
    required this.algorithm,
    required this.hex,
    required this.base64,
    required this.bytesRead,
  });

  final ToolboxCryptoStreamHashAlgorithm algorithm;
  final String hex;
  final String base64;
  final int bytesRead;
}

enum ToolboxCryptoHashStreamErrorCode {
  empty,
  tooLarge,
  eventTooLarge,
  tooManyEvents,
  timedOut,
  cancelled,
  sourceChanged,
  sourceUnavailable,
}

class ToolboxCryptoHashStreamException implements Exception {
  const ToolboxCryptoHashStreamException(this.code);

  final ToolboxCryptoHashStreamErrorCode code;

  @override
  String toString() => 'ToolboxCryptoHashStreamException(${code.name})';
}

class ToolboxCryptoHashCancellationToken {
  bool _cancelled = false;
  final Completer<void> _cancelledCompleter = Completer<void>();

  bool get isCancelled => _cancelled;
  Future<void> get whenCancelled => _cancelledCompleter.future;

  void cancel() {
    if (_cancelled) {
      return;
    }
    _cancelled = true;
    _cancelledCompleter.complete();
  }
}
