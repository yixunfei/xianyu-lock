// The private seed field is nullable because ownership transfers on commit.
// Its constructor assignment must therefore remain an explicit initializer.
// ignore_for_file: prefer_initializing_formals

import 'authenticator_extended_v1_account.dart';
import 'authenticator_extended_v1_policy.dart';

/// Non-secret metadata produced by native `otpauth` parsing.
///
/// A production parser must never return the raw URI or Base32 seed in this
/// object. [seedByteLength] is an informational bound, not the seed itself.
final class AuthenticatorExtendedV1ImportMetadata {
  const AuthenticatorExtendedV1ImportMetadata({
    required this.type,
    required this.algorithm,
    required this.digits,
    required this.accountName,
    required this.seedByteLength,
    required this.unknownParameterNames,
    this.issuer,
    this.periodSeconds,
    this.counter,
  });

  final AuthenticatorExtendedV1Type type;
  final AuthenticatorExtendedV1Algorithm algorithm;
  final int digits;
  final String? issuer;
  final String accountName;
  final int? periodSeconds;
  final int? counter;
  final int seedByteLength;
  final List<String> unknownParameterNames;

  bool get hasUnknownParameters => unknownParameterNames.isNotEmpty;

  bool get hasWeakSeed =>
      seedByteLength < authenticatorExtendedV1MinimumRfcSecretBytes;

  bool get isTotp => type == AuthenticatorExtendedV1Type.totp;

  bool get isHotp => type == AuthenticatorExtendedV1Type.hotp;
}

/// A native-owned protected seed awaiting user review and repository commit.
///
/// Implementations must keep the secret behind a native handle. The domain
/// only depends on the disposal contract and never on a concrete FFI class.
abstract interface class AuthenticatorExtendedV1SeedHandle {
  bool get isDisposed;

  void dispose();
}

enum AuthenticatorExtendedV1ImportError {
  invalidInput,
  resourceLimit,
  unsupported,
  closed,
}

final class AuthenticatorExtendedV1ImportException implements Exception {
  const AuthenticatorExtendedV1ImportException(this.error);

  final AuthenticatorExtendedV1ImportError error;

  @override
  String toString() => 'Extended Authenticator v1 import failed: $error.';
}

final class AuthenticatorExtendedV1ImportArtifact {
  AuthenticatorExtendedV1ImportArtifact({
    required this.importId,
    required this.metadata,
    required AuthenticatorExtendedV1SeedHandle seed,
  }) : _seed = seed {
    if (importId.isEmpty || importId.length > 128) {
      throw ArgumentError.value(importId, 'importId');
    }
  }

  final String importId;
  final AuthenticatorExtendedV1ImportMetadata metadata;
  AuthenticatorExtendedV1SeedHandle? _seed;

  bool get isConsumed => _seed == null;

  AuthenticatorExtendedV1SeedHandle takeSeed() {
    final seed = _seed;
    if (seed == null || seed.isDisposed) {
      throw StateError('Extended Authenticator v1 import artifact is closed.');
    }
    _seed = null;
    return seed;
  }

  void dispose() {
    final seed = _seed;
    _seed = null;
    seed?.dispose();
  }
}
