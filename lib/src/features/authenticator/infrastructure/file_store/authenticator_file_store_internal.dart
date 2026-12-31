import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:meta/meta.dart';

import 'authenticator_file_store_contracts.dart';

typedef AuthenticatorManagedRecovery = ({
  File file,
  ToolboxAuthenticatorRepositoryFileVersion version,
});

@internal
final class AuthenticatorRecoverySidecar {
  const AuthenticatorRecoverySidecar({
    required this.file,
    required this.kind,
    required this.length,
    this.version,
  });

  final File file;
  final ToolboxAuthenticatorRepositoryRecoveryCandidateKind kind;
  final int length;
  final ToolboxAuthenticatorRepositoryFileVersion? version;
}

@internal
final class AuthenticatorCanonicalSidecarPurgeSummary {
  const AuthenticatorCanonicalSidecarPurgeSummary({
    required this.deletedCount,
    required this.deletedBytes,
    required this.residualCount,
    required this.residualBytes,
  });

  final int deletedCount;
  final int deletedBytes;
  final int residualCount;
  final int residualBytes;
}

@internal
class AuthenticatorRecoveryScanBudget {
  AuthenticatorRecoveryScanBudget(this.limit);

  final int limit;
  int _used = 0;

  void reserve(int bytes) {
    if (bytes <= 0 || _used > limit - bytes) {
      throw const AuthenticatorRecoveryScanBudgetExceeded();
    }
    _used += bytes;
  }
}

@internal
class AuthenticatorRecoveryScanBudgetExceeded implements Exception {
  const AuthenticatorRecoveryScanBudgetExceeded();
}

@internal
class AuthenticatorDigestSink implements Sink<Digest> {
  Digest? _digest;

  Digest get value {
    final digest = _digest;
    if (digest == null) {
      throw StateError('Authenticator digest is not available.');
    }
    return digest;
  }

  @override
  void add(Digest data) {
    if (_digest != null) {
      throw StateError('Authenticator digest was emitted more than once.');
    }
    _digest = data;
  }

  @override
  void close() {
    if (_digest == null) {
      throw StateError('Authenticator digest was not emitted.');
    }
  }
}

@internal
class AuthenticatorAtomicWriteState {
  AuthenticatorAtomicWriteState({
    required this.target,
    required this.directoryLock,
  });

  final File target;
  final RandomAccessFile directoryLock;
  RandomAccessFile? targetLock;
  File? pending;
  File? transactionRecovery;
  bool sourceMoved = false;
  bool candidateMoved = false;
  ToolboxAuthenticatorRepositoryFileVersion? previousVersion;
}

@internal
class AuthenticatorPromotionState {
  AuthenticatorPromotionState({
    required this.target,
    required this.candidate,
    required this.directoryLock,
  });

  final File target;
  final File candidate;
  final RandomAccessFile directoryLock;
  RandomAccessFile? targetLock;
  File? displacedTarget;
  bool candidateMoved = false;
  ToolboxAuthenticatorRepositoryFileVersion? previousVersion;
}
