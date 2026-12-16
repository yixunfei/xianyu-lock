import 'dart:typed_data';
import 'dart:async';

import '../../../core/security/sensitive_bytes.dart';
import 'password_vault_v1_mutation_coordinator.dart';

final class PasswordVaultV1CreatePreparation<TSession> {
  PasswordVaultV1CreatePreparation._({
    required this.session,
    required this._encryptedContainer,
  });

  final TSession session;
  Uint8List? _encryptedContainer;

  Uint8List get encryptedContainer {
    final value = _encryptedContainer;
    if (value == null) {
      throw StateError('Password Vault create preparation is disposed.');
    }
    return value;
  }

  void disposeEncryptedContainer() {
    final encrypted = _encryptedContainer;
    wipeSensitiveBytes(encrypted);
    _encryptedContainer = null;
  }
}

/// Enforces the sensitive-operation epoch immediately after asynchronous KDF
/// work and again immediately before the Store mutation starts.
final class PasswordVaultV1CreateOperationCoordinator {
  const PasswordVaultV1CreateOperationCoordinator();

  Future<PasswordVaultV1CreatePreparation<TSession>?> prepare<TSession>({
    required Future<TSession> Function() derive,
    required FutureOr<Uint8List> Function(TSession session) serialize,
    required bool Function() isCurrent,
    required void Function(TSession session) disposeRejected,
  }) async {
    final session = await derive();
    Uint8List? encrypted;
    var accepted = false;
    try {
      if (!isCurrent()) {
        return null;
      }
      encrypted = await serialize(session);
      if (!isCurrent()) {
        return null;
      }
      final preparation = PasswordVaultV1CreatePreparation<TSession>._(
        session: session,
        encryptedContainer: encrypted,
      );
      encrypted = null;
      accepted = true;
      return preparation;
    } finally {
      wipeSensitiveBytes(encrypted);
      if (!accepted) {
        disposeRejected(session);
      }
    }
  }

  Future<TResult> commitIfCurrent<TResult>({
    required bool Function() isCurrent,
    required Future<TResult> Function() commit,
  }) async {
    if (!isCurrent()) {
      throw const PasswordVaultV1MutationStale();
    }
    return await commit();
  }
}
