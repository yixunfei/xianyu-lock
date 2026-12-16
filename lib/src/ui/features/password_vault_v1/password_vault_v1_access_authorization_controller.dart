import '../../../services/password_vault_v1/password_vault_v1_native.dart';

typedef PasswordVaultV1AuthorizationClock = DateTime Function();

final class PasswordVaultV1AccessAuthorizationController {
  PasswordVaultV1AccessAuthorizationController({
    this.ttl = const Duration(seconds: 30),
    PasswordVaultV1AuthorizationClock? clock,
  }) : _wallClock = clock,
       _monotonic = Stopwatch()..start() {
    if (ttl <= Duration.zero) {
      throw ArgumentError.value(ttl, 'ttl');
    }
  }

  final Duration ttl;
  final PasswordVaultV1AuthorizationClock? _wallClock;
  final Stopwatch _monotonic;
  _PasswordVaultV1AuthorizedSnapshot? _authorized;
  bool _disposed = false;

  bool isAuthorized(PasswordVaultV1Lineage lineage) {
    if (_disposed) {
      return false;
    }
    final authorization = _authorized;
    if (authorization == null || !_isBeforeExpiry(authorization)) {
      _authorized = null;
      return false;
    }
    return authorization.matches(lineage);
  }

  void authorize(PasswordVaultV1Lineage lineage) {
    if (_disposed) {
      throw StateError('Password Vault authorization controller is disposed.');
    }
    _authorized = _PasswordVaultV1AuthorizedSnapshot.fromLineage(
      lineage,
      expiresAt: _wallClock?.call().add(ttl),
      expiresAfter: _monotonic.elapsed + ttl,
    );
  }

  bool _isBeforeExpiry(_PasswordVaultV1AuthorizedSnapshot authorization) {
    final wallClock = _wallClock;
    if (wallClock != null) {
      return wallClock().isBefore(authorization.expiresAt!);
    }
    return _monotonic.elapsed < authorization.expiresAfter!;
  }

  void invalidate() => _authorized = null;

  void dispose() {
    _disposed = true;
    invalidate();
  }
}

final class _PasswordVaultV1AuthorizedSnapshot {
  const _PasswordVaultV1AuthorizedSnapshot({
    required this.vaultId,
    required this.viewId,
    required this.generation,
    required this.credentialGeneration,
    required this.commitIdHex,
    required this.partitionRootHex,
    required this.partitionLength,
    required this.expiresAt,
    required this.expiresAfter,
  });

  factory _PasswordVaultV1AuthorizedSnapshot.fromLineage(
    PasswordVaultV1Lineage lineage, {
    DateTime? expiresAt,
    required Duration expiresAfter,
  }) => _PasswordVaultV1AuthorizedSnapshot(
    vaultId: lineage.vaultId,
    viewId: lineage.viewId,
    generation: lineage.generation,
    credentialGeneration: lineage.credentialGeneration,
    commitIdHex: lineage.commitIdHex,
    partitionRootHex: lineage.partitionRootHex,
    partitionLength: lineage.partitionLength,
    expiresAt: expiresAt,
    expiresAfter: expiresAfter,
  );

  final String vaultId;
  final String viewId;
  final int generation;
  final int credentialGeneration;
  final String commitIdHex;
  final String partitionRootHex;
  final int partitionLength;
  final DateTime? expiresAt;
  final Duration? expiresAfter;

  bool matches(PasswordVaultV1Lineage lineage) =>
      vaultId == lineage.vaultId &&
      viewId == lineage.viewId &&
      generation == lineage.generation &&
      credentialGeneration == lineage.credentialGeneration &&
      commitIdHex == lineage.commitIdHex &&
      partitionRootHex == lineage.partitionRootHex &&
      partitionLength == lineage.partitionLength;
}
