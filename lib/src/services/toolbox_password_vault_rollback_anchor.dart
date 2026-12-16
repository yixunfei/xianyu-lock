import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../core/encoding/bounded_hex.dart';
import '../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:flutter/services.dart';

/// The relationship between an authenticated vault file and the last
/// device-local high-water mark recorded for the same authenticated view.
///
/// This signal is intentionally not an authenticity result for the vault
/// itself. Callers must authenticate the complete vault before constructing a
/// candidate identity.
enum ToolboxPasswordVaultRollbackVerdict {
  missing,
  current,
  credentialForward,
  directForward,
  rollback,
  fork,
  gap,
  unavailable,
}

/// Isolates authenticated-lineage records that share the same native secure
/// store transport. Each feature receives a distinct record magic and
/// domain-separated storage key while retaining the same CAS semantics.
enum ToolboxRollbackAnchorNamespace { passwordVault, authenticator }

/// Authenticated identity committed by the Password Vault file transaction.
final class ToolboxPasswordVaultRollbackAnchorIdentity {
  ToolboxPasswordVaultRollbackAnchorIdentity({
    required int formatVersion,
    required String vaultId,
    required String viewId,
    required int generation,
    required int credentialGeneration,
    required int length,
    required String commitIdHex,
    String? parentCommitIdHex,
    required String partitionRootHex,
  }) : formatVersion = _supportedFormatVersion(formatVersion),
       vaultId = _canonicalId(vaultId, 'vaultId'),
       viewId = _canonicalId(viewId, 'viewId'),
       generation = _boundedPositiveInt(generation, 'generation'),
       credentialGeneration = _boundedPositiveInt(
         credentialGeneration,
         'credentialGeneration',
       ),
       length = _boundedLength(length),
       commitIdHex = _canonicalDigest(commitIdHex, 'commitIdHex'),
       parentCommitIdHex = parentCommitIdHex == null
           ? null
           : _canonicalDigest(parentCommitIdHex, 'parentCommitIdHex'),
       partitionRootHex = _canonicalDigest(
         partitionRootHex,
         'partitionRootHex',
       );

  static const int idBytes = 16;
  static const int supportedFormatVersion = 1;
  static const int minContainerBytes = 72;
  static const int maxContainerBytes = 16 * 1024 * 1024;
  static const int maxCounter = 0x1fffffffffffff;

  final int formatVersion;
  final String vaultId;
  final String viewId;
  final int generation;
  final int credentialGeneration;
  final int length;
  final String commitIdHex;
  final String? parentCommitIdHex;
  final String partitionRootHex;

  static int _supportedFormatVersion(int value) {
    if (value != supportedFormatVersion) {
      throw ArgumentError.value(
        value,
        'formatVersion',
        'Only rollback-anchor format $supportedFormatVersion is supported.',
      );
    }
    return value;
  }

  static String _canonicalId(String value, String name) {
    if (!RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(value)) {
      throw ArgumentError.value(value, name, 'Must be a canonical 16-byte ID.');
    }
    late final Uint8List decoded;
    try {
      decoded = base64Url.decode('$value==');
    } on FormatException {
      throw ArgumentError.value(value, name, 'Must be a canonical 16-byte ID.');
    }
    final canonical = base64UrlEncode(decoded).replaceAll('=', '');
    if (decoded.length != idBytes || canonical != value) {
      throw ArgumentError.value(value, name, 'Must be a canonical 16-byte ID.');
    }
    return value;
  }

  static int _boundedPositiveInt(int value, String name) {
    if (value < 1 || value > maxCounter) {
      throw ArgumentError.value(
        value,
        name,
        'Must be in the authenticated vault v1 revision range.',
      );
    }
    return value;
  }

  static int _boundedLength(int value) {
    if (value < minContainerBytes || value > maxContainerBytes) {
      throw ArgumentError.value(
        value,
        'length',
        'Authenticated partition length must be between '
            '$minContainerBytes and $maxContainerBytes bytes.',
      );
    }
    return value;
  }

  static String _canonicalDigest(String value, String name) {
    try {
      boundedHexDecodedLength(
        value,
        maximumDecodedBytes: 32,
        exactDecodedBytes: 32,
        letterCase: BoundedHexCase.lowercase,
      );
    } on BoundedHexException {
      throw ArgumentError.value(
        value,
        name,
        'Must be a canonical lowercase SHA-256 digest.',
      );
    }
    return value;
  }
}

final class ToolboxPasswordVaultRollbackAnchorResult {
  const ToolboxPasswordVaultRollbackAnchorResult._({
    required this.verdict,
    required this.trustedAnchor,
    required this.anchorAdvanced,
    this.synchronizationPending = false,
  });

  final ToolboxPasswordVaultRollbackVerdict verdict;
  final ToolboxPasswordVaultRollbackAnchorIdentity? trustedAnchor;

  /// Whether this operation durably asked the platform store to replace the
  /// prior high-water mark. A `false` value does not weaken [verdict].
  final bool anchorAdvanced;

  /// A platform CAS started, but neither its response nor a FIFO-ordered read
  /// proved the final store state inside the total operation budget.
  final bool synchronizationPending;
}

/// Device-local rollback signal backed by an OS-protected, non-migrating
/// platform store.
///
/// Android uses a Keystore AES-GCM key and a no-backup-domain ciphertext file.
/// iOS uses a Keychain item with `WhenUnlockedThisDeviceOnly` accessibility.
/// Windows uses CurrentUser DPAPI and a non-roaming LocalAppData two-slot
/// store. Other platforms deliberately return
/// [ToolboxPasswordVaultRollbackVerdict.unavailable].
///
/// This mechanism is not a monotonic counter and does not claim to resist a
/// controlled kernel/root process, runtime hooks, same-user malware, or an
/// environment capable of rolling the secure store and vault file back
/// together.
final class ToolboxPasswordVaultRollbackAnchorService {
  ToolboxPasswordVaultRollbackAnchorService({
    MethodChannel? channel,
    Duration? platformCallBudgetForTesting,
    ToolboxRollbackAnchorNamespace namespace =
        ToolboxRollbackAnchorNamespace.passwordVault,
  }) : _channel = channel ?? const MethodChannel(channelName),
       _namespace = _RollbackAnchorNamespaceConfig.forNamespace(namespace),
       _platformCallBudget = _positiveBudget(
         platformCallBudgetForTesting ?? _defaultPlatformCallBudget,
       );

  static const String channelName =
      'app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor';
  static const int _recordBytes = 136;
  static const int _maxChannelBytes = 192;
  static const int _maxCasAttempts = 4;
  static const Duration _defaultPlatformCallBudget = Duration(seconds: 3);
  final MethodChannel _channel;
  final _RollbackAnchorNamespaceConfig _namespace;
  final Duration _platformCallBudget;

  /// Strict direct-parent comparison used after both identities have passed
  /// canonical validation. A multi-generation jump is never auto-trusted.
  static ToolboxPasswordVaultRollbackVerdict classify({
    required ToolboxPasswordVaultRollbackAnchorIdentity candidate,
    required ToolboxPasswordVaultRollbackAnchorIdentity trustedAnchor,
  }) {
    if (candidate.vaultId != trustedAnchor.vaultId ||
        candidate.viewId != trustedAnchor.viewId ||
        candidate.formatVersion != trustedAnchor.formatVersion) {
      return ToolboxPasswordVaultRollbackVerdict.fork;
    }
    if (candidate.generation < trustedAnchor.generation) {
      return candidate.credentialGeneration <=
              trustedAnchor.credentialGeneration
          ? ToolboxPasswordVaultRollbackVerdict.rollback
          : ToolboxPasswordVaultRollbackVerdict.fork;
    }
    if (candidate.generation == trustedAnchor.generation) {
      if (candidate.credentialGeneration ==
              trustedAnchor.credentialGeneration &&
          candidate.length == trustedAnchor.length &&
          candidate.commitIdHex == trustedAnchor.commitIdHex &&
          candidate.partitionRootHex == trustedAnchor.partitionRootHex) {
        return ToolboxPasswordVaultRollbackVerdict.current;
      }
      final credentialOnlyForward =
          candidate.credentialGeneration ==
              trustedAnchor.credentialGeneration + 1 &&
          candidate.length == trustedAnchor.length &&
          candidate.parentCommitIdHex == trustedAnchor.commitIdHex &&
          candidate.commitIdHex != trustedAnchor.commitIdHex &&
          candidate.partitionRootHex != trustedAnchor.partitionRootHex;
      return credentialOnlyForward
          ? ToolboxPasswordVaultRollbackVerdict.credentialForward
          : ToolboxPasswordVaultRollbackVerdict.fork;
    }

    final generationDelta = candidate.generation - trustedAnchor.generation;
    final credentialDelta =
        candidate.credentialGeneration - trustedAnchor.credentialGeneration;
    if (credentialDelta < 0 || credentialDelta > generationDelta) {
      return ToolboxPasswordVaultRollbackVerdict.fork;
    }
    if (generationDelta > 1) {
      return ToolboxPasswordVaultRollbackVerdict.gap;
    }
    if (credentialDelta > 1 ||
        candidate.parentCommitIdHex == null ||
        candidate.parentCommitIdHex != trustedAnchor.commitIdHex) {
      return ToolboxPasswordVaultRollbackVerdict.fork;
    }
    return ToolboxPasswordVaultRollbackVerdict.directForward;
  }

  Future<ToolboxPasswordVaultRollbackAnchorResult> check(
    ToolboxPasswordVaultRollbackAnchorIdentity candidate,
  ) async {
    final budget = _PlatformCallBudget(_platformCallBudget);
    final read = await _read(budget, candidate);
    try {
      if (!read.available) {
        return const ToolboxPasswordVaultRollbackAnchorResult._(
          verdict: ToolboxPasswordVaultRollbackVerdict.unavailable,
          trustedAnchor: null,
          anchorAdvanced: false,
        );
      }
      final trusted = read.identity;
      return ToolboxPasswordVaultRollbackAnchorResult._(
        verdict: trusted == null
            ? ToolboxPasswordVaultRollbackVerdict.missing
            : classify(candidate: candidate, trustedAnchor: trusted),
        trustedAnchor: trusted,
        anchorAdvanced: false,
      );
    } finally {
      read.wipe();
    }
  }

  /// Records [candidate] only when it is missing, a proven credential-only
  /// successor, or a proven direct data child.
  ///
  /// The platform compare-and-write operation prevents a concurrent caller
  /// from replacing a newly advanced anchor using a stale read. Rollback and
  /// fork/gap candidates are never written.
  Future<ToolboxPasswordVaultRollbackAnchorResult> checkAndAdvance(
    ToolboxPasswordVaultRollbackAnchorIdentity candidate,
  ) async {
    return _writeCandidate(
      candidate,
      allowUntrustedVerdicts: false,
      userAuthorized: false,
    );
  }

  /// Explicitly re-anchors the device-local high-water mark to an already
  /// authenticated vault candidate after the caller has accepted the risk.
  ///
  /// Unlike [checkAndAdvance], this path may replace fork/gap/rollback
  /// candidates. Callers must authenticate the vault file first and obtain an
  /// explicit user authorization for the untrusted replacement.
  Future<ToolboxPasswordVaultRollbackAnchorResult> forceReplaceAuthenticated(
    ToolboxPasswordVaultRollbackAnchorIdentity candidate, {
    required bool userAuthorized,
  }) async {
    if (!userAuthorized) {
      return const ToolboxPasswordVaultRollbackAnchorResult._(
        verdict: ToolboxPasswordVaultRollbackVerdict.unavailable,
        trustedAnchor: null,
        anchorAdvanced: false,
      );
    }
    return _writeCandidate(
      candidate,
      allowUntrustedVerdicts: true,
      userAuthorized: true,
    );
  }

  Future<ToolboxPasswordVaultRollbackAnchorResult> _writeCandidate(
    ToolboxPasswordVaultRollbackAnchorIdentity candidate, {
    required bool allowUntrustedVerdicts,
    required bool userAuthorized,
  }) async {
    final budget = _PlatformCallBudget(_platformCallBudget);
    var synchronizationPending = false;
    for (var attempt = 0; attempt < _maxCasAttempts; attempt += 1) {
      final read = await _read(budget, candidate);
      try {
        if (!read.available) {
          return const ToolboxPasswordVaultRollbackAnchorResult._(
            verdict: ToolboxPasswordVaultRollbackVerdict.unavailable,
            trustedAnchor: null,
            anchorAdvanced: false,
          );
        }
        final trusted = read.identity;
        final verdict = trusted == null
            ? ToolboxPasswordVaultRollbackVerdict.missing
            : classify(candidate: candidate, trustedAnchor: trusted);
        if (!_isCandidateWritePermitted(
          verdict,
          allowUntrustedVerdicts: allowUntrustedVerdicts,
          userAuthorized: userAuthorized,
        )) {
          return ToolboxPasswordVaultRollbackAnchorResult._(
            verdict: verdict,
            trustedAnchor: trusted,
            anchorAdvanced: false,
          );
        }
        if (verdict == ToolboxPasswordVaultRollbackVerdict.current &&
            !allowUntrustedVerdicts) {
          return ToolboxPasswordVaultRollbackAnchorResult._(
            verdict: verdict,
            trustedAnchor: trusted,
            anchorAdvanced: false,
          );
        }

        final candidateBytes = _encode(candidate);
        try {
          final writeResult = await _compareAndWrite(
            budget: budget,
            storageKey: _storageKey(candidate),
            expected: read.rawBytes,
            value: candidateBytes,
          );
          var settledWriteResult = writeResult;
          if (writeResult == _PlatformWriteResult.indeterminate) {
            synchronizationPending = true;
            settledWriteResult = await _reconcileIndeterminateWrite(
              budget: budget,
              candidate: candidate,
              candidateBytes: candidateBytes,
            );
          }
          if (settledWriteResult == _PlatformWriteResult.written) {
            return ToolboxPasswordVaultRollbackAnchorResult._(
              verdict: verdict,
              trustedAnchor: trusted,
              anchorAdvanced: true,
            );
          }
          if (settledWriteResult == _PlatformWriteResult.indeterminate) {
            return const ToolboxPasswordVaultRollbackAnchorResult._(
              verdict: ToolboxPasswordVaultRollbackVerdict.unavailable,
              trustedAnchor: null,
              anchorAdvanced: false,
              synchronizationPending: true,
            );
          }
          if (settledWriteResult == _PlatformWriteResult.unavailable) {
            return const ToolboxPasswordVaultRollbackAnchorResult._(
              verdict: ToolboxPasswordVaultRollbackVerdict.unavailable,
              trustedAnchor: null,
              anchorAdvanced: false,
            );
          }
          synchronizationPending = false;
        } finally {
          wipeSensitiveListBestEffort(candidateBytes);
        }
      } finally {
        read.wipe();
      }
    }
    return ToolboxPasswordVaultRollbackAnchorResult._(
      verdict: ToolboxPasswordVaultRollbackVerdict.unavailable,
      trustedAnchor: null,
      anchorAdvanced: false,
      synchronizationPending: synchronizationPending,
    );
  }

  static bool _isCandidateWritePermitted(
    ToolboxPasswordVaultRollbackVerdict verdict, {
    required bool allowUntrustedVerdicts,
    required bool userAuthorized,
  }) {
    final trustedForward =
        verdict == ToolboxPasswordVaultRollbackVerdict.missing ||
        verdict == ToolboxPasswordVaultRollbackVerdict.credentialForward ||
        verdict == ToolboxPasswordVaultRollbackVerdict.directForward ||
        verdict == ToolboxPasswordVaultRollbackVerdict.current;
    final authorizedReplacement =
        allowUntrustedVerdicts &&
        userAuthorized &&
        (verdict == ToolboxPasswordVaultRollbackVerdict.rollback ||
            verdict == ToolboxPasswordVaultRollbackVerdict.fork ||
            verdict == ToolboxPasswordVaultRollbackVerdict.gap);
    return trustedForward || authorizedReplacement;
  }

  Future<_PlatformRead> _read(
    _PlatformCallBudget budget,
    ToolboxPasswordVaultRollbackAnchorIdentity candidate,
  ) async {
    try {
      final value = await budget.run(
        () => _channel.invokeMethod<Object?>('read', <String, Object>{
          'storageKey': _storageKey(candidate),
        }),
      );
      if (value == null) {
        return const _PlatformRead.missing();
      }
      if (value is! Uint8List ||
          value.length > _maxChannelBytes ||
          value.length != _recordBytes) {
        return const _PlatformRead.unavailable();
      }
      final raw = Uint8List.fromList(value);
      try {
        return _PlatformRead.found(raw, _decode(raw));
      } on Object {
        wipeSensitiveListBestEffort(raw);
        return const _PlatformRead.unavailable();
      }
    } on MissingPluginException {
      return const _PlatformRead.unavailable();
    } on PlatformException {
      return const _PlatformRead.unavailable();
    } on Object {
      return const _PlatformRead.unavailable();
    }
  }

  Future<_PlatformWriteResult> _compareAndWrite({
    required _PlatformCallBudget budget,
    required String storageKey,
    required Uint8List? expected,
    required Uint8List value,
  }) async {
    if (value.length > _maxChannelBytes ||
        (expected != null && expected.length > _maxChannelBytes)) {
      return _PlatformWriteResult.unavailable;
    }
    var invocationStarted = false;
    try {
      final result = await budget.run(() {
        invocationStarted = true;
        return _channel.invokeMethod<Object?>(
          'compareAndWrite',
          <String, Object?>{
            'storageKey': storageKey,
            'expectedPresent': expected != null,
            'expectedBytes': expected,
            'valueBytes': value,
          },
        );
      }, reserveAfter: budget.reconciliationReserve);
      return switch (result) {
        'written' => _PlatformWriteResult.written,
        'conflict' => _PlatformWriteResult.conflict,
        _ => _PlatformWriteResult.indeterminate,
      };
    } on _PlatformBudgetExhaustedBeforeStart {
      return _PlatformWriteResult.unavailable;
    } on MissingPluginException {
      return _PlatformWriteResult.unavailable;
    } on TimeoutException {
      return invocationStarted
          ? _PlatformWriteResult.indeterminate
          : _PlatformWriteResult.unavailable;
    } on Object {
      return invocationStarted
          ? _PlatformWriteResult.indeterminate
          : _PlatformWriteResult.unavailable;
    }
  }

  Future<_PlatformWriteResult> _reconcileIndeterminateWrite({
    required _PlatformCallBudget budget,
    required ToolboxPasswordVaultRollbackAnchorIdentity candidate,
    required Uint8List candidateBytes,
  }) async {
    // Flutter MethodChannels preserve FIFO order, and every native anchor store
    // serializes this channel. A completed read therefore observes a settled
    // timed-out CAS or a later concurrent state, never the pre-settlement gap.
    final read = await _read(budget, candidate);
    try {
      if (!read.available) {
        return _PlatformWriteResult.indeterminate;
      }
      return _constantTimeBytesEqual(read.rawBytes, candidateBytes)
          ? _PlatformWriteResult.written
          : _PlatformWriteResult.conflict;
    } finally {
      read.wipe();
    }
  }

  String _storageKey(ToolboxPasswordVaultRollbackAnchorIdentity identity) {
    final digest = crypto.sha256.convert(<int>[
      ...ascii.encode(_namespace.storageDomain),
      0,
      ...ascii.encode(identity.vaultId),
      0,
      ...ascii.encode(identity.viewId),
    ]);
    return digest.toString();
  }

  Uint8List _encode(ToolboxPasswordVaultRollbackAnchorIdentity identity) {
    final result = Uint8List(_recordBytes);
    final data = ByteData.sublistView(result);
    result.setRange(0, _namespace.magic.length, _namespace.magic);
    data.setUint64(8, identity.formatVersion, Endian.big);
    result.setRange(16, 32, base64Url.decode('${identity.vaultId}=='));
    result.setRange(32, 48, base64Url.decode('${identity.viewId}=='));
    data.setUint64(48, identity.generation, Endian.big);
    data.setUint64(56, identity.credentialGeneration, Endian.big);
    data.setUint64(64, identity.length, Endian.big);
    result.setRange(72, 104, _decodeHex(identity.commitIdHex));
    result.setRange(104, 136, _decodeHex(identity.partitionRootHex));
    return result;
  }

  ToolboxPasswordVaultRollbackAnchorIdentity _decode(Uint8List bytes) {
    if (bytes.length != _recordBytes) {
      throw const FormatException('Invalid rollback-anchor length.');
    }
    var difference = 0;
    for (var index = 0; index < _namespace.magic.length; index += 1) {
      difference |= bytes[index] ^ _namespace.magic[index];
    }
    if (difference != 0) {
      throw const FormatException('Invalid rollback-anchor magic.');
    }
    final data = ByteData.sublistView(bytes);
    return ToolboxPasswordVaultRollbackAnchorIdentity(
      formatVersion: data.getUint64(8, Endian.big),
      vaultId: base64UrlEncode(bytes.sublist(16, 32)).replaceAll('=', ''),
      viewId: base64UrlEncode(bytes.sublist(32, 48)).replaceAll('=', ''),
      generation: data.getUint64(48, Endian.big),
      credentialGeneration: data.getUint64(56, Endian.big),
      length: data.getUint64(64, Endian.big),
      commitIdHex: _hex(bytes.sublist(72, 104)),
      partitionRootHex: _hex(bytes.sublist(104, 136)),
    );
  }

  static Uint8List _decodeHex(String value) => decodeBoundedHex(
    value,
    maximumDecodedBytes: 32,
    exactDecodedBytes: 32,
    letterCase: BoundedHexCase.lowercase,
  );

  static String _hex(List<int> bytes) => encodeLowerHex(bytes);

  @pragma('vm:never-inline')
  static bool _constantTimeBytesEqual(Uint8List? left, Uint8List right) {
    if (left == null || left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  static Duration _positiveBudget(Duration value) {
    if (value <= Duration.zero) {
      throw ArgumentError.value(value, 'platformCallBudgetForTesting');
    }
    return value;
  }
}

final class _RollbackAnchorNamespaceConfig {
  _RollbackAnchorNamespaceConfig({
    required this.storageDomain,
    required String recordMagic,
  }) : magic = Uint8List.fromList(ascii.encode(recordMagic)) {
    if (magic.length != 8) {
      throw ArgumentError.value(recordMagic, 'recordMagic');
    }
  }

  factory _RollbackAnchorNamespaceConfig.forNamespace(
    ToolboxRollbackAnchorNamespace namespace,
  ) => switch (namespace) {
    ToolboxRollbackAnchorNamespace.passwordVault =>
      _RollbackAnchorNamespaceConfig(
        storageDomain: 'CVT/Vault/rollback-anchor/view-slot/v1',
        recordMagic: 'CVTAR001',
      ),
    ToolboxRollbackAnchorNamespace.authenticator =>
      _RollbackAnchorNamespaceConfig(
        storageDomain: 'CVT/Authenticator/v1/rollback-anchor/view-slot/v1',
        recordMagic: 'CVTAA001',
      ),
  };

  final String storageDomain;
  final Uint8List magic;
}

final class _PlatformBudgetExhaustedBeforeStart implements Exception {}

final class _PlatformCallBudget {
  _PlatformCallBudget(this.limit) : _stopwatch = Stopwatch()..start();

  static const int _maximumReconciliationReserveMicros = 500000;

  final Duration limit;
  final Stopwatch _stopwatch;

  Duration get remaining => limit - _stopwatch.elapsed;

  Duration get reconciliationReserve {
    final remainingMicros = remaining.inMicroseconds;
    if (remainingMicros <= 1) {
      return Duration.zero;
    }
    return Duration(
      microseconds: math.min(
        _maximumReconciliationReserveMicros,
        remainingMicros ~/ 4,
      ),
    );
  }

  Future<T> run<T>(
    Future<T> Function() operation, {
    Duration reserveAfter = Duration.zero,
  }) {
    final allowed = remaining - reserveAfter;
    if (allowed <= Duration.zero) {
      return Future<T>.error(_PlatformBudgetExhaustedBeforeStart());
    }
    return operation().timeout(allowed);
  }
}

enum _PlatformWriteResult { written, conflict, indeterminate, unavailable }

final class _PlatformRead {
  const _PlatformRead._({
    required this.available,
    required this.rawBytes,
    required this.identity,
  });

  const _PlatformRead.missing()
    : this._(available: true, rawBytes: null, identity: null);

  const _PlatformRead.unavailable()
    : this._(available: false, rawBytes: null, identity: null);

  _PlatformRead.found(this.rawBytes, this.identity) : available = true;

  final bool available;
  final Uint8List? rawBytes;
  final ToolboxPasswordVaultRollbackAnchorIdentity? identity;

  void wipe() {
    wipeSensitiveListBestEffort(rawBytes);
  }
}
