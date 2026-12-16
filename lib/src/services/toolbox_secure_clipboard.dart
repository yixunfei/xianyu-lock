import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'secure_clipboard/secure_clipboard_fallback_proof.dart';
import 'secure_clipboard/secure_clipboard_models.dart';
import 'secure_clipboard/secure_clipboard_protocol_codec.dart';
import 'secure_clipboard/secure_clipboard_resource_policy.dart';

export 'secure_clipboard/secure_clipboard_models.dart';

final class ToolboxSecureClipboardClient {
  ToolboxSecureClipboardClient({
    MethodChannel? channel,
    ToolboxClipboardOrdinaryWriter? ordinaryWriter,
    ToolboxClipboardOrdinaryReader? ordinaryReader,
    Duration methodTimeout = const Duration(seconds: 5),
    Duration clearTimeout = const Duration(seconds: 2),
    Duration cancellationBarrier = const Duration(milliseconds: 250),
  }) : _channel =
           channel ?? const MethodChannel(toolboxSecureClipboardChannelName),
       _ordinaryWriter = ordinaryWriter ?? _writeOrdinaryClipboard,
       _ordinaryReader = ordinaryReader ?? _readOrdinaryClipboard,
       _methodTimeout = methodTimeout,
       _clearTimeout = clearTimeout,
       _cancellationBarrier = cancellationBarrier {
    if (methodTimeout <= Duration.zero ||
        clearTimeout <= Duration.zero ||
        cancellationBarrier <= Duration.zero) {
      throw ArgumentError('Clipboard timeouts must be positive.');
    }
  }

  static const SecureClipboardProtocolCodec _protocol =
      SecureClipboardProtocolCodec();
  static const SecureClipboardFallbackProof _fallbackProof =
      SecureClipboardFallbackProof();

  final MethodChannel _channel;
  final ToolboxClipboardOrdinaryWriter _ordinaryWriter;
  final ToolboxClipboardOrdinaryReader _ordinaryReader;
  final Duration _methodTimeout;
  final Duration _clearTimeout;
  final Duration _cancellationBarrier;

  Timer? _clearTimer;
  int _generation = 0;
  int _writeGeneration = 0;
  ToolboxClipboardOwnership? _currentOwnership;
  SecureClipboardFallbackRecord? _fallbackRecord;
  bool _disposed = false;

  Future<ToolboxSecureClipboardCapabilities> probeCapabilities() async {
    if (_disposed) {
      return const ToolboxSecureClipboardCapabilities.ordinaryFallback();
    }
    try {
      final raw = await _channel
          .invokeMethod<Object?>('getCapabilities', const <String, Object?>{
            'protocolVersion': toolboxSecureClipboardProtocolVersion,
          })
          .timeout(_methodTimeout);
      return _protocol.parseCapabilities(raw);
    } on Object {
      // No sensitive text has crossed the platform boundary during a probe.
      return const ToolboxSecureClipboardCapabilities.ordinaryFallback();
    }
  }

  Future<ToolboxClipboardWriteResult> writeWithPlatformHints({
    required String text,
    required Duration ttl,
    required String requestId,
    required ToolboxSecureClipboardCapabilities capabilities,
  }) async {
    if (!_isValidRequestId(requestId)) {
      return const ToolboxClipboardWriteResult.knownNotWritten();
    }
    final ttlSeconds = SecureClipboardResourcePolicy.validateWrite(
      text,
      ttl,
      maximumUtf8Bytes: capabilities.maximumUtf8Bytes,
    );
    if (_disposed ||
        !capabilities.platformHintsAvailable ||
        ttlSeconds > capabilities.maximumTtlSeconds) {
      return const ToolboxClipboardWriteResult.knownNotWritten();
    }
    final writeGeneration = _beginWrite();
    return _invokeNativeWrite(
      method: 'copySensitive',
      expectedStatus: ToolboxClipboardWriteStatus.writtenWithPlatformHints,
      text: text,
      ttlSeconds: ttlSeconds,
      requestId: requestId,
      ttl: ttl,
      writeGeneration: writeGeneration,
    );
  }

  Future<ToolboxClipboardWriteResult> writeOrdinaryOwned({
    required String text,
    required Duration ttl,
    required String requestId,
    required ToolboxSecureClipboardCapabilities capabilities,
  }) async {
    if (!_isValidRequestId(requestId)) {
      return const ToolboxClipboardWriteResult.knownNotWritten();
    }
    final ttlSeconds = SecureClipboardResourcePolicy.validateWrite(
      text,
      ttl,
      maximumUtf8Bytes: capabilities.maximumUtf8Bytes,
    );
    if (_disposed || ttlSeconds > capabilities.maximumTtlSeconds) {
      return const ToolboxClipboardWriteResult.knownNotWritten();
    }
    if (capabilities.nativeOrdinaryOwnedWriteAvailable) {
      final writeGeneration = _beginWrite();
      return _invokeNativeWrite(
        method: 'copyOrdinaryOwned',
        expectedStatus: ToolboxClipboardWriteStatus.writtenOrdinary,
        text: text,
        ttlSeconds: ttlSeconds,
        requestId: requestId,
        ttl: ttl,
        writeGeneration: writeGeneration,
      );
    }

    // Explicit ordinary writes are never reachable from the sensitive path.
    final writeGeneration = _beginWrite();
    final ownershipId = createRequestId();
    final macKey = _fallbackProof.randomBytes(32);
    late final String expectedMac;
    try {
      expectedMac = _fallbackProof.clipboardMac(text, macKey);
    } on Object {
      _fallbackProof.wipeBytes(macKey);
      _invalidateWrite(writeGeneration);
      return const ToolboxClipboardWriteResult.knownNotWritten();
    }
    final fallbackRecord = SecureClipboardFallbackRecord(
      ownershipId: ownershipId,
      expectedMac: expectedMac,
      macKey: macKey,
    );
    return _invokeOrdinaryWrite(
      text: text,
      ttl: ttl,
      writeGeneration: writeGeneration,
      fallbackRecord: fallbackRecord,
    );
  }

  Future<void> clearOwned(ToolboxClipboardOwnership ownership) async {
    if (_disposed || !identical(_currentOwnership, ownership)) {
      return;
    }
    _generation += 1;
    final clearGeneration = _generation;
    _clearTimer?.cancel();
    _clearTimer = null;
    _currentOwnership = null;
    final fallbackRecord = _fallbackRecord;
    _fallbackRecord = null;
    if (ownership.native) {
      _fallbackProof.wipeRecord(fallbackRecord);
      await _requestNativeClear(ownership);
      return;
    }
    if (fallbackRecord == null || fallbackRecord.ownershipId != ownership.id) {
      _fallbackProof.wipeRecord(fallbackRecord);
      return;
    }
    try {
      final currentText = await Future<String?>.sync(_ordinaryReader)
          .timeout(_clearTimeout);
      if (currentText != null &&
          clearGeneration == _generation &&
          _fallbackProof.constantTimeEquals(
            _fallbackProof.clipboardMac(currentText, fallbackRecord.macKey),
            fallbackRecord.expectedMac,
          )) {
        await Future<void>.sync(() => _ordinaryWriter(''))
            .timeout(_clearTimeout);
      }
    } on Object {
      // If ownership cannot be proven, preserve the current clipboard.
    } finally {
      _fallbackProof.wipeRecord(fallbackRecord);
    }
  }

  Future<void> dispose({bool clearCurrentOwned = false}) async {
    if (_disposed) {
      return;
    }
    _writeGeneration += 1;
    if (clearCurrentOwned) {
      final current = _currentOwnership;
      if (current != null) {
        await clearOwned(current);
      }
    }
    _disposed = true;
    _generation += 1;
    _clearTimer?.cancel();
    _clearTimer = null;
    _currentOwnership = null;
    _fallbackProof.wipeRecord(_fallbackRecord);
    _fallbackRecord = null;
  }

  String createRequestId() => _fallbackProof.createRequestId();

  /// Reads ordinary clipboard text through the service-owned adapter.
  ///
  /// Sensitive callers must obtain their own grant before displaying or
  /// processing the returned text. Keeping the platform read here prevents
  /// feature code from bypassing the clipboard policy boundary.
  Future<String?> readOrdinary() {
    if (_disposed) {
      return Future<String?>.value(null);
    }
    return Future<String?>.sync(_ordinaryReader).timeout(_methodTimeout);
  }

  /// Retries a transient Windows clipboard lock within one user paste action.
  /// The editor must still own the action before each retry.
  Future<String?> readContentPaste({required bool Function() isCurrent}) async {
    const retryDelays = [
      Duration(milliseconds: 15),
      Duration(milliseconds: 35),
    ];
    for (var attempt = 0; !_disposed && isCurrent(); attempt++) {
      try {
        return await readOrdinary();
      } on PlatformException catch (error) {
        if (kIsWeb ||
            defaultTargetPlatform != TargetPlatform.windows ||
            error.code != 'Clipboard error' ||
            error.message != 'Unable to open clipboard' ||
            error.details != 5 ||
            attempt >= retryDelays.length) {
          rethrow;
        }
        await Future<void>.delayed(retryDelays[attempt]);
      }
    }
    return null;
  }

  Future<ToolboxClipboardWriteResult> _invokeNativeWrite({
    required String method,
    required ToolboxClipboardWriteStatus expectedStatus,
    required String text,
    required int ttlSeconds,
    required String requestId,
    required Duration ttl,
    required int writeGeneration,
  }) async {
    Object? raw;
    try {
      raw = await _channel
          .invokeMethod<Object?>(method, <String, Object?>{
            'protocolVersion': toolboxSecureClipboardProtocolVersion,
            'requestId': requestId,
            'text': text,
            'ttlSeconds': ttlSeconds,
          })
          .timeout(_methodTimeout);
    } on Object {
      // Text has crossed the MethodChannel boundary. Commit is indeterminate.
      _invalidateWrite(writeGeneration);
      return const ToolboxClipboardWriteResult.indeterminate();
    }
    final parsed = _protocol.parseWriteResult(
      raw,
      expectedStatus: expectedStatus,
    );
    final ownership = parsed.ownership;
    if (ownership == null) {
      if (!parsed.wasWritten) {
        _invalidateWrite(writeGeneration);
      }
      return parsed;
    }
    if (!_isCurrentWrite(writeGeneration)) {
      unawaited(_requestNativeClear(ownership));
      return ToolboxClipboardWriteResult.indeterminate(
        ownership: ownership,
        cleanupScheduled: true,
      );
    }
    _adoptOwnership(ownership, ttl);
    return parsed;
  }

  Future<ToolboxClipboardWriteResult> _invokeOrdinaryWrite({
    required String text,
    required Duration ttl,
    required int writeGeneration,
    required SecureClipboardFallbackRecord fallbackRecord,
  }) async {
    final completion = Completer<_OrdinaryWriteOutcome>();
    final quarantineSettled = Completer<void>();
    var timedOut = false;
    var recordTransferred = false;

    void startQuarantine({required bool wipeAfter}) {
      unawaited(
        _quarantineFallbackRecord(fallbackRecord).whenComplete(() {
          if (wipeAfter && !recordTransferred) {
            _fallbackProof.wipeRecord(fallbackRecord);
          }
          if (!quarantineSettled.isCompleted) {
            quarantineSettled.complete();
          }
        }),
      );
    }

    Future<void>.sync(() => _ordinaryWriter(text)).then(
      (_) {
        if (timedOut || !_isCurrentWrite(writeGeneration)) {
          startQuarantine(wipeAfter: true);
          if (!completion.isCompleted) {
            completion.complete(_OrdinaryWriteOutcome.superseded);
          }
          return;
        }
        final ownership = ToolboxClipboardOwnership.internal(
          id: fallbackRecord.ownershipId,
          native: false,
        );
        recordTransferred = true;
        _adoptOwnership(ownership, ttl, fallbackRecord: fallbackRecord);
        if (!completion.isCompleted) {
          completion.complete(_OrdinaryWriteOutcome.written);
        }
      },
      onError: (Object error, StackTrace stackTrace) {
        _invalidateWrite(writeGeneration);
        startQuarantine(wipeAfter: true);
        if (!completion.isCompleted) {
          completion.complete(_OrdinaryWriteOutcome.failed);
        }
      },
    );

    final outcome = await completion.future.timeout(
      _methodTimeout,
      onTimeout: () {
        timedOut = true;
        _invalidateWrite(writeGeneration);
        startQuarantine(wipeAfter: false);
        return _OrdinaryWriteOutcome.timedOut;
      },
    );
    if (outcome == _OrdinaryWriteOutcome.written) {
      return ToolboxClipboardWriteResult(
        status: ToolboxClipboardWriteStatus.writtenOrdinary,
        ownership: _currentOwnership,
        cleanupScheduled: true,
      );
    }
    await quarantineSettled.future.timeout(
      _cancellationBarrier,
      onTimeout: () {},
    );
    return const ToolboxClipboardWriteResult.indeterminate();
  }

  Future<void> _quarantineFallbackRecord(
    SecureClipboardFallbackRecord record,
  ) async {
    try {
      final currentText = await Future<String?>.sync(_ordinaryReader)
          .timeout(_clearTimeout);
      if (currentText == null ||
          !_fallbackProof.constantTimeEquals(
            _fallbackProof.clipboardMac(currentText, record.macKey),
            record.expectedMac,
          )) {
        return;
      }
      await Future<void>.sync(() => _ordinaryWriter('')).timeout(_clearTimeout);
    } on Object {
      // Preserve non-matching content; a late completion quarantines again.
    }
  }

  Future<void> _requestNativeClear(ToolboxClipboardOwnership ownership) async {
    try {
      final raw = await _channel
          .invokeMethod<Object?>('clearOwned', <String, Object?>{
            'protocolVersion': toolboxSecureClipboardProtocolVersion,
            'requestId': createRequestId(),
            'ownershipId': ownership.id,
          })
          .timeout(_clearTimeout);
      _protocol.parseClearResult(raw, expectedOwnershipId: ownership.id);
    } on Object {
      // Native expiration remains the fallback. Never clear without ownership.
    }
  }

  int _beginWrite() {
    _writeGeneration += 1;
    return _writeGeneration;
  }

  bool _isCurrentWrite(int generation) {
    return !_disposed && generation == _writeGeneration;
  }

  void _invalidateWrite(int generation) {
    if (generation == _writeGeneration) {
      _writeGeneration += 1;
    }
  }

  void _adoptOwnership(
    ToolboxClipboardOwnership ownership,
    Duration ttl, {
    SecureClipboardFallbackRecord? fallbackRecord,
  }) {
    _generation += 1;
    final generation = _generation;
    _clearTimer?.cancel();
    _fallbackProof.wipeRecord(_fallbackRecord);
    _currentOwnership = ownership;
    _fallbackRecord = fallbackRecord;
    _clearTimer = Timer(ttl, () {
      if (_disposed ||
          generation != _generation ||
          !identical(_currentOwnership, ownership)) {
        return;
      }
      unawaited(clearOwned(ownership));
    });
  }

  bool _isValidRequestId(String requestId) {
    return _protocol.isValidRequestId(requestId);
  }

  static Future<void> _writeOrdinaryClipboard(String text) {
    return Clipboard.setData(ClipboardData(text: text));
  }

  static Future<String?> _readOrdinaryClipboard() async {
    return (await Clipboard.getData('text/plain'))?.text;
  }
}

enum _OrdinaryWriteOutcome { written, superseded, failed, timedOut }

final ToolboxSecureClipboardClient toolboxSecureClipboardClient =
    ToolboxSecureClipboardClient();

@visibleForTesting
int validateClipboardTextResourceForTesting(
  String text, {
  int maximumUtf8Bytes = toolboxSecureClipboardMaximumUtf8Bytes,
}) => SecureClipboardResourcePolicy.validateText(
  text,
  maximumUtf8Bytes: maximumUtf8Bytes,
);
