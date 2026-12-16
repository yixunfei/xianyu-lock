import 'dart:async';

import 'package:flutter/services.dart';

import '../../../../core/security/sensitive_bytes.dart';

/// Native exact-CAS transport for the opaque checkpoint journal produced by
/// the durable secure-communication provider.
///
/// Receipt parsing and crash-recovery decisions remain in Rust. This adapter
/// only proves which exact journal bytes are present in the platform store.
final class SecureCommunicationCheckpointStore {
  SecureCommunicationCheckpointStore({
    required String storageKeyHex,
    MethodChannel? channel,
    Duration callBudget = const Duration(seconds: 3),
  }) : _storageKeyHex = _validateStorageKey(storageKeyHex),
       _channel = channel ?? const MethodChannel(channelName),
       _callBudget = _validateBudget(callBudget);

  static const String channelName =
      'app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor';
  // Windows intentionally enforces one exact payload length for every record
  // on this channel. Rust reserves the final 24 bytes as canonical zeroes.
  static const int journalBytes = 136;
  static const int _maximumChannelBytes = 192;

  final String _storageKeyHex;
  final MethodChannel _channel;
  final Duration _callBudget;

  Future<SecureCommunicationCheckpointRead> read() async {
    final budget = _CheckpointCallBudget(_callBudget);
    return _read(budget);
  }

  Future<SecureCommunicationCheckpointWriteStatus> compareAndWrite({
    required Uint8List? expected,
    required Uint8List replacement,
  }) async {
    _requireJournal(replacement, 'replacement');
    if (expected != null) {
      _requireJournal(expected, 'expected');
    }
    final expectedCopy = expected == null ? null : Uint8List.fromList(expected);
    final replacementCall = Uint8List.fromList(replacement);
    final replacementProof = Uint8List.fromList(replacement);
    try {
      final budget = _CheckpointCallBudget(_callBudget);
      final status = await _compareAndWrite(
        budget: budget,
        expected: expectedCopy,
        replacement: replacementCall,
      );
      if (status != SecureCommunicationCheckpointWriteStatus.indeterminate) {
        return status;
      }
      return await _reconcileIndeterminateWrite(budget, replacementProof);
    } finally {
      wipeSensitiveListBestEffort(expectedCopy);
      wipeSensitiveListBestEffort(replacementCall);
      wipeSensitiveListBestEffort(replacementProof);
    }
  }

  Future<SecureCommunicationCheckpointRead> _read(
    _CheckpointCallBudget budget,
  ) async {
    Object? value;
    try {
      value = await budget.run(
        () => _channel.invokeMethod<Object?>('read', <String, Object>{
          'storageKey': _storageKeyHex,
        }),
      );
    } on MissingPluginException {
      return const SecureCommunicationCheckpointRead.unavailable();
    } on PlatformException {
      return const SecureCommunicationCheckpointRead.unavailable();
    } on TimeoutException {
      return const SecureCommunicationCheckpointRead.unavailable();
    } on Object {
      return const SecureCommunicationCheckpointRead.unavailable();
    }
    if (value == null) {
      return const SecureCommunicationCheckpointRead.missing();
    }
    if (value is! Uint8List) {
      return const SecureCommunicationCheckpointRead.corrupt();
    }
    try {
      if (value.length > _maximumChannelBytes || value.length != journalBytes) {
        return const SecureCommunicationCheckpointRead.corrupt();
      }
      return SecureCommunicationCheckpointRead.found(Uint8List.fromList(value));
    } finally {
      wipeSensitiveListBestEffort(value);
    }
  }

  Future<SecureCommunicationCheckpointWriteStatus> _compareAndWrite({
    required _CheckpointCallBudget budget,
    required Uint8List? expected,
    required Uint8List replacement,
  }) async {
    var invocationStarted = false;
    try {
      final result = await budget.run(() {
        invocationStarted = true;
        return _channel.invokeMethod<Object?>(
          'compareAndWrite',
          <String, Object?>{
            'storageKey': _storageKeyHex,
            'expectedPresent': expected != null,
            'expectedBytes': expected,
            'valueBytes': replacement,
          },
        );
      }, reserveAfter: budget.reconciliationReserve);
      return switch (result) {
        'written' => SecureCommunicationCheckpointWriteStatus.written,
        'conflict' => SecureCommunicationCheckpointWriteStatus.conflict,
        _ => SecureCommunicationCheckpointWriteStatus.indeterminate,
      };
    } on _CheckpointBudgetExhaustedBeforeStart {
      return SecureCommunicationCheckpointWriteStatus.unavailable;
    } on MissingPluginException {
      return SecureCommunicationCheckpointWriteStatus.unavailable;
    } on PlatformException {
      return invocationStarted
          ? SecureCommunicationCheckpointWriteStatus.indeterminate
          : SecureCommunicationCheckpointWriteStatus.unavailable;
    } on TimeoutException {
      return invocationStarted
          ? SecureCommunicationCheckpointWriteStatus.indeterminate
          : SecureCommunicationCheckpointWriteStatus.unavailable;
    } on Object {
      return invocationStarted
          ? SecureCommunicationCheckpointWriteStatus.indeterminate
          : SecureCommunicationCheckpointWriteStatus.unavailable;
    }
  }

  Future<SecureCommunicationCheckpointWriteStatus> _reconcileIndeterminateWrite(
    _CheckpointCallBudget budget,
    Uint8List replacement,
  ) async {
    final read = await _read(budget);
    try {
      if (read.status != SecureCommunicationCheckpointReadStatus.found) {
        return SecureCommunicationCheckpointWriteStatus.indeterminate;
      }
      return _constantTimeEquals(read.bytes, replacement)
          ? SecureCommunicationCheckpointWriteStatus.written
          : SecureCommunicationCheckpointWriteStatus.conflict;
    } finally {
      read.wipe();
    }
  }

  static void _requireJournal(Uint8List value, String name) {
    if (value.length != journalBytes) {
      throw ArgumentError.value(
        value.length,
        name,
        'Must be an opaque $journalBytes-byte checkpoint journal.',
      );
    }
  }

  static String _validateStorageKey(String value) {
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(value)) {
      throw ArgumentError.value(
        value,
        'storageKeyHex',
        'Must be a domain-separated lowercase 32-byte digest.',
      );
    }
    return value;
  }

  static Duration _validateBudget(Duration value) {
    if (value <= Duration.zero) {
      throw ArgumentError.value(value, 'callBudget');
    }
    return value;
  }

  @pragma('vm:never-inline')
  static bool _constantTimeEquals(Uint8List? left, Uint8List right) {
    if (left == null || left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index += 1) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }
}

enum SecureCommunicationCheckpointReadStatus {
  missing,
  found,
  corrupt,
  unavailable,
}

final class SecureCommunicationCheckpointRead {
  const SecureCommunicationCheckpointRead._(this.status, this.bytes);

  const SecureCommunicationCheckpointRead.missing()
    : this._(SecureCommunicationCheckpointReadStatus.missing, null);

  const SecureCommunicationCheckpointRead.corrupt()
    : this._(SecureCommunicationCheckpointReadStatus.corrupt, null);

  const SecureCommunicationCheckpointRead.unavailable()
    : this._(SecureCommunicationCheckpointReadStatus.unavailable, null);

  SecureCommunicationCheckpointRead.found(Uint8List bytes)
    : this._(
        SecureCommunicationCheckpointReadStatus.found,
        Uint8List.fromList(bytes),
      );

  final SecureCommunicationCheckpointReadStatus status;
  final Uint8List? bytes;

  void wipe() {
    wipeSensitiveListBestEffort(bytes);
  }
}

enum SecureCommunicationCheckpointWriteStatus {
  written,
  conflict,
  indeterminate,
  unavailable,
}

final class _CheckpointBudgetExhaustedBeforeStart implements Exception {}

final class _CheckpointCallBudget {
  _CheckpointCallBudget(this.limit) : _stopwatch = Stopwatch()..start();

  static const int _maximumReconciliationReserveMicros = 500000;

  final Duration limit;
  final Stopwatch _stopwatch;

  Duration get remaining => limit - _stopwatch.elapsed;

  Duration get reconciliationReserve {
    final remainingMicros = remaining.inMicroseconds;
    if (remainingMicros <= 1) {
      return Duration.zero;
    }
    final quarter = remainingMicros ~/ 4;
    return Duration(
      microseconds: quarter < _maximumReconciliationReserveMicros
          ? quarter
          : _maximumReconciliationReserveMicros,
    );
  }

  Future<T> run<T>(
    Future<T> Function() operation, {
    Duration reserveAfter = Duration.zero,
  }) {
    final allowed = remaining - reserveAfter;
    if (allowed <= Duration.zero) {
      return Future<T>.error(_CheckpointBudgetExhaustedBeforeStart());
    }
    return operation().timeout(allowed);
  }
}
