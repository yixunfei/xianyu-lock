import 'dart:async';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../core/crypto/crypto_input_validation.dart';
import '../../../core/crypto/crypto_types.dart';
import '../../../core/security/opaque_crypto_key.dart';

typedef ToolboxCryptoStreamWriter = Future<void> Function(Uint8List bytes);

/// Controls how much information the encrypted container reveals about the
/// original file length.
enum ToolboxCryptoFilePaddingPolicy {
  /// Adds a mandatory random tail inside the last 256 KiB AEAD record.
  compact,

  /// Pads the complete container to the next 1, 2, 4, ... MiB size class.
  sizeClass,

  /// Pads the complete container to the next power-of-two byte length.
  powerOfTwo,

  /// Pads the complete container to an exact caller-supplied byte length.
  fixedTarget,
}

extension ToolboxCryptoFilePaddingPolicyInfo on ToolboxCryptoFilePaddingPolicy {
  String get id => switch (this) {
    ToolboxCryptoFilePaddingPolicy.compact => 'compact',
    ToolboxCryptoFilePaddingPolicy.sizeClass => 'size-class',
    ToolboxCryptoFilePaddingPolicy.powerOfTwo => 'power-of-two',
    ToolboxCryptoFilePaddingPolicy.fixedTarget => 'fixed-target',
  };
}

enum ToolboxCryptoResourceError { operationTimeBudgetExceeded }

class ToolboxCryptoResourceException extends ToolboxCryptoException {
  const ToolboxCryptoResourceException(this.code)
    : super('Crypto operation exceeded its safe time budget.');

  final ToolboxCryptoResourceError code;
}

/// Monotonic, cooperative wall-clock budget shared by a complete file
/// transaction and its chunked crypto stream.
///
/// Cancelable input-stream boundaries are also given a bounded wait. A
/// synchronous primitive such as scrypt, or an in-flight Dart/OS file
/// operation, cannot be safely preempted; checkpoints around those operations
/// prevent later chunk work or promotion without abandoning a live mutation.
class ToolboxCryptoOperationBudget {
  ToolboxCryptoOperationBudget._({
    required this.maximumElapsed,
    required this.maximumAsyncWait,
    required this._elapsed,
  });

  factory ToolboxCryptoOperationBudget.forDeclaredBytes(int declaredBytes) {
    final stopwatch = Stopwatch()..start();
    return ToolboxCryptoOperationBudget._(
      maximumElapsed: maximumElapsedForDeclaredBytes(declaredBytes),
      maximumAsyncWait: defaultMaximumAsyncWait,
      elapsed: () => stopwatch.elapsed,
    );
  }

  @visibleForTesting
  factory ToolboxCryptoOperationBudget.forTesting({
    required Duration maximumElapsed,
    required Duration maximumAsyncWait,
    Duration Function()? elapsed,
  }) {
    final stopwatch = Stopwatch()..start();
    return ToolboxCryptoOperationBudget._(
      maximumElapsed: maximumElapsed,
      maximumAsyncWait: maximumAsyncWait,
      elapsed: elapsed ?? () => stopwatch.elapsed,
    ).._validateConfiguration();
  }

  static const Duration defaultMaximumAsyncWait = Duration(seconds: 30);
  static const Duration maximumSupportedElapsed = Duration(minutes: 15);
  static const Duration cleanupWait = Duration(seconds: 2);
  static const int _budgetStepBytes = 64 * 1024 * 1024;

  final Duration maximumElapsed;
  final Duration maximumAsyncWait;
  final Duration Function() _elapsed;
  Duration _lastElapsed = Duration.zero;

  static Duration maximumElapsedForDeclaredBytes(int declaredBytes) {
    if (declaredBytes <= 0 ||
        declaredBytes > CryptoInputValidation.maxEnvelopeBytes) {
      throw const ToolboxCryptoException(
        'Crypto operation size is outside the allowed range.',
      );
    }
    final steps = (declaredBytes + _budgetStepBytes - 1) ~/ _budgetStepBytes;
    final minutes = math.min(15, 5 + steps);
    return Duration(minutes: minutes);
  }

  void checkpoint() {
    _validateConfiguration();
    final current = _elapsed();
    if (current.isNegative || current < _lastElapsed) {
      throw const ToolboxCryptoResourceException(
        ToolboxCryptoResourceError.operationTimeBudgetExceeded,
      );
    }
    _lastElapsed = current;
    if (current >= maximumElapsed) {
      throw const ToolboxCryptoResourceException(
        ToolboxCryptoResourceError.operationTimeBudgetExceeded,
      );
    }
  }

  /// Waits for an operation whose owner can subsequently cancel it.
  ///
  /// [Future.timeout] does not cancel [operation]. Callers must therefore use
  /// this only for stream waits that are actively canceled from `finally`.
  Future<T> waitForCancelable<T>(Future<T> Function() operation) async {
    final waitLimit = _nextWaitLimit();
    final result = await operation().timeout(
      waitLimit,
      onTimeout: () => throw const ToolboxCryptoResourceException(
        ToolboxCryptoResourceError.operationTimeBudgetExceeded,
      ),
    );
    checkpoint();
    return result;
  }

  /// Starts a non-cancelable operation only while budget remains, then waits
  /// for it to settle without a Dart timeout.
  ///
  /// Deliberately does not checkpoint after completion: a caller acquiring a
  /// handle or committing a rename must first take ownership of that result.
  /// The caller must checkpoint before beginning the next security-sensitive
  /// step. This avoids late file mutations after an apparent timeout.
  Future<T> complete<T>(Future<T> Function() operation) {
    checkpoint();
    return operation();
  }

  /// Bounds best-effort cancellation itself. The canceled stream must never
  /// own a target-file mutation; its underlying cleanup may finish later.
  Future<void> waitForCancellation(Future<void> Function() operation) {
    return operation().timeout(
      cleanupWait,
      onTimeout: () => throw const ToolboxCryptoResourceException(
        ToolboxCryptoResourceError.operationTimeBudgetExceeded,
      ),
    );
  }

  Duration _nextWaitLimit() {
    checkpoint();
    final remaining = maximumElapsed - _lastElapsed;
    return remaining < maximumAsyncWait ? remaining : maximumAsyncWait;
  }

  void _validateConfiguration() {
    if (maximumElapsed <= Duration.zero ||
        maximumElapsed > maximumSupportedElapsed ||
        maximumAsyncWait <= Duration.zero ||
        maximumAsyncWait > maximumElapsed) {
      throw const ToolboxCryptoException(
        'Crypto operation time budget is invalid.',
      );
    }
  }
}

class ToolboxCryptoFileStreamResult {
  const ToolboxCryptoFileStreamResult({
    required this.inputBytes,
    required this.outputBytes,
    required this.outputSha256,
    required this.algorithm,
    required this.strength,
    required this.chunkCount,
    required this.paddingPolicy,
    required this.coverChunkCount,
    required this.maximumChunkBufferBytes,
    required this.keyProtection,
    required this.workspaceProtection,
    this.fileName,
    this.mediaType,
  });

  final int inputBytes;
  final int outputBytes;
  final String outputSha256;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final int chunkCount;
  final ToolboxCryptoFilePaddingPolicy paddingPolicy;
  final int coverChunkCount;

  /// Upper bound for one controlled stream-event or plaintext/ciphertext
  /// buffer retained by this service. The scrypt implementation has a
  /// separate, strength-dependent memory cost and is intentionally not
  /// included here.
  final int maximumChunkBufferBytes;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
  final String? fileName;
  final String? mediaType;
}

class ToolboxCryptoFileKdfCost {
  const ToolboxCryptoFileKdfCost({
    required this.profileId,
    required this.strength,
    required this.estimatedMemoryBytes,
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
  });

  final int profileId;
  final ToolboxCryptoStrength strength;
  final int estimatedMemoryBytes;
  final int memoryKib;
  final int iterations;
  final int parallelism;
  bool get requiresExplicitResourceConfirmation =>
      strength != ToolboxCryptoStrength.standard;
}
