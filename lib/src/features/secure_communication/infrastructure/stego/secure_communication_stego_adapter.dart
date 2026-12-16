import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_artifact_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transfer_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';

import '../../../../services/crypto_native/crypto_native.dart';

/// Stable failure classes for the secure-communication steganography boundary.
/// The adapter intentionally does not return backend parser text, which could
/// disclose whether a locator or a carrier-specific structure was present.
enum SecureCommunicationStegoFailure {
  invalidLocator,
  invalidCarrier,
  carrierUnavailable,
  carrierWriteFailed,
  carrierRevealFailed,
  capsuleFramingFailed,
  timedOut,
  disposed,
}

final class SecureCommunicationStegoException implements Exception {
  const SecureCommunicationStegoException(this.failure, {this.detailCode});

  final SecureCommunicationStegoFailure failure;
  final String? detailCode;

  @override
  String toString() =>
      'Secure communication steganography failed: ${failure.name}.';
}

/// A typed in-memory carrier source.  The secure-communication port still
/// accepts [Object] for composition compatibility, but this wrapper is the
/// preferred production input and makes ownership/copying explicit.
final class SecureCommunicationStegoCarrierSource {
  SecureCommunicationStegoCarrierSource(Uint8List bytes, {this.mediaKind})
    : _bytes = Uint8List.fromList(bytes) {
    if (_bytes.isEmpty ||
        _bytes.length > SteganographyLimits.maxTailCarrierBytes) {
      throw ArgumentError.value(bytes.length, 'bytes.length');
    }
  }

  final Uint8List _bytes;
  final ToolboxSteganographyMediaKind? mediaKind;

  int get length => _bytes.length;

  Uint8List copyBytes() => Uint8List.fromList(_bytes);

  void dispose() => wipeSensitiveListBestEffort(_bytes);
}

/// Transfers ownership of a prepared locator into an opaque P2P handle.
///
/// A locator key never has a byte-copy API here.  The capability retains the
/// existing native key handle and supports a short operation lease so a caller
/// cannot wipe it halfway through an asynchronous carrier operation.
final class SecureCommunicationStegoLocatorCapability {
  SecureCommunicationStegoLocatorCapability.fromPreparedLocator({
    required ToolboxSteganographyPreparedLocator locator,
    Uint8List? binding,
  }) : _locator = locator,
       _binding = Uint8List.fromList(binding ?? locator.bindingSha256) {
    if (_binding.length != 32 || _binding.every((byte) => byte == 0)) {
      throw ArgumentError.value(_binding.length, 'binding');
    }
  }

  final ToolboxSteganographyPreparedLocator _locator;
  final Uint8List _binding;
  var _disposeRequested = false;
  var _disposed = false;
  var _leases = 0;

  ToolboxSteganographyMediaKind get mediaKind {
    _ensureUsable();
    return _locator.mediaKind;
  }

  Uint8List get binding {
    _ensureUsable();
    return Uint8List.fromList(_binding);
  }

  bool get isDisposed => _disposed || _disposeRequested;

  /// Creates a fresh lightweight wrapper around the same native capability.
  /// The wrapper contains no key bytes; disposing any wrapper invalidates the
  /// shared capability, so callers should retain one owner.
  P2pStegoLocatorHandle get handle {
    _ensureUsable();
    return P2pStegoLocatorHandle(nativeHandle: this, binding: _binding);
  }

  /// Requests disposal.  Wiping is deferred until outstanding adapter calls
  /// release their leases, avoiding use-after-wipe across an `await`.
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposeRequested = true;
    if (_leases == 0) {
      _wipeNow();
    }
  }

  _SecureCommunicationStegoLocatorLease _acquire() {
    _ensureUsable();
    _leases += 1;
    return _SecureCommunicationStegoLocatorLease(this, _locator);
  }

  void _release() {
    if (_leases > 0) {
      _leases -= 1;
    }
    if (_leases == 0 && _disposeRequested) {
      _wipeNow();
    }
  }

  void _wipeNow() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      _locator.wipe();
    } finally {
      wipeSensitiveListBestEffort(_binding);
    }
  }

  void _ensureUsable() {
    if (_disposed || _disposeRequested) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.disposed,
      );
    }
  }
}

final class _SecureCommunicationStegoLocatorLease {
  _SecureCommunicationStegoLocatorLease(this._owner, this.locator);

  final SecureCommunicationStegoLocatorCapability _owner;
  final ToolboxSteganographyPreparedLocator locator;
  var _released = false;

  void release() {
    if (_released) {
      return;
    }
    _released = true;
    _owner._release();
  }
}

/// Capsule-specific block framing carried inside the existing steganography
/// block codec.  MLS authenticates the capsule itself; this wrapper adds an
/// exact length and digest so a carrier mutation is rejected before bytes are
/// handed to the MLS receive path.
abstract final class SecureCommunicationStegoCapsuleCodec {
  static const int _magicLength = 4;
  static const int _version = 1;
  static const int _flags = 0;
  static const int _digestLength = 32;
  static const int _headerLength = _magicLength + 1 + 1 + 4 + _digestLength;
  static const List<int> _magic = <int>[0x43, 0x56, 0x50, 0x31]; // CVP1
  static const SteganographyBlockCodec _blockCodec = SteganographyBlockCodec();

  static Uint8List encode(OpaqueDeliveryCapsule capsule) {
    final bytes = capsule.bytes;
    final digest = Uint8List.fromList(crypto.sha256.convert(bytes).bytes);
    final bodyLength = _headerLength + bytes.length;
    if (bodyLength <= _headerLength ||
        bodyLength > _blockCodecMaximumBodyBytes) {
      wipeSensitiveListBestEffort(bytes);
      wipeSensitiveListBestEffort(digest);
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.capsuleFramingFailed,
      );
    }
    final body = Uint8List(bodyLength);
    try {
      var offset = 0;
      body.setRange(offset, offset + _magicLength, _magic);
      offset += _magicLength;
      body[offset++] = _version;
      body[offset++] = _flags;
      body.setRange(offset, offset + 4, encodeUint32BigEndian(bytes.length));
      offset += 4;
      body.setRange(offset, offset + _digestLength, digest);
      offset += _digestLength;
      body.setRange(offset, body.length, bytes);
      return _blockCodec.encode(body);
    } on ToolboxSteganographyException {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.capsuleFramingFailed,
      );
    } on ArgumentError {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.capsuleFramingFailed,
      );
    } finally {
      wipeSensitiveListBestEffort(bytes);
      wipeSensitiveListBestEffort(digest);
      wipeSensitiveListBestEffort(body);
    }
  }

  static OpaqueDeliveryCapsule decode(Uint8List block) {
    Uint8List? body;
    try {
      body = _blockCodec.bodyBytesView(block);
      if (body.length < _headerLength ||
          !startsWithBytes(body, _magic) ||
          body[_magicLength] != _version ||
          body[_magicLength + 1] != _flags) {
        throw const FormatException();
      }
      final length = readUint32BigEndian(body, _magicLength + 2);
      final payloadOffset = _headerLength;
      if (length <= 0 ||
          length > SecureCommunicationLimits.maxCapsuleBytes ||
          payloadOffset + length != body.length) {
        throw const FormatException();
      }
      final digestOffset = _magicLength + 1 + 1 + 4;
      final expected = Uint8List.fromList(
        body.sublist(digestOffset, digestOffset + _digestLength),
      );
      final payload = Uint8List.fromList(body.sublist(payloadOffset));
      final actual = Uint8List.fromList(crypto.sha256.convert(payload).bytes);
      try {
        if (!constantTimeBytesEqual(expected, actual)) {
          throw const FormatException();
        }
        return OpaqueDeliveryCapsule(payload);
      } finally {
        wipeSensitiveListBestEffort(expected);
        wipeSensitiveListBestEffort(actual);
        wipeSensitiveListBestEffort(payload);
      }
    } on FormatException {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.capsuleFramingFailed,
      );
    } on ToolboxSteganographyException {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.capsuleFramingFailed,
      );
    } finally {
      // `body` is a view into the caller-owned block and must never be wiped.
      body = null;
    }
  }

  static int get _blockCodecMaximumBodyBytes =>
      SteganographyBlockCodec.maximumBodyBytes;
}

/// Concrete adapter that connects secure-communication capsules to the
/// existing bounded steganography carrier engines.  It deliberately remains
/// an application adapter: it does not advertise the native
/// `CAPABILITY_STEGO_CARRIER` bit or claim public-provider/real-device proof.
final class SecureCommunicationStegoAdapter implements CovertCarrierPort {
  SecureCommunicationStegoAdapter({
    ToolboxSteganographyService? steganographyService,
    this.carrierProtectionMode =
        ToolboxSteganographyCarrierProtectionMode.guarded,
    this.allowCarrierOverwrite = false,
    this.embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    this.capacityModeConfirmed = false,
    this.operationTimeout = const Duration(seconds: 30),
  }) : _steganography = steganographyService ?? ToolboxSteganographyService() {
    _validateTimeout(operationTimeout);
  }

  final ToolboxSteganographyService _steganography;
  final ToolboxSteganographyCarrierProtectionMode carrierProtectionMode;
  final bool allowCarrierOverwrite;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final bool capacityModeConfirmed;
  final Duration operationTimeout;

  /// This adapter is a reference composition boundary until carrier
  /// fingerprint, provider readback, and cross-device evidence are approved.
  SecureCapabilityState get capabilityState => SecureCapabilityState.unverified;

  /// Only public carrier probing runs off-isolate. Native keys stay local.
  Future<OpaqueDeliveryCapsule> revealWithCredential(
    Uint8List carrier,
    CryptoNativeCredentialHandle credential,
  ) async {
    final lease = credential.duplicate();
    try {
      return await _revealCredentialWorker(carrier, lease);
    } finally {
      lease.dispose();
    }
  }

  @override
  Future<Object> embed({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
  }) => _embed(
    carrierSource: carrierSource,
    locatorHandle: locatorHandle,
    capsule: capsule,
  );

  Future<Object> _embed({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
  }) async {
    final lease = _resolve(locatorHandle);
    Uint8List? source;
    Uint8List? block;
    Uint8List? output;
    try {
      source = _copyCarrier(carrierSource);
      final match = await _probe(
        source,
        mediaKind: lease.locator.mediaKind,
        operation: SteganographyCarrierOperation.embed,
      );
      block = SecureCommunicationStegoCapsuleCodec.encode(capsule);
      final result = _steganography.embedOpaqueBlock(
        mediaKind: lease.locator.mediaKind,
        codecId: match.codecId,
        carrierBytes: source,
        blockBytes: block,
        locator: lease.locator,
        sourceExtension: match.metadata.detectedFormat.value,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      );
      // The result is exclusively owned by this worker; adopt it directly.
      final written = result.bytes;
      output = written;
      // A write locator has no reveal-budget metadata. Let the steganography
      // facade perform one bounded header inspection and create a temporary
      // native-key-backed reveal view for exact post-write verification.
      Uint8List? verifiedBlock;
      final revealed = (() {
        try {
          verifiedBlock = _steganography.verifyOpaqueBlockWithLocator(
            mediaKind: lease.locator.mediaKind,
            codecId: match.codecId,
            carrierBytes: written,
            locator: lease.locator,
          );
          return SecureCommunicationStegoCapsuleCodec.decode(verifiedBlock!);
        } finally {
          wipeSensitiveListBestEffort(verifiedBlock);
        }
      })();
      final expected = capsule.bytes;
      try {
        if (!constantTimeBytesEqual(revealed.bytes, expected)) {
          throw const SecureCommunicationStegoException(
            SecureCommunicationStegoFailure.carrierWriteFailed,
          );
        }
      } finally {
        wipeSensitiveListBestEffort(expected);
        wipeSensitiveListBestEffort(revealed.bytes);
      }
      final retained = output;
      output = null;
      return retained;
    } catch (error) {
      if (error is SecureCommunicationStegoException) {
        rethrow;
      }
      throw _mapFailure(
        error,
        SecureCommunicationStegoFailure.carrierWriteFailed,
      );
    } finally {
      wipeSensitiveListBestEffort(block);
      wipeSensitiveListBestEffort(source);
      wipeSensitiveListBestEffort(output);
      lease.release();
    }
  }

  @override
  Future<OpaqueDeliveryCapsule> reveal({
    required Object carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    required int maximumAttempts,
    required Duration timeout,
  }) => _reveal(
    carrierSource: carrierSource,
    locatorHandle: locatorHandle,
    maximumAttempts: maximumAttempts,
    timeout: timeout,
  );

  Future<OpaqueDeliveryCapsule> _reveal({
    required Object carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    required int maximumAttempts,
    required Duration timeout,
  }) async {
    if (maximumAttempts <= 0 || maximumAttempts > 2) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.invalidCarrier,
      );
    }
    _validateTimeout(timeout);
    final lease = _resolve(locatorHandle);
    Uint8List? source;
    try {
      source = _copyCarrier(carrierSource);
      return await _revealBytes(
        source,
        lease,
        maximumAttempts: maximumAttempts,
        timeout: timeout,
      );
    } catch (error) {
      if (error is SecureCommunicationStegoException) {
        rethrow;
      }
      throw _mapFailure(
        error,
        SecureCommunicationStegoFailure.carrierRevealFailed,
      );
    } finally {
      wipeSensitiveListBestEffort(source);
      lease.release();
    }
  }

  Future<OpaqueDeliveryCapsule> _revealBytes(
    Uint8List source,
    _SecureCommunicationStegoLocatorLease lease, {
    required int maximumAttempts,
    required Duration timeout,
  }) async {
    if (maximumAttempts <= 0 || maximumAttempts > 2) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.invalidCarrier,
      );
    }
    _validateTimeout(timeout);
    ToolboxSteganographyLocatorReadPlan? plan;
    Uint8List? block;
    try {
      final match = await _probe(
        source,
        mediaKind: lease.locator.mediaKind,
        operation: SteganographyCarrierOperation.reveal,
        timeout: timeout,
      );
      if (lease.locator.revealDeadlineEpochMicros == null) {
        // A sending locator has no read-plan counters. The existing facade
        // creates a bounded reveal view using a duplicated native key handle.
        block = _steganography.verifyOpaqueBlockWithLocator(
          mediaKind: lease.locator.mediaKind,
          codecId: match.codecId,
          carrierBytes: source,
          locator: lease.locator,
        );
        return SecureCommunicationStegoCapsuleCodec.decode(block);
      }
      plan = _steganography.inspectRevealLocator(
        mediaKind: lease.locator.mediaKind,
        carrierBytes: source,
      );
      block = _steganography.extractOpaqueBlockWithLocator(
        mediaKind: lease.locator.mediaKind,
        codecId: match.codecId,
        carrierBytes: source,
        plan: plan,
        locator: lease.locator,
      );
      return SecureCommunicationStegoCapsuleCodec.decode(block);
    } finally {
      plan?.wipe();
      wipeSensitiveListBestEffort(block);
    }
  }

  @override
  Future<bool> verifyWrittenCarrier(Object carrierSource) async {
    return _verifyWrittenCarrier(carrierSource);
  }

  Future<bool> _verifyWrittenCarrier(Object carrierSource) async {
    Uint8List? source;
    try {
      source = _copyCarrier(carrierSource);
      final expectedKind =
          carrierSource is SecureCommunicationStegoCarrierSource
          ? carrierSource.mediaKind
          : null;
      final kinds = expectedKind == null
          ? ToolboxSteganographyMediaKind.values
          : <ToolboxSteganographyMediaKind>[expectedKind];
      for (final kind in kinds) {
        final match = await _probeOptional(
          source,
          mediaKind: kind,
          operation: SteganographyCarrierOperation.reveal,
        );
        if (match != null &&
            match.capabilities.supports(SteganographyCarrierOperation.reveal)) {
          return true;
        }
      }
      return false;
    } on Object {
      return false;
    } finally {
      wipeSensitiveListBestEffort(source);
    }
  }

  _SecureCommunicationStegoLocatorLease _resolve(P2pStegoLocatorHandle handle) {
    final value = handle.nativeHandle;
    if (value is! SecureCommunicationStegoLocatorCapability) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.invalidLocator,
      );
    }
    try {
      if (!_sameBytes(handle.binding, value.binding)) {
        throw const SecureCommunicationStegoException(
          SecureCommunicationStegoFailure.invalidLocator,
        );
      }
      return value._acquire();
    } on SecureCommunicationStegoException {
      rethrow;
    } on Object {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.invalidLocator,
      );
    }
  }

  Future<SteganographyCarrierProbeMatch> _probe(
    Uint8List source, {
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierOperation operation,
    Duration? timeout,
  }) async {
    final effectiveTimeout = timeout ?? operationTimeout;
    _validateTimeout(effectiveTimeout);
    final deadline = _deadline(effectiveTimeout);
    final routing = await _probePublicCarrier(
      carrierBytes: source,
      mediaKind: mediaKind,
      budget: SteganographyCarrierProbeBudget(
        maxBytesToInspect: _probeBytesBudget(source.length, mediaKind),
        maxStructureEntries: SteganographyLimits.maxImageStructureEntryCount,
        maxExpandedBytes: SteganographyLimits.maxTailCarrierBytes,
        deadlineEpochMicros: deadline,
      ),
    );
    if (DateTime.now().microsecondsSinceEpoch > deadline) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.timedOut,
      );
    }
    if (routing is! SteganographyCarrierRoutingMatch) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.carrierUnavailable,
      );
    }
    final match = routing.match;
    if (match.metadata.mediaKind != mediaKind ||
        !match.capabilities.supports(operation)) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.carrierUnavailable,
      );
    }
    return match;
  }

  Future<SteganographyCarrierProbeMatch?> _probeOptional(
    Uint8List source, {
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyCarrierOperation operation,
  }) async {
    final deadline = _deadline(operationTimeout);
    final routing = await _probePublicCarrier(
      carrierBytes: source,
      mediaKind: mediaKind,
      budget: SteganographyCarrierProbeBudget(
        maxBytesToInspect: _probeBytesBudget(source.length, mediaKind),
        maxStructureEntries: SteganographyLimits.maxImageStructureEntryCount,
        maxExpandedBytes: SteganographyLimits.maxTailCarrierBytes,
        deadlineEpochMicros: deadline,
      ),
    );
    if (routing is! SteganographyCarrierRoutingMatch ||
        !routing.match.capabilities.supports(operation)) {
      return null;
    }
    return routing.match;
  }

  static Uint8List _copyCarrier(Object source) {
    if (source is SecureCommunicationStegoCarrierSource) {
      return source.copyBytes();
    }
    if (source is! Uint8List ||
        source.isEmpty ||
        source.length > SteganographyLimits.maxTailCarrierBytes) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.invalidCarrier,
      );
    }
    return Uint8List.fromList(source);
  }

  static int _probeBytesBudget(
    int sourceLength,
    ToolboxSteganographyMediaKind mediaKind,
  ) {
    final maximum = mediaKind == ToolboxSteganographyMediaKind.image
        ? SteganographyLimits.maxImageCarrierBytes
        : SteganographyLimits.maxTailCarrierBytes;
    // Registry probes share a budget and may inspect up to 64 prefix bytes
    // before the matching codec scans the carrier. Keep that overhead separate
    // from the carrier size ceiling, including at the exact 512 MiB boundary.
    return sourceLength.clamp(0, maximum) + 64;
  }

  static int _deadline(Duration timeout) {
    final now = DateTime.now().microsecondsSinceEpoch;
    final micros = timeout.inMicroseconds;
    if (micros <= 0 || now > 0x7fffffffffffffff - micros) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.timedOut,
      );
    }
    return now + micros;
  }

  static void _validateTimeout(Duration timeout) {
    if (timeout <= Duration.zero || timeout > const Duration(minutes: 30)) {
      throw const SecureCommunicationStegoException(
        SecureCommunicationStegoFailure.timedOut,
      );
    }
  }

  static SecureCommunicationStegoException _mapFailure(
    Object error,
    SecureCommunicationStegoFailure fallback,
  ) {
    if (error is SecureCommunicationStegoException) {
      return error;
    }
    return SecureCommunicationStegoException(fallback);
  }

  static bool _sameBytes(List<int> left, List<int> right) {
    return constantTimeBytesEqual(left, right);
  }
}

Future<OpaqueDeliveryCapsule> _revealCredentialWorker(
  Uint8List carrier,
  CryptoNativeCredentialHandle credential,
) async {
  final service = ToolboxSteganographyService();
  ToolboxSteganographyLocatorReadPlan? plan;
  SecureCommunicationStegoLocatorCapability? capability;
  try {
    plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: carrier,
    );
    capability = SecureCommunicationStegoLocatorCapability.fromPreparedLocator(
      locator: service.deriveRevealLocator(
        plan: plan,
        credential: credential,
        hiddenLayer: false,
      ),
    );
    return await SecureCommunicationStegoAdapter(steganographyService: service)
        ._reveal(
          carrierSource: carrier,
          locatorHandle: capability.handle,
          maximumAttempts: 1,
          timeout: const Duration(seconds: 30),
        );
  } finally {
    capability?.dispose();
    plan?.wipe();
  }
}

Future<SteganographyCarrierRoutingResult> _probePublicCarrier({
  required Uint8List carrierBytes,
  required ToolboxSteganographyMediaKind mediaKind,
  required SteganographyCarrierProbeBudget budget,
}) => Isolate.run(() async {
  try {
    return await SteganographyCurrentCarrierRegistry.probe(
      carrierBytes: carrierBytes,
      mediaKind: mediaKind,
      budget: budget,
    );
  } finally {
    wipeSensitiveListBestEffort(carrierBytes);
  }
}, debugName: 'secure-communication-carrier-probe');
