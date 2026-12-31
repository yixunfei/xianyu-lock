// Public named parameters intentionally map to private implementation fields.
// ignore_for_file: prefer_initializing_formals

import 'dart:typed_data';
import 'dart:math' as math;

import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_framing.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';

abstract final class SecureBleLimits {
  static const maxFrameBytes = 512;
  static const maxPayload =
      maxFrameBytes -
      SecureTransportFrameLimits.headerBytes -
      SecureTransportFrameLimits.trailerBytes;
  static const Duration discoveryWindow = Duration(seconds: 120);
  static const Duration connectTimeout = Duration(seconds: 30);
  static const Duration idleTimeout = Duration(seconds: 15);
  static const Duration maximumTask = Duration(minutes: 30);
}

enum SecureBleSessionState {
  idle,
  sending,
  receiving,
  complete,
  failed,
  cancelled,
}

/// Bounded BLE byte-stream state machine. BLE itself is intentionally kept
/// behind a platform adapter; this class only validates and reassembles exact
/// transport frames.
final class SecureBleFragmentSession {
  SecureBleFragmentSession.sender({
    required int streamId,
    required int capsuleLength,
    required int fragmentCount,
  }) : _streamId = streamId,
       _capsuleLength = capsuleLength,
       _fragmentCount = fragmentCount,
       _state = SecureBleSessionState.sending,
       _reassembler = null {
    if (streamId <= 0 ||
        capsuleLength <= 0 ||
        capsuleLength > SecureCommunicationLimits.maxCapsuleBytes ||
        fragmentCount <= 0 ||
        fragmentCount > SecureTransportFrameLimits.maxFragments) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidParameter,
      );
    }
  }

  SecureBleFragmentSession.receiver(SecureCapsuleFragment first)
    : _streamId = first.streamId,
      _capsuleLength = first.capsuleLength,
      _fragmentCount = first.fragmentCount,
      _state = SecureBleSessionState.receiving,
      _reassembler = SecureCapsuleReassembler(
        streamId: first.streamId,
        capsuleLength: first.capsuleLength,
        fragmentCount: first.fragmentCount,
      ) {
    if (first.encode().length > SecureBleLimits.maxFrameBytes ||
        first.capsuleLength >
            first.fragmentCount * SecureBleLimits.maxPayload) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    _reassembler!.push(first);
    if (_reassembler.isComplete) _state = SecureBleSessionState.complete;
  }

  final int _streamId;
  final int _capsuleLength;
  final int _fragmentCount;
  SecureBleSessionState _state;
  final SecureCapsuleReassembler? _reassembler;

  SecureBleSessionState get state => _state;
  int get streamId => _streamId;
  int get capsuleLength => _capsuleLength;
  int get fragmentCount => _fragmentCount;

  List<Uint8List> encodeCapsule(
    Uint8List capsule, {
    int maximumPayload = SecureBleLimits.maxPayload,
  }) {
    if (maximumPayload > SecureBleLimits.maxPayload) {
      throw ArgumentError.value(maximumPayload);
    }
    if (_state != SecureBleSessionState.sending ||
        capsule.length != _capsuleLength) {
      throw StateError('BLE sender is not ready for this capsule.');
    }
    final fragments = SecureCapsuleFragmenter.fragment(
      streamId: _streamId,
      capsule: capsule,
      maximumPayload: maximumPayload,
    );
    if (fragments.length != _fragmentCount) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.conflict,
      );
    }
    return List<Uint8List>.unmodifiable(
      fragments.map((fragment) => fragment.encode()),
    );
  }

  SecureFragmentDisposition acceptEncodedFrame(Uint8List encoded) {
    if (encoded.length > SecureBleLimits.maxFrameBytes) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    final reassembler = _reassembler;
    if ((_state != SecureBleSessionState.receiving &&
            _state != SecureBleSessionState.complete) ||
        reassembler == null) {
      throw StateError('BLE receiver is not accepting frames.');
    }
    try {
      final fragment = SecureCapsuleFragment.decode(encoded);
      final disposition = reassembler.push(fragment);
      if (_state == SecureBleSessionState.complete) {
        if (disposition != SecureFragmentDisposition.duplicate) {
          throw SecureTransportFrameException(
            SecureTransportFrameErrorCode.conflict,
          );
        }
        return disposition;
      }
      if (reassembler.isComplete) {
        _state = SecureBleSessionState.complete;
      }
      return disposition;
    } on Object {
      _state = SecureBleSessionState.failed;
      rethrow;
    }
  }

  OpaqueDeliveryCapsule finish() {
    final reassembler = _reassembler;
    if (_state != SecureBleSessionState.complete || reassembler == null) {
      throw StateError('BLE receiver has not completed reassembly.');
    }
    return OpaqueDeliveryCapsule(reassembler.finish());
  }

  void cancel() {
    if (_state == SecureBleSessionState.complete ||
        _state == SecureBleSessionState.failed ||
        _state == SecureBleSessionState.cancelled) {
      return;
    }
    _state = SecureBleSessionState.cancelled;
  }
}

/// Platform BLE adapters implement this boundary after a real permission,
/// central/peripheral, and cross-device test matrix has passed.
abstract interface class SecureBlePlatformAdapter {
  Future<SecureTransportCapability> probeCapability();

  /// Progress counts acknowledged capsule payload bytes, excluding framing.
  /// Completion requires the peer's full-capsule digest receipt.
  Future<void> sendFrames({
    required String operationId,
    required List<Uint8List> frames,
    required Duration timeout,
    required void Function(int bytesTransferred) onProgress,
  });

  /// Completes only after this operation's platform resources are stopped.
  Future<void> cancel(String operationId);
}

abstract interface class SecureBleBidirectionalPlatformAdapter
    implements SecureBlePlatformAdapter {
  Future<List<Uint8List>> receiveFrames({required Duration timeout});
}

/// Converts a bounded native receive window into one exact opaque capsule.
final class SecureBleReceiveCoordinator {
  const SecureBleReceiveCoordinator(this._backend);

  final SecureBleBidirectionalPlatformAdapter _backend;

  Future<OpaqueDeliveryCapsule> receive({
    Duration timeout = const Duration(seconds: 30),
  }) async {
    if (timeout <= Duration.zero || timeout > SecureBleLimits.maximumTask) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    final frames = await _backend.receiveFrames(timeout: timeout);
    if (frames.isEmpty) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.incomplete,
      );
    }
    SecureBleFragmentSession? session;
    for (final encoded in frames) {
      if (encoded.isEmpty || encoded.length > SecureBleLimits.maxFrameBytes) {
        throw SecureTransportFrameException(
          SecureTransportFrameErrorCode.invalidLength,
        );
      }
      if (session == null) {
        session = SecureBleFragmentSession.receiver(
          SecureCapsuleFragment.decode(encoded),
        );
      } else {
        session.acceptEncodedFrame(encoded);
      }
    }
    return session!.finish();
  }
}

/// Conservative default used on platforms without an approved BLE backend.
final class UnavailableSecureBleTransportAdapter
    implements SecureTransportAdapter {
  const UnavailableSecureBleTransportAdapter({
    this.reasonCode = 'ble_platform_unverified',
  });

  final String reasonCode;

  @override
  SecureTransportKind get kind => SecureTransportKind.ble;

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unverified,
        reasonCode: reasonCode,
        maxBytes: 0,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) => Future<TransportDispatchReceipt>.error(
    StateError('BLE transport is unverified on this platform.'),
  );

  @override
  Future<void> cancel(String operationId) async {}

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream<SecureTransportProgress>.empty();
}

/// Bridges an approved platform BLE backend to the common transport registry.
/// The backend is still responsible for real-device evidence; this adapter
/// only supplies bounded framing and exact receipt binding.
final class SecureBleTransportAdapter
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  SecureBleTransportAdapter({
    required SecureBlePlatformAdapter backend,
    this.admissionState = SecureCapabilityState.unverified,
    this.maximumPayload = SecureBleLimits.maxPayload,
    int Function()? streamIdGenerator,
  }) : _backend = backend,
       _streamIdGenerator = streamIdGenerator ?? _secureStreamId {
    if (maximumPayload <= 0 || maximumPayload > SecureBleLimits.maxPayload) {
      throw ArgumentError.value(maximumPayload, 'maximumPayload');
    }
  }

  final SecureBlePlatformAdapter _backend;
  final SecureCapabilityState admissionState;
  final int maximumPayload;
  final int Function() _streamIdGenerator;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.ble);
  static final math.Random _random = math.Random.secure();

  @override
  SecureTransportKind get kind => SecureTransportKind.ble;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) =>
      _slot.reserve(capsule);

  @override
  Future<SecureTransportCapability> capability() async {
    if (_slot.unavailable ||
        admissionState == SecureCapabilityState.unavailable) {
      return const SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'ble_admission_unavailable',
        maxBytes: 0,
      );
    }
    late SecureTransportCapability probed;
    try {
      probed = await _backend.probeCapability();
    } on Object {
      return const SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'ble_probe_failed',
        maxBytes: 0,
      );
    }
    if (probed.kind != kind || !probed.structurallyValid) {
      return const SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'ble_malformed_probe',
        maxBytes: 0,
      );
    }
    if (!probed.usable || probed.maxBytes <= 0) {
      return SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: probed.state == SecureCapabilityState.unverified
            ? SecureCapabilityState.unverified
            : SecureCapabilityState.unavailable,
        reasonCode: probed.reasonCode,
        maxBytes: 0,
      );
    }
    final framingMaximum =
        maximumPayload * SecureTransportFrameLimits.maxFragments;
    final boundedMaximum = probed.maxBytes > framingMaximum
        ? framingMaximum
        : probed.maxBytes;
    if (admissionState == SecureCapabilityState.unverified) {
      return SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unverified,
        reasonCode: 'ble_real_device_gate_pending',
        maxBytes: boundedMaximum > SecureCommunicationLimits.maxCapsuleBytes
            ? SecureCommunicationLimits.maxCapsuleBytes
            : boundedMaximum,
      );
    }
    return SecureTransportCapability(
      kind: kind,
      state: admissionState,
      reasonCode: probed.reasonCode,
      maxBytes: boundedMaximum > SecureCommunicationLimits.maxCapsuleBytes
          ? SecureCommunicationLimits.maxCapsuleBytes
          : boundedMaximum,
    );
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (selection.kind != kind &&
        selection.kind != SecureTransportKind.automatic) {
      throw StateError('BLE adapter received a different transport choice.');
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final operationId = _slot.reserve(capsule);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: () => _backend.cancel(operationId),
    );
    try {
      return await operation.run((progress) async {
        final probed = await capability();
        if (operation.terminal) return;
        if (!probed.usable || capsule.byteLength > probed.maxBytes) {
          throw StateError('BLE transport capability is unavailable.');
        }
        final streamId = _streamIdGenerator();
        if (streamId <= 0 || streamId > 0xffffffff) {
          throw StateError('BLE backend produced an invalid stream id.');
        }
        final fragments = SecureCapsuleFragmenter.fragment(
          streamId: streamId,
          capsule: capsule.bytes,
          maximumPayload: maximumPayload,
        );
        await _backend.sendFrames(
          operationId: operationId,
          frames: fragments
              .map((fragment) => fragment.encode())
              .toList(growable: false),
          timeout: totalTimeout,
          onProgress: progress,
        );
      });
    } finally {
      _slot.release(operation);
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final active = _slot.active;
    if (active?.operationId == operationId) await active!.cancel();
    _slot.cancelReservation(operationId);
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      _slot.active?.operationId == operationId
      ? _slot.active!.progress
      : const Stream<SecureTransportProgress>.empty();

  static int _secureStreamId() => _random.nextInt(0xffffffff) + 1;
}
