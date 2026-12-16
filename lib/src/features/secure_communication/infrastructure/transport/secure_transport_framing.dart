import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';

/// The provisional transport frame is deliberately independent from the
/// encrypted capsule format. It carries opaque bytes and is safe to replace
/// once the production transport wire format is frozen.
abstract final class SecureTransportFrameLimits {
  static const List<int> magic = <int>[67, 86, 84, 70, 82, 77, 48, 49];
  static const int version = 1;
  static const int headerBytes = 30;
  static const int trailerBytes = 4;
  static const int maxFragmentPayload = 16 * 1024;
  static const int maxFragments = 1024;
  static const int maxEndpointBytes = 512;
  static const int routeTagBytes = 16;
  static const int maxU32 = 0xffffffff;
}

enum SecureTransportFrameErrorCode {
  invalidLength,
  invalidParameter,
  nonCanonical,
  unsupportedVersion,
  checksumMismatch,
  conflict,
  incomplete,
}

final class SecureTransportFrameException extends FormatException {
  SecureTransportFrameException(this.code, [String? message])
    : super(message ?? code.name);

  final SecureTransportFrameErrorCode code;
}

enum SecureFragmentDisposition { accepted, duplicate }

/// One bounded, connection-local fragment of an opaque delivery capsule.
final class SecureCapsuleFragment {
  SecureCapsuleFragment({
    required this.streamId,
    required this.capsuleLength,
    required this.fragmentIndex,
    required this.fragmentCount,
    required Uint8List payload,
  }) : _payload = Uint8List.fromList(payload) {
    _validateFields(
      streamId: streamId,
      capsuleLength: capsuleLength,
      fragmentIndex: fragmentIndex,
      fragmentCount: fragmentCount,
      payloadLength: _payload.length,
    );
  }

  final int streamId;
  final int capsuleLength;
  final int fragmentIndex;
  final int fragmentCount;
  final Uint8List _payload;

  Uint8List get payload => _payload.asUnmodifiableView();

  Uint8List encode() {
    final output = Uint8List(
      SecureTransportFrameLimits.headerBytes +
          _payload.length +
          SecureTransportFrameLimits.trailerBytes,
    );
    final data = ByteData.sublistView(output);
    var offset = 0;
    output.setRange(offset, offset + 8, SecureTransportFrameLimits.magic);
    offset += 8;
    data.setUint16(offset, SecureTransportFrameLimits.version, Endian.big);
    offset += 2;
    data.setUint32(offset, streamId, Endian.big);
    offset += 4;
    data.setUint32(offset, capsuleLength, Endian.big);
    offset += 4;
    data.setUint32(offset, fragmentIndex, Endian.big);
    offset += 4;
    data.setUint32(offset, fragmentCount, Endian.big);
    offset += 4;
    data.setUint32(offset, _payload.length, Endian.big);
    offset += 4;
    output.setRange(offset, offset + _payload.length, _payload);
    final checksum = secureTransportCrc32(
      Uint8List.sublistView(
        output,
        0,
        output.length - SecureTransportFrameLimits.trailerBytes,
      ),
    );
    ByteData.sublistView(output).setUint32(
      output.length - SecureTransportFrameLimits.trailerBytes,
      checksum,
      Endian.big,
    );
    return output;
  }

  factory SecureCapsuleFragment.decode(Uint8List bytes) {
    final minimum =
        SecureTransportFrameLimits.headerBytes +
        SecureTransportFrameLimits.trailerBytes;
    if (bytes.length < minimum ||
        bytes.length >
            SecureTransportFrameLimits.headerBytes +
                SecureTransportFrameLimits.maxFragmentPayload +
                SecureTransportFrameLimits.trailerBytes) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    final checksumOffset =
        bytes.length - SecureTransportFrameLimits.trailerBytes;
    final expected = ByteData.sublistView(bytes)
        .getUint32(checksumOffset, Endian.big);
    final actual = secureTransportCrc32(
      Uint8List.sublistView(bytes, 0, checksumOffset),
    );
    if (expected != actual) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.checksumMismatch,
      );
    }
    for (
      var index = 0;
      index < SecureTransportFrameLimits.magic.length;
      index++
    ) {
      if (bytes[index] != SecureTransportFrameLimits.magic[index]) {
        throw SecureTransportFrameException(
          SecureTransportFrameErrorCode.unsupportedVersion,
        );
      }
    }
    final data = ByteData.sublistView(bytes);
    if (data.getUint16(8, Endian.big) != SecureTransportFrameLimits.version) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.unsupportedVersion,
      );
    }
    final streamId = data.getUint32(10, Endian.big);
    final capsuleLength = data.getUint32(14, Endian.big);
    final fragmentIndex = data.getUint32(18, Endian.big);
    final fragmentCount = data.getUint32(22, Endian.big);
    final payloadLength = data.getUint32(26, Endian.big);
    final expectedLength =
        SecureTransportFrameLimits.headerBytes +
        payloadLength +
        SecureTransportFrameLimits.trailerBytes;
    if (payloadLength > SecureTransportFrameLimits.maxFragmentPayload ||
        expectedLength != bytes.length) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    return SecureCapsuleFragment(
      streamId: streamId,
      capsuleLength: capsuleLength,
      fragmentIndex: fragmentIndex,
      fragmentCount: fragmentCount,
      payload: Uint8List.sublistView(bytes, 30, checksumOffset),
    );
  }

  static void _validateFields({
    required int streamId,
    required int capsuleLength,
    required int fragmentIndex,
    required int fragmentCount,
    required int payloadLength,
  }) {
    if (streamId <= 0 ||
        streamId > SecureTransportFrameLimits.maxU32 ||
        capsuleLength <= 0 ||
        capsuleLength > SecureTransportFrameLimits.maxU32 ||
        capsuleLength > SecureCommunicationLimits.maxCapsuleBytes ||
        fragmentCount <= 0 ||
        fragmentCount > SecureTransportFrameLimits.maxFragments ||
        fragmentIndex < 0 ||
        fragmentIndex >= fragmentCount ||
        payloadLength <= 0 ||
        payloadLength > SecureTransportFrameLimits.maxFragmentPayload) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidParameter,
      );
    }
  }
}

abstract final class SecureCapsuleFragmenter {
  static List<SecureCapsuleFragment> fragment({
    required int streamId,
    required Uint8List capsule,
    int maximumPayload = SecureTransportFrameLimits.maxFragmentPayload,
  }) {
    if (streamId <= 0 ||
        capsule.isEmpty ||
        capsule.length > SecureCommunicationLimits.maxCapsuleBytes ||
        maximumPayload <= 0 ||
        maximumPayload > SecureTransportFrameLimits.maxFragmentPayload) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidParameter,
      );
    }
    final count = (capsule.length + maximumPayload - 1) ~/ maximumPayload;
    if (count <= 0 || count > SecureTransportFrameLimits.maxFragments) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    final result = <SecureCapsuleFragment>[];
    for (var offset = 0; offset < capsule.length; offset += maximumPayload) {
      final end = (offset + maximumPayload).clamp(0, capsule.length);
      result.add(
        SecureCapsuleFragment(
          streamId: streamId,
          capsuleLength: capsule.length,
          fragmentIndex: result.length,
          fragmentCount: count,
          payload: Uint8List.sublistView(capsule, offset, end),
        ),
      );
    }
    return List<SecureCapsuleFragment>.unmodifiable(result);
  }
}

/// Bounded out-of-order reassembly. It stores no plaintext and rejects a
/// conflicting duplicate before changing the accumulated state.
final class SecureCapsuleReassembler {
  SecureCapsuleReassembler({
    required this.streamId,
    required this.capsuleLength,
    required this.fragmentCount,
  }) : _fragments = <int, Uint8List>{} {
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

  final int streamId;
  final int capsuleLength;
  final int fragmentCount;
  final Map<int, Uint8List> _fragments;
  int _receivedBytes = 0;

  int get receivedFragmentCount => _fragments.length;
  int get receivedBytes => _receivedBytes;

  SecureFragmentDisposition push(SecureCapsuleFragment fragment) {
    if (fragment.streamId != streamId ||
        fragment.capsuleLength != capsuleLength ||
        fragment.fragmentCount != fragmentCount) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.conflict,
      );
    }
    final payload = fragment.payload;
    final previous = _fragments[fragment.fragmentIndex];
    if (previous != null) {
      if (_sameBytes(previous, payload)) {
        return SecureFragmentDisposition.duplicate;
      }
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.conflict,
      );
    }
    final next = _receivedBytes + payload.length;
    if (next > capsuleLength) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    _fragments[fragment.fragmentIndex] = payload;
    _receivedBytes = next;
    return SecureFragmentDisposition.accepted;
  }

  bool get isComplete =>
      _fragments.length == fragmentCount && _receivedBytes == capsuleLength;

  Uint8List finish() {
    if (!isComplete) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.incomplete,
      );
    }
    final output = Uint8List(capsuleLength);
    var offset = 0;
    for (var index = 0; index < fragmentCount; index++) {
      final payload = _fragments[index];
      if (payload == null || offset + payload.length > output.length) {
        throw SecureTransportFrameException(
          SecureTransportFrameErrorCode.invalidLength,
        );
      }
      output.setRange(offset, offset + payload.length, payload);
      offset += payload.length;
    }
    if (offset != output.length) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    return output;
  }

  static bool _sameBytes(List<int> left, List<int> right) {
    if (left.length != right.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }
}

final class SecureExactCapsuleRetry {
  SecureExactCapsuleRetry(Uint8List bytes)
    : _bytes = Uint8List.fromList(_validate(bytes)),
      _digest = Uint8List.fromList(crypto.sha256.convert(bytes).bytes);

  final Uint8List _bytes;
  final Uint8List _digest;

  Uint8List get bytes => Uint8List.fromList(_bytes);
  Uint8List get digest => Uint8List.fromList(_digest);

  static Uint8List _validate(Uint8List bytes) {
    if (bytes.isEmpty ||
        bytes.length > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError.value(bytes.length, 'bytes.length');
    }
    return bytes;
  }
}

/// Canonical transport discovery offer. Its endpoint is opaque here; only a
/// configured connector may interpret it as an address or URL.
final class SecureTransportOfferV1 {
  SecureTransportOfferV1({
    required this.kind,
    required this.expiresSlot,
    required Uint8List nonce,
    required Uint8List endpoint,
  }) : _nonce = Uint8List.fromList(nonce),
       _endpoint = Uint8List.fromList(endpoint) {
    _validate();
  }

  final SecureTransportKind kind;
  final int expiresSlot;
  final Uint8List _nonce;
  final Uint8List _endpoint;

  Uint8List get nonce => Uint8List.fromList(_nonce);
  Uint8List get endpoint => Uint8List.fromList(_endpoint);

  Uint8List encode() {
    _validate();
    final output = Uint8List(2 + 1 + 8 + 16 + 4 + _endpoint.length);
    final data = ByteData.sublistView(output);
    data.setUint16(0, SecureTransportFrameLimits.version, Endian.big);
    data.setUint8(2, _transportKindWireValue(kind));
    data.setUint64(3, expiresSlot, Endian.big);
    output.setRange(11, 27, _nonce);
    data.setUint32(27, _endpoint.length, Endian.big);
    output.setRange(31, output.length, _endpoint);
    return output;
  }

  factory SecureTransportOfferV1.decode(Uint8List bytes) {
    if (bytes.length < 32 || bytes.length > 2 + 1 + 8 + 16 + 4 + 512) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidLength,
      );
    }
    final data = ByteData.sublistView(bytes);
    if (data.getUint16(0, Endian.big) != SecureTransportFrameLimits.version) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.unsupportedVersion,
      );
    }
    final kind = _transportKindFromWireValue(data.getUint8(2));
    final endpointLength = data.getUint32(27, Endian.big);
    if (endpointLength > SecureTransportFrameLimits.maxEndpointBytes ||
        31 + endpointLength != bytes.length) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.nonCanonical,
      );
    }
    return SecureTransportOfferV1(
      kind: kind,
      expiresSlot: data.getUint64(3, Endian.big),
      nonce: Uint8List.fromList(bytes.sublist(11, 27)),
      endpoint: Uint8List.fromList(bytes.sublist(31)),
    );
  }

  void _validate() {
    if (!SecureCommunicationLimits.isValidUint64(expiresSlot) ||
        expiresSlot == 0 ||
        _nonce.length != 16 ||
        _nonce.every((byte) => byte == 0) ||
        _endpoint.isEmpty ||
        _endpoint.length > SecureTransportFrameLimits.maxEndpointBytes) {
      throw SecureTransportFrameException(
        SecureTransportFrameErrorCode.invalidParameter,
      );
    }
    _transportKindWireValue(kind);
  }
}

int secureTransportCrc32(List<int> bytes) {
  var crc = 0xffffffff;
  for (final byte in bytes) {
    crc = (crc >> 8) ^ _crc32Table[(crc ^ byte) & 0xff];
  }
  return (~crc) & 0xffffffff;
}

final _crc32Table = List<int>.generate(256, (value) {
  var crc = value;
  for (var bit = 0; bit < 8; bit++) {
    crc = (crc >> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return crc;
}, growable: false);

int _transportKindWireValue(SecureTransportKind kind) {
  return switch (kind) {
    SecureTransportKind.direct => 1,
    SecureTransportKind.lan => 2,
    SecureTransportKind.ble => 3,
    SecureTransportKind.relay => 4,
    SecureTransportKind.mailbox => 5,
    SecureTransportKind.publicCarrier => 6,
    SecureTransportKind.airGap => 7,
    SecureTransportKind.automatic => throw SecureTransportFrameException(
      SecureTransportFrameErrorCode.invalidParameter,
    ),
  };
}

SecureTransportKind _transportKindFromWireValue(int value) {
  return switch (value) {
    1 => SecureTransportKind.direct,
    2 => SecureTransportKind.lan,
    3 => SecureTransportKind.ble,
    4 => SecureTransportKind.relay,
    5 => SecureTransportKind.mailbox,
    6 => SecureTransportKind.publicCarrier,
    7 => SecureTransportKind.airGap,
    _ => throw SecureTransportFrameException(
      SecureTransportFrameErrorCode.invalidParameter,
    ),
  };
}
