import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/durable_identity_ports.dart';
import '../../application/pairing_setup_store.dart';
import '../../domain/pending_pairing_setup.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_communication_native_models.dart';

final class _Request extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int identity;
  @Uint64()
  external int slot;
  @Uint32()
  external int operation;
  @Uint32()
  external int reserved;
  @Array(88)
  external Array<Uint8> record;
}

final class _Result extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint32()
  external int found;
  @Uint32()
  external int reserved;
  @Array(88)
  external Array<Uint8> record;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_pairing_setup',
)
external int _setup(Pointer<_Request> request, Pointer<_Result> result);

final class SecureCommunicationNativePairingSetupStore
    implements SecureCommunicationPairingSetupStore {
  const SecureCommunicationNativePairingSetupStore();

  @override
  SecureCommunicationPendingPairingSetup? read({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
  }) => _invoke(identity, slot, null);

  @override
  void save({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
    required SecureCommunicationPendingPairingSetup value,
  }) {
    final result = _invoke(identity, slot, value);
    if (result == null || result.revision != value.revision) {
      throw StateError('Pending pairing publication requires recovery.');
    }
  }

  @override
  void clear({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
    required SecureCommunicationPendingPairingSetup expected,
  }) {
    if (_invoke(identity, slot, expected, clear: true) != null) {
      throw StateError('Pending pairing removal requires recovery.');
    }
  }

  SecureCommunicationPendingPairingSetup? _invoke(
    SecureCommunicationDurableIdentityHandle identity,
    int slot,
    SecureCommunicationPendingPairingSetup? value, {
    bool clear = false,
  }) {
    SecureCommunicationLimits.requireUint64(slot, 'slot');
    final request = calloc<_Request>();
    final result = calloc<_Result>();
    try {
      request.ref
        ..size = sizeOf<_Request>()
        ..version = 1
        ..identity = identity.nativeReference.handleForNativePlatformUse
        ..slot = slot
        ..operation = value == null ? 1 : (clear ? 3 : 2);
      if (value != null) {
        final record = _encode(value);
        for (var index = 0; index < record.length; index++) {
          request.ref.record[index] = record[index];
        }
      }
      result.ref
        ..size = sizeOf<_Result>()
        ..version = 1;
      final code = _setup(request, result);
      if (code != 0) {
        throw SecureCommunicationNativeException(
          operation: 'pairing_setup',
          code: code,
        );
      }
      if (result.ref.size != sizeOf<_Result>() ||
          result.ref.version != 1 ||
          result.ref.reserved != 0 ||
          (result.ref.found != 0 && result.ref.found != 1)) {
        throw const FormatException('Invalid pairing setup result.');
      }
      final bytes = Uint8List.fromList(
        List.generate(88, (index) => result.ref.record[index]),
      );
      if (result.ref.found == 0) {
        if (bytes.any((byte) => byte != 0)) {
          throw const FormatException('Unexpected setup payload.');
        }
        return null;
      }
      return _decode(bytes);
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }
}

Uint8List _encode(SecureCommunicationPendingPairingSetup value) {
  final bytes = Uint8List(88);
  bytes.setRange(0, 8, ascii.encode('CVTSET01'));
  ByteData.sublistView(bytes).setUint64(8, value.revision);
  bytes.setRange(16, 32, value.generation);
  bytes[32] = value.role;
  bytes[33] = value.publicCardRecipient
      ? 1
      : value.publicCardSender
      ? 2
      : 0;
  bytes.setRange(40, 56, value.localInvitation);
  bytes.setRange(56, 72, value.peerInvitation);
  bytes.setRange(72, 88, value.admission);
  return bytes;
}

SecureCommunicationPendingPairingSetup _decode(Uint8List bytes) {
  if (ascii.decode(bytes.sublist(0, 8)) != 'CVTSET01' ||
      bytes[33] > 2 ||
      bytes.sublist(34, 40).any((byte) => byte != 0)) {
    throw const FormatException('Invalid pairing setup encoding.');
  }
  return SecureCommunicationPendingPairingSetup(
    revision: ByteData.sublistView(bytes).getUint64(8),
    generation: bytes.sublist(16, 32),
    role: bytes[32],
    publicCardRecipient: bytes[33] == 1,
    publicCardSender: bytes[33] == 2,
    localInvitation: bytes.sublist(40, 56),
    peerInvitation: bytes.sublist(56, 72),
    admission: bytes.sublist(72, 88),
  );
}
