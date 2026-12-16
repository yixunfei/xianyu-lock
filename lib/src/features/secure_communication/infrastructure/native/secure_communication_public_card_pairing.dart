import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/native_background_call.dart';

import '../../application/identity_use_cases.dart';
import '../../domain/online_card_service.dart';
import '../../application/public_contact_card_ingress.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_public_card_codec.dart';

const _capacity = 256 * 1024;

final class PublicContactCardPreview {
  PublicContactCardPreview._(
    this.signedBytes,
    this.cardId,
    this.rootPublicKey,
    this.createdAtSlot,
    this.expiresAtSlot,
    this.entries,
    this.service,
  );
  final OnlineCardService service;
  final Uint8List signedBytes, cardId, rootPublicKey;
  final int createdAtSlot, expiresAtSlot;
  final List<PublicContactCardIngressEntry> entries;
}

final class _Request extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint32()
  external int operation;
  @Uint32()
  external int reserved;
  @Uint64()
  external int slot;
  @Array(16)
  external Array<Uint8> entryId;
  external Pointer<Uint8> input;
  @IntPtr()
  external int inputLength;
  external Pointer<Uint8> output;
  @IntPtr()
  external int capacity;
}

final class _Result extends Struct {
  @Uint32()
  external int size;
  @Uint32()
  external int version;
  @Uint64()
  external int invitation;
  @IntPtr()
  external int outputLength;
}

@Native<Int32 Function(Pointer<_Request>, Pointer<_Result>, Pointer<Int32>)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_communication_pairing_start',
)
external int _pairing(
  Pointer<_Request> request,
  Pointer<_Result> result,
  Pointer<Int32> status,
);

/// Signature inspection is discovery only. Import creates an opaque proof;
/// durable trust still requires the existing native confirmation ceremony.
final class NativePublicContactCardPairing {
  const NativePublicContactCardPairing();

  Future<PublicContactCardPreview> inspect(Uint8List bytes, int slot) async {
    final output = await _run(1, bytes, Uint8List(16), slot);
    final data = jsonDecode(utf8.decode(output.bytes)) as Map<String, dynamic>;
    if (data['version'] != 1) {
      throw const FormatException('Invalid public card preview.');
    }
    final created = data['created'] as int;
    final expires = data['expires'] as int;
    final entries = (data['entries'] as List<dynamic>)
        .map((raw) {
          final value = raw as Map<String, dynamic>;
          return PublicContactCardIngressEntry(
            entryId: _fixed(value['id'], 16),
            routeTag: _fixed(value['route'], 16),
            keyPackageReference: _fixed(value['reference'], 32),
            createdAtSlot: created,
            expiresAtSlot: expires,
          );
        })
        .toList(growable: false);
    if (entries.isEmpty ||
        entries.length > 8 ||
        expires <= created ||
        entries.map((e) => base64Url.encode(e.entryId)).toSet().length !=
            entries.length) {
      throw const FormatException('Invalid public card entries.');
    }
    return PublicContactCardPreview._(
      Uint8List.fromList(bytes).asUnmodifiableView(),
      _fixed(data['id'], 16),
      _fixed(data['root'], 32),
      created,
      expires,
      List.unmodifiable(entries),
      OnlineCardService.fromJson(data['service'] as Map<String, dynamic>),
    );
  }

  Future<PrivateInvitationHandle> importEntry({
    required Uint8List signedBytes,
    required Uint8List entryId,
    required int slot,
  }) async =>
      _ImportedPublicEntry((await _run(2, signedBytes, entryId, slot)).handle);

  Future<({int handle, Uint8List bytes})> _run(
    int operation,
    Uint8List bytes,
    Uint8List entryId,
    int slot,
  ) async {
    if (bytes.isEmpty ||
        bytes.length > 128 * 1024 ||
        entryId.length != 16 ||
        slot < 0) {
      throw const FormatException('Invalid public card import.');
    }
    final input = (
      operation,
      Uint8List.fromList(bytes),
      Uint8List.fromList(entryId),
      slot,
    );
    var abandoned = false;
    final pending = _invoke(input).then((value) {
      if (abandoned && value.handle > 0) _destroy(value.handle);
      return value;
    });
    try {
      return await pending.timeout(const Duration(seconds: 10));
    } finally {
      abandoned = true;
    }
  }
}

Future<({int handle, Uint8List bytes})> _invoke(
  (int, Uint8List, Uint8List, int) input,
) async {
  final request = calloc<_Request>();
  final result = calloc<_Result>();
  final source = calloc<Uint8>(input.$2.length);
  final output = calloc<Uint8>(_capacity);
  var adopted = false;
  try {
    source.asTypedList(input.$2.length).setAll(0, input.$2);
    request.ref
      ..size = sizeOf<_Request>()
      ..version = 1
      ..operation = input.$1
      ..slot = input.$4
      ..input = source
      ..inputLength = input.$2.length
      ..output = output
      ..capacity = _capacity;
    for (var i = 0; i < 16; i++) {
      request.ref.entryId[i] = input.$3[i];
    }
    result.ref
      ..size = sizeOf<_Result>()
      ..version = 1;
    final code = await runNativeBackgroundCall(
      (status) => _pairing(request, result, status),
    );
    final value = result.ref;
    if (code != 0 ||
        value.size != sizeOf<_Result>() ||
        value.version != 1 ||
        value.outputLength < 0 ||
        value.outputLength > _capacity ||
        (input.$1 == 1
            ? value.invitation != 0 || value.outputLength == 0
            : value.invitation <= 0 || value.outputLength != 0)) {
      throw SecureCommunicationNativeException(
        operation: 'public_card_pairing',
        code: code == 0 ? 4 : code,
      );
    }
    final decoded = (
      handle: value.invitation,
      bytes: Uint8List.fromList(output.asTypedList(value.outputLength)),
    );
    adopted = true;
    return decoded;
  } finally {
    if (!adopted && result.ref.invitation > 0) _destroy(result.ref.invitation);
    calloc.free(source);
    calloc.free(output);
    calloc.free(request);
    calloc.free(result);
  }
}

Uint8List _fixed(Object? value, int length) {
  final bytes = decodeNativeCardBase64(value);
  if (bytes.length != length || bytes.every((byte) => byte == 0)) {
    throw const FormatException('Invalid public card identifier.');
  }
  return bytes.asUnmodifiableView();
}

void _destroy(int handle) {
  final request = calloc<CvtSecureCommunicationInvitationDestroyRequestV1>();
  try {
    request.ref.header
      ..structSize = sizeOf<CvtSecureCommunicationInvitationDestroyRequestV1>()
      ..abiVersion = 1;
    request.ref.handle = handle;
    cvtSecureCommunicationInvitationDestroy(request);
  } finally {
    calloc.free(request);
  }
}

final class _ImportedPublicEntry implements NativePrivateInvitationHandle {
  _ImportedPublicEntry(this._handle) {
    _finalizer.attach(this, _handle, detach: this);
  }
  static final Finalizer<int> _finalizer = Finalizer<int>(_destroy);
  int _handle;
  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        if (_handle <= 0) throw StateError('Public card entry is closed.');
        return _handle;
      });

  @override
  void dispose() {
    final value = _handle;
    _handle = 0;
    _finalizer.detach(this);
    if (value > 0) _destroy(value);
  }
}
