import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/durable_pairing_ports.dart';
import '../../application/identity_use_cases.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_models.dart';

/// Native implementation of the durable pairing boundary. No invitation
/// bytes or credential material are copied into Dart by this adapter.
mixin SecureCommunicationNativeDurablePairingMixin
    implements SecureCommunicationDurablePairingGateway {
  SecureCommunicationNativeCapabilities get capabilitySnapshot;

  bool get mlsSessionSupported;

  bool get protectedMessageIoSupported;

  @override
  bool get durablePairingSupported {
    final snapshot = capabilitySnapshot;
    const required =
        SecureCommunicationNativeCapability.mlsSession |
        SecureCommunicationNativeCapability.durablePersistence |
        SecureCommunicationNativeCapability.rollbackProtection |
        SecureCommunicationNativeCapability.encryptedStorage |
        SecureCommunicationNativeCapability.deviceKeyBinding |
        SecureCommunicationNativeCapability.identityRecovery |
        SecureCommunicationNativeCapability.protectedSurface |
        SecureCommunicationNativeCapability.protectedMessageIo;
    return snapshot.has(required) &&
        mlsSessionSupported &&
        protectedMessageIoSupported;
  }

  @override
  SecureCommunicationDurableInvitationHandle bindInvitation({
    required CommunicationIdentityHandle identity,
    required PrivateInvitationHandle invitation,
    required SecureCommunicationDurableInvitationDirection direction,
    required int currentSlot,
  }) {
    _requireSupported('durable_pairing_invitation_bind');
    final identityHandle = _nativeIdentity(identity);
    final invitationHandle = _nativeInvitation(invitation);
    _validateSlot(currentSlot);
    final request =
        calloc<CvtSecureCommunicationDurableInvitationBindRequestV1>();
    final result = calloc<CvtSecureCommunicationDurablePairingResultV1>();
    try {
      _initializePairingHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableInvitationBindRequestV1>(),
      );
      request.ref
        ..identityHandle = identityHandle
        ..invitationHandle = invitationHandle
        ..currentSlot = currentSlot
        ..direction = direction.nativeId;
      _initializePairingHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurablePairingResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurablePairingInvitationBind(request, result),
        'durable_pairing_invitation_bind',
      );
      return _adoptInvitation(_decodeResult(result.ref));
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableInvitationHandle recoverInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List invitationId,
    required int currentSlot,
  }) {
    _requireSupported('durable_pairing_invitation_recover');
    final identityHandle = _nativeIdentity(identity);
    _validateId(invitationId, 'invitationId');
    _validateSlot(currentSlot);
    final request =
        calloc<CvtSecureCommunicationDurableInvitationRecoverRequestV1>();
    final result = calloc<CvtSecureCommunicationDurablePairingResultV1>();
    try {
      _initializePairingHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableInvitationRecoverRequestV1>(),
      );
      request.ref
        ..identityHandle = identityHandle
        ..currentSlot = currentSlot;
      _copyArray(request.ref.invitationId, invitationId);
      _initializePairingHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurablePairingResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurablePairingInvitationRecover(request, result),
        'durable_pairing_invitation_recover',
      );
      return _adoptInvitation(_decodeResult(result.ref));
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableAdmissionHandle admitPeer({
    required SecureCommunicationDurableInvitationHandle invitation,
    required SecureCommunicationPairingTrustMethod trustMethod,
    required SecureCommunicationPairingConfirmation confirmation,
    required int currentSlot,
  }) {
    _requireSupported('durable_pairing_peer_admit');
    if (confirmation.isDisposed ||
        confirmation.nativeConfirmationHandle <= 0 ||
        trustMethod !=
            SecureCommunicationPairingTrustMethod.safetyCodeConfirmed) {
      throw StateError('A live native pairing confirmation is required.');
    }
    final nativeInvitation = _nativePairing(invitation);
    if (nativeInvitation.facts.kind !=
        SecureCommunicationDurablePairingKind.invitation) {
      throw ArgumentError.value(invitation, 'invitation');
    }
    _validateSlot(currentSlot);
    final request = calloc<CvtSecureCommunicationDurablePeerAdmitRequestV1>();
    final result = calloc<CvtSecureCommunicationDurablePairingResultV1>();
    try {
      _initializePairingHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurablePeerAdmitRequestV1>(),
      );
      request.ref
        ..invitationHandle = nativeInvitation.handle
        ..currentSlot = currentSlot
        ..trustMethod = trustMethod.nativeId
        ..expectedIdentityGeneration = confirmation.identityGeneration
        ..confirmationHandle = confirmation.nativeConfirmationHandle;
      _copyArray(request.ref.confirmedPeerRoot, confirmation.confirmedPeerRoot);
      _copyArray(
        request.ref.confirmedInvitationDigest,
        confirmation.confirmedInvitationDigest,
      );
      _initializePairingHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurablePairingResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurablePairingPeerAdmit(request, result),
        'durable_pairing_peer_admit',
      );
      return _adoptAdmission(_decodeResult(result.ref));
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableAdmissionHandle recoverAdmission({
    required CommunicationIdentityHandle identity,
    required Uint8List admissionId,
    required int currentSlot,
  }) {
    _requireSupported('durable_pairing_admission_recover');
    final identityHandle = _nativeIdentity(identity);
    _validateId(admissionId, 'admissionId');
    _validateSlot(currentSlot);
    final request =
        calloc<CvtSecureCommunicationDurableAdmissionRecoverRequestV1>();
    final result = calloc<CvtSecureCommunicationDurablePairingResultV1>();
    try {
      _initializePairingHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableAdmissionRecoverRequestV1>(),
      );
      request.ref
        ..identityHandle = identityHandle
        ..currentSlot = currentSlot;
      _copyArray(request.ref.admissionId, admissionId);
      _initializePairingHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurablePairingResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurablePairingAdmissionRecover(request, result),
        'durable_pairing_admission_recover',
      );
      return _adoptAdmission(_decodeResult(result.ref));
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurablePairingFacts inspectPairing({
    required SecureCommunicationDurablePairingHandle pairing,
    required int currentSlot,
  }) {
    _requireSupported('durable_pairing_inspect');
    final nativePairing = _nativePairing(pairing);
    _validateSlot(currentSlot);
    final request =
        calloc<CvtSecureCommunicationDurablePairingInspectRequestV1>();
    final result = calloc<CvtSecureCommunicationDurablePairingResultV1>();
    try {
      _initializePairingHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurablePairingInspectRequestV1>(),
      );
      request.ref
        ..pairingHandle = nativePairing.handle
        ..currentSlot = currentSlot;
      _initializePairingHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurablePairingResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurablePairingInspect(request, result),
        'durable_pairing_inspect',
      );
      final facts = _decodeResult(result.ref).facts;
      nativePairing.replaceFacts(facts);
      return facts;
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  void _requireSupported(String operation) {
    if (!durablePairingSupported) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
  }

  static int _nativeIdentity(CommunicationIdentityHandle identity) {
    if (identity is! NativeCommunicationIdentityHandle) {
      throw ArgumentError.value(identity, 'identity');
    }
    final handle = identity.nativeReference.handleForNativePlatformUse;
    _requireHandle(handle, 'identity');
    return handle;
  }

  static _NativeDurablePairingHandle _nativePairing(
    SecureCommunicationDurablePairingHandle pairing,
  ) {
    if (pairing is! _NativeDurablePairingHandle) {
      throw ArgumentError.value(pairing, 'pairing');
    }
    pairing.requireActive();
    return pairing;
  }

  static int _nativeInvitation(PrivateInvitationHandle invitation) {
    if (invitation is! NativePrivateInvitationHandle) {
      throw ArgumentError.value(invitation, 'invitation');
    }
    final handle = invitation.nativeReference.handleForNativePlatformUse;
    _requireHandle(handle, 'invitation');
    return handle;
  }

  static void _validateSlot(int value) {
    SecureCommunicationLimits.requireUint64(value, 'currentSlot');
  }

  static void _validateId(Uint8List value, String name) {
    if (value.length != 16 || value.every((byte) => byte == 0)) {
      throw ArgumentError.value(value.length, name);
    }
  }

  static void _requireHandle(int handle, String name) {
    if (handle <= 0 || !SecureCommunicationLimits.isValidUint64(handle)) {
      throw ArgumentError.value(handle, name);
    }
  }

  static _NativeDurableInvitationHandle _adoptInvitation(
    _DecodedPairingResult decoded,
  ) {
    if (decoded.facts.kind !=
        SecureCommunicationDurablePairingKind.invitation) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_pairing_invitation_result',
        code: 4,
      );
    }
    return _NativeDurableInvitationHandle(decoded.handle, decoded.facts);
  }

  static _NativeDurableAdmissionHandle _adoptAdmission(
    _DecodedPairingResult decoded,
  ) {
    if (decoded.facts.kind != SecureCommunicationDurablePairingKind.admission) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_pairing_admission_result',
        code: 4,
      );
    }
    return _NativeDurableAdmissionHandle(decoded.handle, decoded.facts);
  }

  static _DecodedPairingResult _decodeResult(
    CvtSecureCommunicationDurablePairingResultV1 result,
  ) {
    _validatePairingHeader(
      result.header,
      sizeOf<CvtSecureCommunicationDurablePairingResultV1>(),
    );
    _requireHandle(result.pairingHandle, 'pairingHandle');
    final facts = SecureCommunicationDurablePairingFacts.fromNative(
      identityGeneration: result.identityGeneration,
      certificateSerial: result.certificateSerial,
      invitationId: _copyArrayOut(result.invitationId, 16),
      invitationDigest: _copyArrayOut(result.invitationDigest, 32),
      admissionId: _copyArrayOut(result.admissionId, 16),
      keyPackageReference: _copyArrayOut(result.keyPackageReference, 32),
      keyPackageHash: _copyArrayOut(result.keyPackageHash, 32),
      rootPublicKey: _copyArrayOut(result.rootPublicKey, 32),
      certificateHash: _copyArrayOut(result.certificateHash, 32),
      mlsLeafSignaturePublicKey: _copyArrayOut(
        result.mlsLeafSignaturePublicKey,
        32,
      ),
      bindingDigest: _copyArrayOut(result.bindingDigest, 32),
      suiteId: result.suiteId,
      trustMethod: result.trustMethod,
      handleKind: result.handleKind,
      verificationFlags: result.verificationFlags,
    );
    return _DecodedPairingResult(result.pairingHandle, facts);
  }

  static void _initializePairingHeader(
    CvtSecureCommunicationAbiHeader header,
    int size,
  ) {
    header
      ..structSize = size
      ..abiVersion = 1
      ..reserved = 0;
  }

  static void _validatePairingHeader(
    CvtSecureCommunicationAbiHeader header,
    int expectedSize,
  ) {
    if (header.structSize != expectedSize ||
        header.abiVersion != 1 ||
        header.reserved != 0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_pairing_result_header',
        code: 4,
      );
    }
  }

  static void _copyArray(Array<Uint8> target, Uint8List source) {
    for (var index = 0; index < source.length; index += 1) {
      target[index] = source[index];
    }
  }

  static Uint8List _copyArrayOut(Array<Uint8> source, int length) {
    final output = Uint8List(length);
    for (var index = 0; index < length; index += 1) {
      output[index] = source[index];
    }
    return output;
  }

  static void _check(int code, String operation) {
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: code,
      );
    }
  }
}

final class _DecodedPairingResult {
  const _DecodedPairingResult(this.handle, this.facts);

  final int handle;
  final SecureCommunicationDurablePairingFacts facts;
}

abstract base class _NativeDurablePairingHandle
    implements NativeSecureCommunicationDurablePairingHandle {
  _NativeDurablePairingHandle(this.handle, this._facts) {
    SecureCommunicationNativeDurablePairingMixin._requireHandle(
      handle,
      'pairingHandle',
    );
    _finalizer.attach(this, handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>(
    (handle) => _destroyPairingHandle(handle, throwOnError: false),
  );

  int handle;
  SecureCommunicationDurablePairingFacts _facts;
  bool _disposed = false;

  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        requireActive();
        return handle;
      });

  @override
  SecureCommunicationDurablePairingFacts get facts {
    requireActive();
    return _facts;
  }

  void replaceFacts(SecureCommunicationDurablePairingFacts facts) {
    requireActive();
    if (facts.kind != this.facts.kind) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_pairing_kind',
        code: 4,
      );
    }
    _facts = facts;
  }

  void requireActive() {
    if (_disposed || handle == 0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_pairing_handle',
        code: 9,
      );
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _finalizer.detach(this);
    final value = handle;
    handle = 0;
    _destroyPairingHandle(value, throwOnError: true);
  }
}

final class _NativeDurableInvitationHandle extends _NativeDurablePairingHandle
    implements SecureCommunicationDurableInvitationHandle {
  _NativeDurableInvitationHandle(super.handle, super.facts);
}

final class _NativeDurableAdmissionHandle extends _NativeDurablePairingHandle
    implements SecureCommunicationDurableAdmissionHandle {
  _NativeDurableAdmissionHandle(super.handle, super.facts);
}

void _destroyPairingHandle(int handle, {required bool throwOnError}) {
  final request =
      calloc<CvtSecureCommunicationDurablePairingDestroyRequestV1>();
  try {
    SecureCommunicationNativeDurablePairingMixin._initializePairingHeader(
      request.ref.header,
      sizeOf<CvtSecureCommunicationDurablePairingDestroyRequestV1>(),
    );
    request.ref.pairingHandle = handle;
    final code = cvtSecureCommunicationDurablePairingDestroy(request);
    if (throwOnError && code != 0) {
      throw SecureCommunicationNativeException(
        operation: 'durable_pairing_destroy',
        code: code,
      );
    }
  } finally {
    calloc.free(request);
  }
}
