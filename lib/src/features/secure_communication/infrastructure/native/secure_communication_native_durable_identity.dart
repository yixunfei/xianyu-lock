import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:convert';
import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/durable_identity_ports.dart';
import '../../application/identity_use_cases.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_communication_native_bindings.dart';
import 'secure_communication_native_models.dart';

const int secureCommunicationDurableIdentityAbiVersion = 1;

/// Keeps the native identity alive until asynchronous native I/O has settled.
Future<T> withNativeDurableIdentityLease<T>(
  CommunicationIdentityHandle identity,
  Future<T> Function(int handle) operation,
) async {
  if (identity is! _FfiDurableIdentityHandle) {
    throw ArgumentError('A native durable identity is required.');
  }
  identity.requireActive();
  identity._leases++;
  try {
    return await operation(identity._handle);
  } finally {
    identity._leases--;
    if (identity._disposed && identity._leases == 0) identity.dispose();
  }
}

/// Adoption for native adapters returning the same owned registry handle.
/// Public facts are metadata; every operation revalidates the native registry.
SecureCommunicationDurableIdentityHandle adoptNativeDurableIdentity({
  required int handle,
  required SecureCommunicationDurableIdentityFacts facts,
}) => _FfiDurableIdentityHandle(handle, facts);

/// Native adapter for the device-bound durable identity registry.
///
/// The directory path is copied only into native memory for the duration of a
/// call. Results contain public facts and an opaque process handle; no vault,
/// root seed, wrapping key or signing secret crosses into Dart.
mixin SecureCommunicationNativeDurableIdentityMixin
    implements SecureCommunicationDurableIdentityGateway {
  SecureCommunicationNativeCapabilities get capabilitySnapshot;

  @override
  bool get durableIdentitySupported {
    final snapshot = capabilitySnapshot;
    const required =
        SecureCommunicationNativeCapability.durablePersistence |
        SecureCommunicationNativeCapability.encryptedStorage |
        SecureCommunicationNativeCapability.deviceKeyBinding;
    try {
      return snapshot.has(required) &&
          cvtSecureCommunicationDurableIdentityAbiVersion() ==
              secureCommunicationDurableIdentityAbiVersion;
    } on Object {
      return false;
    }
  }

  @override
  SecureCommunicationDurableIdentityHandle createDurableIdentity({
    required String directoryPath,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    _requireSupported('durable_identity_create');
    _validateWindow(notBeforeSlot, notAfterSlot);
    final path = _DurableIdentityBuffer.fromUtf8(
      _validateDirectoryPath(directoryPath),
    );
    final request =
        calloc<CvtSecureCommunicationDurableIdentityCreateRequestV1>();
    final result = calloc<CvtSecureCommunicationDurableIdentityResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityCreateRequestV1>(),
      );
      request.ref
        ..directoryPath = path.pointer
        ..directoryPathLength = path.length
        ..notBeforeSlot = notBeforeSlot
        ..notAfterSlot = notAfterSlot;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableIdentityCreate(request, result),
        'durable_identity_create',
      );
      return _adopt(_decodeResult(result.ref));
    } finally {
      path.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  }) {
    _requireSupported('durable_identity_recover');
    final path = _DurableIdentityBuffer.fromUtf8(
      _validateDirectoryPath(directoryPath),
    );
    final request =
        calloc<CvtSecureCommunicationDurableIdentityRecoverRequestV1>();
    final result = calloc<CvtSecureCommunicationDurableIdentityResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityRecoverRequestV1>(),
      );
      request.ref
        ..directoryPath = path.pointer
        ..directoryPathLength = path.length;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableIdentityRecover(request, result),
        'durable_identity_recover',
      );
      return _adopt(_decodeResult(result.ref));
    } finally {
      path.dispose();
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableIdentityFacts inspectDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
  }) {
    _requireSupported('durable_identity_inspect');
    final native = _requireNative(identity);
    final request = calloc<CvtSecureCommunicationDurableIdentityRequestV1>();
    final result = calloc<CvtSecureCommunicationDurableIdentityResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityRequestV1>(),
      );
      request.ref.identityHandle = native._handle;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableIdentityInspect(request, result),
        'durable_identity_inspect',
      );
      final decoded = _decodeResult(result.ref);
      native.replaceFacts(decoded.facts, decoded.handle);
      return decoded.facts;
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  @override
  SecureCommunicationDurableIdentityFacts rotateDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    _requireSupported('durable_identity_rotate');
    final native = _requireNative(identity);
    _validateWindow(notBeforeSlot, notAfterSlot);
    final request =
        calloc<CvtSecureCommunicationDurableIdentityRotateRequestV1>();
    final result = calloc<CvtSecureCommunicationDurableIdentityResultV1>();
    try {
      _initializeHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityRotateRequestV1>(),
      );
      request.ref
        ..identityHandle = native._handle
        ..notBeforeSlot = notBeforeSlot
        ..notAfterSlot = notAfterSlot;
      _initializeHeader(
        result.ref.header,
        sizeOf<CvtSecureCommunicationDurableIdentityResultV1>(),
      );
      _check(
        cvtSecureCommunicationDurableIdentityRotate(request, result),
        'durable_identity_rotate',
      );
      final decoded = _decodeResult(result.ref);
      native.replaceFacts(decoded.facts, decoded.handle);
      return decoded.facts;
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  void _requireSupported(String operation) {
    if (!durableIdentitySupported) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: SecureCommunicationNativeException.unavailableCode,
      );
    }
  }

  static _FfiDurableIdentityHandle _requireNative(
    SecureCommunicationDurableIdentityHandle identity,
  ) {
    if (identity is! _FfiDurableIdentityHandle) {
      throw ArgumentError.value(identity, 'identity');
    }
    identity.requireActive();
    return identity;
  }

  static _FfiDurableIdentityHandle _adopt(_DecodedDurableIdentity decoded) {
    if (!_isValidHandle(decoded.handle)) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_identity_handle',
        code: 4,
      );
    }
    return _FfiDurableIdentityHandle(decoded.handle, decoded.facts);
  }

  static _DecodedDurableIdentity _decodeResult(
    CvtSecureCommunicationDurableIdentityResultV1 result,
  ) {
    _validateHeader(
      result.header,
      sizeOf<CvtSecureCommunicationDurableIdentityResultV1>(),
    );
    final facts = SecureCommunicationDurableIdentityFacts.fromNative(
      recoveryGeneration: result.recoveryGeneration,
      certificateSerial: result.certificateSerial,
      rootPublicKey: _copyArray(result.rootPublicKey),
      mlsLeafSignaturePublicKey: _copyArray(result.mlsLeafSignaturePublicKey),
      certificateHash: _copyArray(result.certificateHash),
    );
    return _DecodedDurableIdentity(result.identityHandle, facts);
  }

  static String _validateDirectoryPath(String value) {
    final encodedLength = _utf8Length(value);
    if (value.isEmpty ||
        value.contains('\u0000') ||
        encodedLength > 4096 ||
        !_isAbsolutePath(value) ||
        _hasControlCharacter(value)) {
      throw ArgumentError.value(value, 'directoryPath');
    }
    return value;
  }

  static int _utf8Length(String value) {
    try {
      return utf8.encode(value).length;
    } on FormatException {
      throw ArgumentError.value(value, 'directoryPath');
    }
  }

  static bool _isAbsolutePath(String value) {
    final isWindowsAbsolute =
        value.length >= 3 &&
        value.codeUnitAt(1) == 0x3a &&
        (value.codeUnitAt(2) == 0x5c || value.codeUnitAt(2) == 0x2f);
    return isWindowsAbsolute || value.startsWith('/') || value.startsWith('\\');
  }

  static bool _hasControlCharacter(String value) {
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit <= 0x1f || (codeUnit >= 0x7f && codeUnit <= 0x9f)) {
        return true;
      }
    }
    return false;
  }

  static void _validateWindow(int notBeforeSlot, int notAfterSlot) {
    SecureCommunicationLimits.requireUint64(notBeforeSlot, 'notBeforeSlot');
    SecureCommunicationLimits.requireUint64(notAfterSlot, 'notAfterSlot');
    if (notAfterSlot <= notBeforeSlot) {
      throw ArgumentError('Identity validity window is invalid.');
    }
  }

  static void _initializeHeader(
    CvtSecureCommunicationAbiHeader header,
    int size,
  ) {
    header
      ..structSize = size
      ..abiVersion = secureCommunicationDurableIdentityAbiVersion
      ..reserved = 0;
  }

  static void _validateHeader(
    CvtSecureCommunicationAbiHeader header,
    int expectedSize,
  ) {
    if (header.structSize != expectedSize ||
        header.abiVersion != secureCommunicationDurableIdentityAbiVersion ||
        header.reserved != 0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_identity_result_header',
        code: 4,
      );
    }
  }

  static Uint8List _copyArray(Array<Uint8> source) {
    final output = Uint8List(32);
    for (var index = 0; index < output.length; index += 1) {
      output[index] = source[index];
    }
    return output;
  }

  static bool _isValidHandle(int value) =>
      value > 0 && SecureCommunicationLimits.isValidUint64(value);

  static void _check(int code, String operation) {
    if (code != 0) {
      throw SecureCommunicationNativeException(
        operation: operation,
        code: code,
      );
    }
  }
}

final class _DecodedDurableIdentity {
  const _DecodedDurableIdentity(this.handle, this.facts);

  final int handle;
  final SecureCommunicationDurableIdentityFacts facts;
}

final class _FfiDurableIdentityHandle
    implements SecureCommunicationDurableIdentityHandle {
  _FfiDurableIdentityHandle(this._handle, this._facts) {
    if (!SecureCommunicationNativeDurableIdentityMixin._isValidHandle(
      _handle,
    )) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_identity_handle',
        code: 4,
      );
    }
    _finalizer.attach(this, _handle, detach: this);
  }

  static final Finalizer<int> _finalizer = Finalizer<int>(
    (handle) => _closeDurableIdentityHandle(handle, throwOnError: false),
  );

  int _handle;
  SecureCommunicationDurableIdentityFacts _facts;
  bool _disposed = false;
  int _leases = 0;

  @override
  SecureCommunicationDurableIdentityFacts get facts {
    requireActive();
    return _facts;
  }

  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        requireActive();
        return _handle;
      });

  @override
  Uint8List exportRootPublicKey() {
    requireActive();
    return _facts.rootPublicKey;
  }

  @override
  Uint8List exportCertificate() {
    requireActive();
    final output = _DurableIdentityBuffer(512);
    final outputLength = calloc<IntPtr>();
    final request = calloc<CvtSecureCommunicationIdentityExportRequestV1>();
    try {
      _initializeLegacyHeader(
        request.ref.header,
        sizeOf<CvtSecureCommunicationIdentityExportRequestV1>(),
      );
      request.ref
        ..handle = _handle
        ..output = output.pointer
        ..outputCapacity = output.length
        ..outputLength = outputLength;
      _checkLegacy(
        cvtSecureCommunicationIdentityExportCertificate(request),
        'durable_identity_export_certificate',
      );
      final length = outputLength.value;
      if (length <= 0 || length > output.length) {
        throw const SecureCommunicationNativeException(
          operation: 'durable_identity_certificate_length',
          code: 2,
        );
      }
      return Uint8List.fromList(output.bytes.sublist(0, length));
    } finally {
      output.dispose();
      calloc.free(outputLength);
      calloc.free(request);
    }
  }

  void replaceFacts(
    SecureCommunicationDurableIdentityFacts facts,
    int returnedHandle,
  ) {
    requireActive();
    if (returnedHandle != _handle) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_identity_handle_mismatch',
        code: 4,
      );
    }
    _facts = facts;
  }

  void requireActive() {
    if (_disposed || _handle == 0) {
      throw const SecureCommunicationNativeException(
        operation: 'durable_identity_handle',
        code: 9,
      );
    }
  }

  @override
  void dispose() {
    if (_handle == 0) return;
    _disposed = true;
    if (_leases != 0) return;
    _finalizer.detach(this);
    final handle = _handle;
    _handle = 0;
    try {
      _closeDurableIdentityHandle(handle, throwOnError: true);
    } on Object {
      _handle = handle;
      _finalizer.attach(this, handle, detach: this);
      rethrow;
    }
  }

  @override
  String toString() => 'DurableCommunicationIdentityHandle(<opaque>)';
}

void _closeDurableIdentityHandle(int handle, {required bool throwOnError}) {
  final request = calloc<CvtSecureCommunicationDurableIdentityRequestV1>();
  try {
    SecureCommunicationNativeDurableIdentityMixin._initializeHeader(
      request.ref.header,
      sizeOf<CvtSecureCommunicationDurableIdentityRequestV1>(),
    );
    request.ref.identityHandle = handle;
    final code = cvtSecureCommunicationDurableIdentityClose(request);
    if (throwOnError && code != 0) {
      throw SecureCommunicationNativeException(
        operation: 'durable_identity_close',
        code: code,
      );
    }
  } finally {
    calloc.free(request);
  }
}

void _initializeLegacyHeader(CvtSecureCommunicationAbiHeader header, int size) {
  header
    ..structSize = size
    ..abiVersion = 1
    ..reserved = 0;
}

void _checkLegacy(int code, String operation) {
  if (code != 0) {
    throw SecureCommunicationNativeException(operation: operation, code: code);
  }
}

final class _DurableIdentityBuffer {
  _DurableIdentityBuffer(int length)
    : length = length,
      pointer = calloc<Uint8>(math.max(1, length));

  factory _DurableIdentityBuffer.fromUtf8(String value) {
    final encoded = utf8.encode(value);
    final buffer = _DurableIdentityBuffer(encoded.length);
    buffer.bytes.setAll(0, encoded);
    return buffer;
  }

  final int length;
  final Pointer<Uint8> pointer;
  bool _disposed = false;

  Uint8List get bytes {
    if (_disposed) {
      throw StateError('Durable identity native buffer is disposed.');
    }
    return pointer.asTypedList(length);
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      cvtSecureCommunicationZero(pointer, length);
    } finally {
      calloc.free(pointer);
    }
  }
}
