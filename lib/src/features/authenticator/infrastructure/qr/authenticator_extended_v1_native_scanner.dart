import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../application/authenticator_extended_v1_ports.dart';
import '../../domain/authenticator_extended_v1_import.dart';
import '../authenticator_extended_v1_repository.dart';
import '../otpauth/authenticator_native_otpauth_codec.dart';

/// Method-channel adapter for Android/iOS native QR scanners.
///
/// The platform contract returns an opaque native seed handle and metadata
/// bytes only. A raw URI, QR payload or seed string is rejected if it appears
/// in the response, so a legacy Flutter scanner cannot silently become a
/// production input path.
final class AuthenticatorExtendedV1NativeQrScanner
    implements AuthenticatorExtendedV1QrScannerPort {
  AuthenticatorExtendedV1NativeQrScanner({
    MethodChannel? channel,
    AuthenticatorNativeOtpAuthCodec? codec,
    @visibleForTesting
    CryptoNativeCredentialHandle Function(int handle)? credentialAdopter,
  }) : _channel = channel ?? const MethodChannel(_channelName),
       _codec = codec ?? const AuthenticatorNativeOtpAuthCodec(),
       // The public testing hook intentionally initializes a private field.
       // ignore: prefer_initializing_formals
       _credentialAdopter = credentialAdopter;

  static const String _channelName =
      'app.vocabulary.cipher_vault_toolbox/authenticator_qr';
  static const int _protocolVersion = 1;

  final MethodChannel _channel;
  final AuthenticatorNativeOtpAuthCodec _codec;
  final CryptoNativeCredentialHandle Function(int handle)? _credentialAdopter;
  bool _started = false;
  bool _scanInFlight = false;
  bool _stopRequested = false;
  bool _disposing = false;
  bool _disposed = false;
  Future<void>? _stopFuture;
  Future<void>? _disposeFuture;
  bool _supported =
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.android ||
          defaultTargetPlatform == TargetPlatform.iOS);

  @override
  bool get isSupported => _supported && !_disposed && !_disposing;

  Future<bool> refreshCapability() async {
    _requireActive();
    _supported = false;
    try {
      final response = await _channel.invokeMethod<Object?>('capabilities', {
        'protocolVersion': _protocolVersion,
      });
      final map = _asMap(response);
      _requireProtocol(map);
      _supported =
          !_disposed &&
          !_disposing &&
          map['supported'] == true &&
          map['returnsOpaqueHandle'] == true;
      return isSupported;
    } on Object {
      _supported = false;
      rethrow;
    }
  }

  @override
  Future<AuthenticatorExtendedV1ImportArtifact?> scan() async {
    final stopping = _stopFuture;
    if (stopping != null) await stopping;
    _requireActive();
    if (!isSupported) return null;
    if (_scanInFlight) {
      throw StateError('Authenticator scanner is already active.');
    }
    _scanInFlight = true;
    _started = true;
    _stopRequested = false;
    try {
      final response = await _channel.invokeMethod<Object?>('scan', {
        'protocolVersion': _protocolVersion,
        'qrOnly': true,
        'saveFrames': false,
      });
      if (response == null) return null;
      final map = _asMap(response);
      final seedHandleValue = map['seedHandle'];
      CryptoNativeCredentialHandle? credential;
      if (seedHandleValue is int && seedHandleValue > 0) {
        credential = (_credentialAdopter ?? _codec.adoptSeedHandle)(
          seedHandleValue,
        );
      }
      try {
        _rejectRawPayload(map);
        _requireProtocol(map);
        final status = map['status'];
        if (status == 'cancelled' || status == 'unsupported') return null;
        if (status != 'ok') {
          throw StateError('Native Authenticator scanner failed.');
        }
        if (credential == null) {
          throw const FormatException(
            'Native scanner returned no seed handle.',
          );
        }
        final metadataBytes = _asBytes(map['metadata']);
        try {
          if (_stopRequested || _disposing || _disposed) {
            return null;
          }
          final metadata = _codec.decodeMetadata(metadataBytes);
          final importId = _asImportId(map['importId']);
          final artifact = AuthenticatorExtendedV1ImportArtifact(
            importId: importId,
            metadata: metadata,
            seed: AuthenticatorExtendedV1NativeSeedHandle(credential),
          );
          credential = null;
          return artifact;
        } finally {
          wipeSensitiveBytes(metadataBytes);
        }
      } finally {
        credential?.dispose();
      }
    } finally {
      _started = false;
      _scanInFlight = false;
      _stopRequested = false;
    }
  }

  @override
  Future<void> stop() {
    if (_disposed) return Future<void>.value();
    final existing = _stopFuture;
    if (existing != null) return existing;
    if (!_started) return Future<void>.value();
    _stopRequested = true;
    late final Future<void> future;
    future = _requestStop().whenComplete(() {
      if (identical(_stopFuture, future)) _stopFuture = null;
    });
    _stopFuture = future;
    return future;
  }

  Future<void> _requestStop() async {
    await _channel.invokeMethod<void>('stop', {
      'protocolVersion': _protocolVersion,
    });
    _started = false;
  }

  @override
  Future<void> dispose() {
    final existing = _disposeFuture;
    if (existing != null) return existing;
    _disposing = true;
    final future = _disposeResources();
    _disposeFuture = future;
    return future;
  }

  Future<void> _disposeResources() async {
    Object? failure;
    StackTrace? failureStackTrace;
    try {
      try {
        await stop();
      } catch (error, stackTrace) {
        failure = error;
        failureStackTrace = stackTrace;
      }
      try {
        await _channel.invokeMethod<void>('dispose', {
          'protocolVersion': _protocolVersion,
        });
      } catch (error, stackTrace) {
        failure ??= error;
        failureStackTrace ??= stackTrace;
      }
    } finally {
      _disposed = true;
      _disposing = false;
      _supported = false;
    }
    if (failure != null) {
      Error.throwWithStackTrace(failure, failureStackTrace!);
    }
  }

  Map<Object?, Object?> _asMap(Object? value) {
    if (value is! Map) {
      throw const FormatException('Invalid scanner response.');
    }
    return Map<Object?, Object?>.from(value);
  }

  Uint8List _asBytes(Object? value) {
    if (value is Uint8List && value.length <= 16 * 1024) {
      return Uint8List.fromList(value);
    }
    if (value is List) {
      final bytes = value.whereType<int>().toList(growable: false);
      if (bytes.length == value.length && bytes.length <= 16 * 1024) {
        return Uint8List.fromList(bytes);
      }
    }
    throw const FormatException('Native scanner metadata is invalid.');
  }

  String _asImportId(Object? value) {
    if (value is! String ||
        value.isEmpty ||
        value.length > 128 ||
        !RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
      throw const FormatException('Native scanner import id is invalid.');
    }
    return value;
  }

  void _rejectRawPayload(Map<Object?, Object?> map) {
    for (final key in map.keys) {
      if (key is! String) {
        throw const FormatException('Invalid scanner response keys.');
      }
      final normalized = key.toLowerCase();
      if (normalized.contains('uri') ||
          normalized.contains('secret') ||
          normalized.contains('payload') ||
          normalized.contains('raw')) {
        throw const FormatException('Native scanner returned raw payload.');
      }
    }
  }

  void _requireProtocol(Map<Object?, Object?> map) {
    if (map['protocolVersion'] != _protocolVersion) {
      throw const FormatException('Native scanner protocol is invalid.');
    }
  }

  void _requireActive() {
    if (_disposed || _disposing) {
      throw StateError('Authenticator scanner is disposed.');
    }
  }
}

typedef AndroidAuthenticatorQrScanner = AuthenticatorExtendedV1NativeQrScanner;
typedef IosAuthenticatorQrScanner = AuthenticatorExtendedV1NativeQrScanner;
