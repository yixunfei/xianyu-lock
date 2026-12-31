import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../application/authenticator_extended_v1_ports.dart';
import '../../domain/authenticator_extended_v1_account.dart';
import '../../domain/authenticator_extended_v1_import.dart';
import '../../domain/authenticator_extended_v1_policy.dart';
import '../authenticator_extended_v1_repository.dart';

/// Takes ownership of the platform credential. Only the native codec can
/// borrow it for parsing. Neither the URI nor the seed crosses as Dart text.
final class AuthenticatorNativeUriHandle
    implements AuthenticatorExtendedV1CredentialHandle {
  AuthenticatorNativeUriHandle(CryptoNativeCredentialHandle credential)
    : _credential = credential;
  CryptoNativeCredentialHandle? _credential;
  @override
  bool get isDisposed => _credential == null;
  @override
  void dispose() {
    final handle = _credential;
    _credential = null;
    handle?.dispose();
  }
}

/// Production import adapter. URI parsing and seed creation happen in the
/// native core; this class decodes only the bounded metadata projection.
final class AuthenticatorNativeOtpAuthCodec
    implements AuthenticatorExtendedV1ImportPort {
  const AuthenticatorNativeOtpAuthCodec();

  CryptoNativeCredentialHandle adoptSeedHandle(int handle) {
    if (handle <= 0) {
      throw ArgumentError.value(handle, 'handle');
    }
    return CryptoNative.adoptNativeCredentialHandle(handle);
  }

  @override
  Future<AuthenticatorExtendedV1ImportArtifact?> parseProtectedUri({
    required AuthenticatorExtendedV1CredentialHandle protectedUri,
  }) async {
    if (protectedUri is! AuthenticatorNativeUriHandle ||
        protectedUri.isDisposed) {
      throw ArgumentError('A live protected URI is required.');
    }
    final nativeUri = protectedUri._credential!;
    late final CryptoNativeProtectedCredentialParseResult parsed;
    try {
      parsed = CryptoNative.parseAuthenticatorExtendedV1OtpAuth(nativeUri);
    } on CryptoNativeException catch (error) {
      throw AuthenticatorExtendedV1ImportException(_mapError(error));
    }
    try {
      final metadata = decodeMetadata(parsed.metadata);
      final seed = AuthenticatorExtendedV1NativeSeedHandle(parsed.credential);
      return AuthenticatorExtendedV1ImportArtifact(
        importId: _newImportId(),
        metadata: metadata,
        seed: seed,
      );
    } catch (_) {
      parsed.credential.dispose();
      rethrow;
    } finally {
      wipeSensitiveBytes(parsed.metadata);
    }
  }

  AuthenticatorExtendedV1ImportMetadata decodeMetadata(Uint8List bytes) {
    final reader = _Reader(bytes);
    final magic = reader.readBytes(4);
    if (magic[0] != 79 ||
        magic[1] != 65 ||
        magic[2] != 84 ||
        magic[3] != 49 ||
        reader.readU8() != 1) {
      throw const FormatException('Invalid native otpauth metadata.');
    }
    final type = _type(reader.readU8());
    final algorithm = _algorithm(reader.readU8());
    final digits = reader.readU8();
    final movingFactor = reader.readU64();
    final seedByteLength = reader.readU32();
    final issuerText = reader.readText(512);
    final accountName = reader.readText(512);
    final unknownCount = reader.readU8();
    if (unknownCount > 16) {
      throw const FormatException('Too many unknown otpauth parameters.');
    }
    final unknown = <String>[];
    for (var index = 0; index < unknownCount; index += 1) {
      final name = reader.readText(64);
      if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(name)) {
        throw const FormatException('Invalid unknown otpauth parameter.');
      }
      unknown.add(name);
    }
    reader.requireEnd();
    if (seedByteLength < authenticatorExtendedV1MinimumRfcSecretBytes ||
        seedByteLength > authenticatorExtendedV1MaximumBase32Utf8Bytes ||
        accountName.isEmpty) {
      throw const FormatException('Invalid native otpauth metadata.');
    }
    return AuthenticatorExtendedV1ImportMetadata(
      type: type,
      algorithm: algorithm,
      digits: digits,
      issuer: issuerText.isEmpty ? null : issuerText,
      accountName: accountName,
      periodSeconds: type == AuthenticatorExtendedV1Type.totp
          ? movingFactor
          : null,
      counter: type == AuthenticatorExtendedV1Type.hotp ? movingFactor : null,
      seedByteLength: seedByteLength,
      unknownParameterNames: List<String>.unmodifiable(unknown),
    );
  }

  AuthenticatorExtendedV1Type _type(int value) => switch (value) {
    0 => AuthenticatorExtendedV1Type.totp,
    1 => AuthenticatorExtendedV1Type.hotp,
    _ => throw const FormatException('Unsupported otpauth type.'),
  };

  AuthenticatorExtendedV1Algorithm _algorithm(int value) => switch (value) {
    0 => AuthenticatorExtendedV1Algorithm.sha1,
    1 => AuthenticatorExtendedV1Algorithm.sha256,
    2 => AuthenticatorExtendedV1Algorithm.sha512,
    _ => throw const FormatException('Unsupported otpauth algorithm.'),
  };

  AuthenticatorExtendedV1ImportError _mapError(CryptoNativeException error) =>
      switch (error.code) {
        2 => AuthenticatorExtendedV1ImportError.resourceLimit,
        3 => AuthenticatorExtendedV1ImportError.unsupported,
        9 => AuthenticatorExtendedV1ImportError.closed,
        _ => AuthenticatorExtendedV1ImportError.invalidInput,
      };
}

typedef AuthenticatorExtendedV1NativeOtpAuthCodec =
    AuthenticatorNativeOtpAuthCodec;

final class _Reader {
  _Reader(this._bytes);

  final Uint8List _bytes;
  int _offset = 0;

  int readU8() {
    if (_offset >= _bytes.length) {
      throw const FormatException('Truncated metadata.');
    }
    return _bytes[_offset++];
  }

  int readU32() {
    final value = _read(4);
    return ByteData.sublistView(value).getUint32(0, Endian.little);
  }

  int readU64() {
    final value = _read(8);
    final data = ByteData.sublistView(value);
    final low = data.getUint32(0, Endian.little);
    final high = data.getUint32(4, Endian.little);
    return low | (high << 32);
  }

  String readText(int maximumBytes) {
    final length = _read(2);
    final size = ByteData.sublistView(length).getUint16(0, Endian.little);
    if (size > maximumBytes) {
      throw const FormatException('Metadata text is too large.');
    }
    return utf8.decode(_read(size));
  }

  Uint8List readBytes(int length) => _read(length);

  Uint8List _read(int length) {
    if (length < 0 || _offset + length > _bytes.length) {
      throw const FormatException('Truncated metadata.');
    }
    final result = Uint8List.sublistView(_bytes, _offset, _offset + length);
    _offset += length;
    return result;
  }

  void requireEnd() {
    if (_offset != _bytes.length) {
      throw const FormatException('Trailing metadata bytes.');
    }
  }
}

String _newImportId() {
  final bytes = CryptoNative.randomBytes(16);
  try {
    return bytes.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
  } finally {
    wipeSensitiveBytes(bytes);
  }
}
