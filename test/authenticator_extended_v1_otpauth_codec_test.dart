import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/otpauth/authenticator_native_otpauth_codec.dart';
import 'package:cipher_vault_toolbox/src/features/authenticator/domain/authenticator_extended_v1_account.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  test('native protected URI is borrowed and disposed exactly once', () async {
    const codec = AuthenticatorNativeOtpAuthCodec();
    final handle = AuthenticatorNativeUriHandle(
      createNativeTestCredential(
        'otpauth://totp/Example:demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example',
      ),
    );
    try {
      final result = await codec.parseProtectedUri(protectedUri: handle);
      expect(result?.metadata.accountName, 'demo');
      result?.dispose();
      expect(handle.isDisposed, isFalse);
    } finally {
      handle.dispose();
    }
    expect(handle.isDisposed, isTrue);
    await expectLater(
      codec.parseProtectedUri(protectedUri: handle),
      throwsArgumentError,
    );
  });
  test('decodes bounded native TOTP metadata projection', () {
    final bytes = _metadata(
      type: 0,
      algorithm: 1,
      digits: 8,
      movingFactor: 45,
      seedBytes: 20,
      issuer: 'Example',
      account: 'alice@example.test',
      unknown: const <String>['foo'],
    );
    final metadata = const AuthenticatorNativeOtpAuthCodec().decodeMetadata(
      bytes,
    );

    expect(metadata.type, AuthenticatorExtendedV1Type.totp);
    expect(metadata.algorithm, AuthenticatorExtendedV1Algorithm.sha256);
    expect(metadata.digits, 8);
    expect(metadata.periodSeconds, 45);
    expect(metadata.issuer, 'Example');
    expect(metadata.accountName, 'alice@example.test');
    expect(metadata.unknownParameterNames, const <String>['foo']);
  });

  test('rejects trailing native metadata and invalid magic', () {
    final bytes = Uint8List.fromList(<int>[
      ..._metadata(
        type: 1,
        algorithm: 2,
        digits: 6,
        movingFactor: 7,
        seedBytes: 20,
        issuer: '',
        account: 'token',
        unknown: const <String>[],
      ),
      0x01,
    ]);
    expect(
      () => const AuthenticatorNativeOtpAuthCodec().decodeMetadata(bytes),
      throwsFormatException,
    );
    bytes[0] = 0;
    expect(
      () => const AuthenticatorNativeOtpAuthCodec().decodeMetadata(bytes),
      throwsFormatException,
    );
  });
}

Uint8List _metadata({
  required int type,
  required int algorithm,
  required int digits,
  required int movingFactor,
  required int seedBytes,
  required String issuer,
  required String account,
  required List<String> unknown,
}) {
  final output = <int>[0x4f, 0x41, 0x54, 0x31, 1, type, algorithm, digits];
  final factor = ByteData(8)..setUint64(0, movingFactor, Endian.little);
  output.addAll(factor.buffer.asUint8List());
  final seed = ByteData(4)..setUint32(0, seedBytes, Endian.little);
  output.addAll(seed.buffer.asUint8List());
  _text(output, issuer);
  _text(output, account);
  output.add(unknown.length);
  for (final value in unknown) {
    _text(output, value);
  }
  return Uint8List.fromList(output);
}

void _text(List<int> output, String value) {
  final bytes = Uint8List.fromList(utf8.encode(value));
  final length = ByteData(2)..setUint16(0, bytes.length, Endian.little);
  output.addAll(length.buffer.asUint8List());
  output.addAll(bytes);
}
