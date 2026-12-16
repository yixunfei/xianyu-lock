import 'dart:convert';
import 'dart:math' as math;

import '../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:flutter/services.dart';

import 'secure_file_handle_models.dart';

final class SecureFileHandleProtocol {
  const SecureFileHandleProtocol(this.channel);

  static const int protocolVersion = 1;
  static const int maximumChunkBytes = 64 * 1024;
  static const int maximumFileBytes = 16 * 1024 * 1024;
  static final math.Random _secureRandom = CryptoNativeRandom();

  final MethodChannel channel;

  Future<Map<Object?, Object?>> invokeMap(
    String method,
    Map<String, Object> arguments,
  ) async {
    try {
      final response = await channel.invokeMethod<Object?>(method, arguments);
      if (response is! Map<Object?, Object?>) {
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.unavailable,
          'Secure file-handle response is invalid.',
        );
      }
      return response;
    } on ToolboxSecureFileHandleException {
      rethrow;
    } on MissingPluginException {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle plugin is unavailable.',
      );
    } on PlatformException {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle platform operation failed.',
      );
    }
  }

  String newRequestId() {
    final bytes = Uint8List(16);
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = _secureRandom.nextInt(256);
    }
    try {
      return base64UrlEncode(bytes).replaceAll('=', '');
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  static bool isOpaqueId(String value) =>
      value.length >= 22 &&
      value.length <= 128 &&
      RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value);

  static int? exactInt(Object? value) =>
      value is int && value >= 0 ? value : null;

  static void requireExactKeys(
    Map<Object?, Object?> value,
    Set<String> expected,
  ) {
    if (value.length != expected.length ||
        value.keys.any((key) => key is! String || !expected.contains(key))) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle response schema is invalid.',
      );
    }
  }
}
