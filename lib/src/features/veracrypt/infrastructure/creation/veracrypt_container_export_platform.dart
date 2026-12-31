import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

final class VeraCryptContainerExportPlatform {
  VeraCryptContainerExportPlatform({MethodChannel? channel})
    : _channel = channel ?? const MethodChannel(_channelName);

  static const String _channelName =
      'app.vocabulary.cipher_vault_toolbox/veracrypt_workspace';
  static const int _protocolVersion = 1;

  final MethodChannel _channel;

  Future<void> cancelExport(String sourcePath) async {
    try {
      await _channel
          .invokeMethod<void>('cancelExport', {
            'protocolVersion': _protocolVersion,
            'sourcePath': sourcePath,
          })
          .timeout(const Duration(seconds: 2));
    } on Object {
      // System pickers may not support cancellation. Never infer success.
    }
  }

  Future<bool> exportContainer({
    required String sourcePath,
    required String fileName,
    Duration timeout = const Duration(seconds: 60),
  }) async {
    final value = await _channel.invokeMethod<Object?>('exportContainer', {
      'protocolVersion': _protocolVersion,
      'sourcePath': sourcePath,
      'fileName': fileName,
      if (defaultTargetPlatform == TargetPlatform.android)
        'timeoutMillis': timeout.inMilliseconds,
    });
    if (value is! Map || value['exported'] is! bool) {
      throw PlatformException(
        code: 'export_invalid_response',
        message: 'Container export did not return an outcome.',
      );
    }
    return value['exported'] == true;
  }
}
