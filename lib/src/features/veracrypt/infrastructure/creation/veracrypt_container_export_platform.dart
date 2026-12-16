import 'package:flutter/services.dart';

final class VeraCryptContainerExportPlatform {
  VeraCryptContainerExportPlatform({MethodChannel? channel})
    : _channel = channel ?? const MethodChannel(_channelName);

  static const String _channelName =
      'app.vocabulary.cipher_vault_toolbox/veracrypt_workspace';
  static const int _protocolVersion = 1;

  final MethodChannel _channel;

  Future<bool> exportContainer({
    required String sourcePath,
    required String fileName,
  }) async {
    final value = await _channel.invokeMethod<Object?>('exportContainer', {
      'protocolVersion': _protocolVersion,
      'sourcePath': sourcePath,
      'fileName': fileName,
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
