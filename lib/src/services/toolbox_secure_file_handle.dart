import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'secure_file_handle/secure_file_capture_operations.dart';
import 'secure_file_handle/secure_file_finalized_operations.dart';
import 'secure_file_handle/secure_file_handle_models.dart';
import 'secure_file_handle/secure_file_handle_protocol.dart';

export 'secure_file_handle/secure_file_handle_models.dart';

final class ToolboxPlatformSecureFileHandleProvider
    implements ToolboxSecureFileHandleProvider {
  const ToolboxPlatformSecureFileHandleProvider({
    @visibleForTesting this.supportedPlatformForTesting,
    @visibleForTesting MethodChannel? channelForTesting,
  }) : _channel = channelForTesting ?? _defaultChannel;

  static const int protocolVersion = SecureFileHandleProtocol.protocolVersion;
  static const int maximumChunkBytes =
      SecureFileHandleProtocol.maximumChunkBytes;
  static const int maximumFileBytes = SecureFileHandleProtocol.maximumFileBytes;
  static const MethodChannel _defaultChannel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/secure_file_handle',
  );

  @visibleForTesting
  final bool? supportedPlatformForTesting;
  final MethodChannel _channel;

  SecureFileHandleProtocol get _protocol => SecureFileHandleProtocol(_channel);

  SecureFileFinalizedOperations get _finalizedOperations =>
      SecureFileFinalizedOperations(_protocol, support);

  SecureFileCaptureOperations get _captureOperations =>
      SecureFileCaptureOperations(_protocol, support);

  @override
  Future<ToolboxSecureFileHandleSupport> support() async {
    final supportedPlatform =
        supportedPlatformForTesting ??
        (!kIsWeb &&
            (Platform.isAndroid || Platform.isIOS || Platform.isWindows));
    if (!supportedPlatform) {
      return ToolboxSecureFileHandleSupport.unsupportedPlatform;
    }
    final protocol = _protocol;
    final response = await protocol.invokeMap(
      'getCapabilities',
      <String, Object>{
        'protocolVersion': protocolVersion,
        'requestId': protocol.newRequestId(),
      },
    );
    SecureFileHandleProtocol.requireExactKeys(response, const <String>{
      'protocolVersion',
      'supported',
      'maximumChunkBytes',
      'maximumFileBytes',
    });
    if (SecureFileHandleProtocol.exactInt(response['protocolVersion']) !=
            protocolVersion ||
        response['supported'] != true ||
        SecureFileHandleProtocol.exactInt(response['maximumChunkBytes']) !=
            maximumChunkBytes ||
        SecureFileHandleProtocol.exactInt(response['maximumFileBytes']) !=
            maximumFileBytes) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle capability negotiation failed.',
      );
    }
    return ToolboxSecureFileHandleSupport.supported;
  }

  @override
  Future<ToolboxSecureFileHandleWriter> createExclusive({
    required String absolutePath,
    required int maximumBytes,
  }) {
    return _finalizedOperations.createExclusive(
      absolutePath: absolutePath,
      maximumBytes: maximumBytes,
    );
  }

  @override
  Future<ToolboxSecureFileRenameOutcome> renameFinalizedNoReplace({
    required ToolboxSecureFileHandleWriter writer,
    required String targetAbsolutePath,
  }) {
    return _finalizedOperations.renameFinalizedNoReplace(
      writer: writer,
      targetAbsolutePath: targetAbsolutePath,
    );
  }

  @override
  Future<void> releaseFinalized(ToolboxSecureFileHandleWriter writer) {
    return _finalizedOperations.releaseFinalized(writer);
  }

  @override
  Future<ToolboxSecureFileCapture> captureExisting({
    required String absolutePath,
    required int expectedLength,
    required String expectedSha256Hex,
  }) {
    return _captureOperations.captureExisting(
      absolutePath: absolutePath,
      expectedLength: expectedLength,
      expectedSha256Hex: expectedSha256Hex,
    );
  }

  @override
  Future<ToolboxSecureFileCapture> captureExistingMetadata({
    required String absolutePath,
    required int expectedLength,
  }) {
    return _captureOperations.captureExistingMetadata(
      absolutePath: absolutePath,
      expectedLength: expectedLength,
    );
  }

  @override
  Future<ToolboxSecureFileRenameOutcome> renameCapturedNoReplace({
    required ToolboxSecureFileCapture capture,
    required String targetAbsolutePath,
  }) {
    return _captureOperations.renameCapturedNoReplace(
      capture: capture,
      targetAbsolutePath: targetAbsolutePath,
    );
  }

  @override
  Future<ToolboxSecureFileUnlinkOutcome> unlinkCaptured({
    required ToolboxSecureFileCapture capture,
  }) {
    return _captureOperations.unlinkCaptured(capture: capture);
  }

  @override
  Future<void> releaseCaptured(ToolboxSecureFileCapture capture) {
    return _captureOperations.releaseCaptured(capture);
  }
}
