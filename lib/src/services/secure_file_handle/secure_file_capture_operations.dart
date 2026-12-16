import 'package:path/path.dart' as path;

import 'secure_file_handle_models.dart';
import 'secure_file_handle_protocol.dart';
import 'secure_file_handle_state.dart';

final class SecureFileCaptureOperations {
  const SecureFileCaptureOperations(this._protocol, this._support);

  final SecureFileHandleProtocol _protocol;
  final Future<ToolboxSecureFileHandleSupport> Function() _support;

  Future<ToolboxSecureFileCapture> captureExisting({
    required String absolutePath,
    required int expectedLength,
    required String expectedSha256Hex,
  }) async {
    if (!path.isAbsolute(absolutePath) ||
        absolutePath.runes.length > 4096 ||
        path.basename(absolutePath).isEmpty ||
        expectedLength <= 0 ||
        expectedLength > SecureFileHandleProtocol.maximumFileBytes ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(expectedSha256Hex)) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure existing-file capture request is invalid.',
      );
    }
    if (await _support() != ToolboxSecureFileHandleSupport.supported) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure existing-file capture support is unavailable.',
      );
    }
    final response = await _protocol.invokeMap(
      'captureExisting',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'absolutePath': absolutePath,
        'expectedLength': expectedLength,
        'expectedSha256Hex': expectedSha256Hex,
      },
    );
    return _captureFromResponse(
      response,
      absolutePath: absolutePath,
      expectedLength: expectedLength,
      expectedSha256Hex: expectedSha256Hex,
      conflictMessage:
          'Secure existing file does not match its expected version.',
      failureMessage: 'Secure existing file could not be captured.',
      protocolMessage: 'Secure existing-file capture protocol changed.',
      identityMessage: 'Secure existing-file capture identity is invalid.',
    );
  }

  Future<ToolboxSecureFileCapture> captureExistingMetadata({
    required String absolutePath,
    required int expectedLength,
  }) async {
    if (!path.isAbsolute(absolutePath) ||
        absolutePath.runes.length > 4096 ||
        path.basename(absolutePath).isEmpty ||
        expectedLength < 0) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure existing-file metadata capture request is invalid.',
      );
    }
    if (await _support() != ToolboxSecureFileHandleSupport.supported) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure existing-file metadata capture support is unavailable.',
      );
    }
    final response = await _protocol.invokeMap(
      'captureExistingMetadata',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'absolutePath': absolutePath,
        'expectedLength': expectedLength,
      },
    );
    return _captureFromResponse(
      response,
      absolutePath: absolutePath,
      expectedLength: expectedLength,
      expectedSha256Hex: null,
      conflictMessage:
          'Secure existing file does not match its expected metadata.',
      failureMessage: 'Secure existing-file metadata could not be captured.',
      protocolMessage:
          'Secure existing-file metadata capture protocol changed.',
      identityMessage:
          'Secure existing-file metadata capture identity is invalid.',
    );
  }

  Future<ToolboxSecureFileRenameOutcome> renameCapturedNoReplace({
    required ToolboxSecureFileCapture capture,
    required String targetAbsolutePath,
  }) async {
    final ownedCapture = _requireOwnedCapture(capture);
    if (!path.isAbsolute(targetAbsolutePath) ||
        targetAbsolutePath.runes.length > 4096 ||
        path.dirname(targetAbsolutePath) !=
            path.dirname(capture.absolutePath) ||
        path.basename(targetAbsolutePath).isEmpty ||
        targetAbsolutePath == capture.absolutePath) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure captured-file rename request is invalid.',
      );
    }
    if (ownedCapture.isClosed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.closed,
        'Secure existing-file capture is closed.',
      );
    }
    final response = await _protocol.invokeMap(
      'renameCapturedNoReplace',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'captureId': ownedCapture.captureId,
        'targetAbsolutePath': targetAbsolutePath,
      },
    );
    _requireConsumedResponse(response, 'Secure captured-file rename');
    final consumed = response['consumed']! as bool;
    if (consumed) {
      ownedCapture.consume();
    }
    return switch (response['status']) {
      'renamed' when consumed => ToolboxSecureFileRenameOutcome.renamedDurable,
      'renamedIndeterminate' when consumed =>
        ToolboxSecureFileRenameOutcome.renamedIndeterminate,
      'conflict' when !consumed => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Secure captured-file destination is occupied.',
      ),
      'sourceChanged' when consumed =>
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.conflict,
          'Secure captured file changed before rename.',
        ),
      'rejected' => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure captured-file identity was rejected.',
      ),
      _ => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure captured-file rename is unavailable.',
      ),
    };
  }

  Future<ToolboxSecureFileUnlinkOutcome> unlinkCaptured({
    required ToolboxSecureFileCapture capture,
  }) async {
    final ownedCapture = _requireOwnedCapture(capture);
    if (ownedCapture.isClosed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.closed,
        'Secure existing-file capture is closed.',
      );
    }
    final response = await _protocol.invokeMap(
      'unlinkCaptured',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'captureId': ownedCapture.captureId,
      },
    );
    _requireConsumedResponse(response, 'Secure captured-file unlink');
    final consumed = response['consumed']! as bool;
    if (consumed) {
      ownedCapture.consume();
    }
    return switch (response['status']) {
      'unlinked' when consumed =>
        ToolboxSecureFileUnlinkOutcome.unlinkedDurable,
      'unlinkedIndeterminate' when consumed =>
        ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate,
      'sourceChanged' when consumed =>
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.conflict,
          'Secure captured file changed before unlink.',
        ),
      'rejected' => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure captured-file identity was rejected.',
      ),
      _ => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure captured-file unlink is unavailable.',
      ),
    };
  }

  Future<void> releaseCaptured(ToolboxSecureFileCapture capture) async {
    final ownedCapture = _requireOwnedCapture(capture);
    if (ownedCapture.isClosed) {
      return;
    }
    final response = await _protocol.invokeMap(
      'releaseCaptured',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'captureId': ownedCapture.captureId,
      },
    );
    SecureFileHandleProtocol.requireExactKeys(response, const <String>{
      'protocolVersion',
      'status',
    });
    if (SecureFileHandleProtocol.exactInt(response['protocolVersion']) !=
            SecureFileHandleProtocol.protocolVersion ||
        (response['status'] != 'released' &&
            response['status'] != 'alreadyClosed')) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure existing-file capture release is indeterminate.',
      );
    }
    ownedCapture.consume();
  }

  PlatformSecureFileCapture _captureFromResponse(
    Map<Object?, Object?> response, {
    required String absolutePath,
    required int expectedLength,
    required String? expectedSha256Hex,
    required String conflictMessage,
    required String failureMessage,
    required String protocolMessage,
    required String identityMessage,
  }) {
    SecureFileHandleProtocol.requireExactKeys(response, const <String>{
      'protocolVersion',
      'status',
      'captureId',
    });
    if (SecureFileHandleProtocol.exactInt(response['protocolVersion']) !=
        SecureFileHandleProtocol.protocolVersion) {
      throw ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        protocolMessage,
      );
    }
    final status = response['status'];
    if (status == 'conflict') {
      throw ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        conflictMessage,
      );
    }
    if (status != 'captured') {
      throw ToolboxSecureFileHandleException(
        status == 'rejected'
            ? ToolboxSecureFileHandleError.invalidInput
            : ToolboxSecureFileHandleError.unavailable,
        failureMessage,
      );
    }
    final captureId = response['captureId'];
    if (captureId is! String ||
        !SecureFileHandleProtocol.isOpaqueId(captureId)) {
      throw ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        identityMessage,
      );
    }
    return PlatformSecureFileCapture(
      protocol: _protocol,
      captureId: captureId,
      absolutePath: absolutePath,
      length: expectedLength,
      sha256Hex: expectedSha256Hex,
    );
  }

  void _requireConsumedResponse(
    Map<Object?, Object?> response,
    String operation,
  ) {
    SecureFileHandleProtocol.requireExactKeys(response, const <String>{
      'protocolVersion',
      'status',
      'consumed',
    });
    if (SecureFileHandleProtocol.exactInt(response['protocolVersion']) !=
        SecureFileHandleProtocol.protocolVersion) {
      throw ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        '$operation protocol changed.',
      );
    }
    if (response['consumed'] is! bool) {
      throw ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        '$operation response is invalid.',
      );
    }
  }

  PlatformSecureFileCapture _requireOwnedCapture(
    ToolboxSecureFileCapture capture,
  ) {
    if (capture is! PlatformSecureFileCapture ||
        capture.protocol.channel.name != _protocol.channel.name) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure existing-file capture is invalid.',
      );
    }
    return capture;
  }
}
