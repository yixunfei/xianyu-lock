import 'package:path/path.dart' as path;

import 'secure_file_handle_models.dart';
import 'secure_file_handle_protocol.dart';
import 'secure_file_handle_state.dart';

final class SecureFileFinalizedOperations {
  const SecureFileFinalizedOperations(this._protocol, this._support);

  final SecureFileHandleProtocol _protocol;
  final Future<ToolboxSecureFileHandleSupport> Function() _support;

  Future<ToolboxSecureFileHandleWriter> createExclusive({
    required String absolutePath,
    required int maximumBytes,
  }) async {
    if (!path.isAbsolute(absolutePath) ||
        absolutePath.runes.length > 4096 ||
        maximumBytes <= 0 ||
        maximumBytes > SecureFileHandleProtocol.maximumFileBytes) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure file-handle request is invalid.',
      );
    }
    if (await _support() != ToolboxSecureFileHandleSupport.supported) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle support is unavailable.',
      );
    }
    final response = await _protocol.invokeMap(
      'createExclusive',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'absolutePath': absolutePath,
        'maximumBytes': maximumBytes,
      },
    );
    SecureFileHandleProtocol.requireExactKeys(response, const <String>{
      'protocolVersion',
      'status',
      'handleId',
    });
    if (SecureFileHandleProtocol.exactInt(response['protocolVersion']) !=
        SecureFileHandleProtocol.protocolVersion) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle protocol changed.',
      );
    }
    final status = response['status'];
    if (status == 'conflict') {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Secure file-handle path is occupied.',
      );
    }
    if (status != 'opened') {
      throw ToolboxSecureFileHandleException(
        status == 'rejected'
            ? ToolboxSecureFileHandleError.invalidInput
            : ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle could not be opened.',
      );
    }
    final handleId = response['handleId'];
    if (handleId is! String || !SecureFileHandleProtocol.isOpaqueId(handleId)) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle identity is invalid.',
      );
    }
    return PlatformSecureFileHandleWriter(
      protocol: _protocol,
      handleId: handleId,
      absolutePath: absolutePath,
      maximumBytes: maximumBytes,
    );
  }

  Future<ToolboxSecureFileRenameOutcome> renameFinalizedNoReplace({
    required ToolboxSecureFileHandleWriter writer,
    required String targetAbsolutePath,
  }) async {
    final ownedWriter = _requireOwnedWriter(writer);
    if (!path.isAbsolute(targetAbsolutePath) ||
        targetAbsolutePath.runes.length > 4096 ||
        path.dirname(targetAbsolutePath) != path.dirname(writer.absolutePath) ||
        path.basename(targetAbsolutePath).isEmpty ||
        targetAbsolutePath == writer.absolutePath) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure finalized-file rename request is invalid.',
      );
    }
    final sealedId = ownedWriter.sealedId;
    if (!ownedWriter.isClosed || sealedId == null || ownedWriter.sealConsumed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.closed,
        'Secure finalized-file identity is closed.',
      );
    }
    final response = await ownedWriter.invokeOwned(
      'renameFinalizedNoReplace',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'sealedId': sealedId,
        'targetAbsolutePath': targetAbsolutePath,
      },
    );
    ownedWriter.requireResponseKeys(response, const <String>{
      'protocolVersion',
      'status',
      'consumed',
    });
    final consumed = response['consumed'];
    if (consumed is! bool) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure finalized-file rename response is invalid.',
      );
    }
    if (consumed) {
      ownedWriter.consumeSeal();
    }
    return switch (response['status']) {
      'renamed' when consumed => ToolboxSecureFileRenameOutcome.renamedDurable,
      'renamedIndeterminate' when consumed =>
        ToolboxSecureFileRenameOutcome.renamedIndeterminate,
      'conflict' when !consumed => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.conflict,
        'Secure finalized-file destination is occupied.',
      ),
      'rejected' => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure finalized-file identity was rejected.',
      ),
      _ => throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure finalized-file rename is unavailable.',
      ),
    };
  }

  Future<void> releaseFinalized(ToolboxSecureFileHandleWriter writer) async {
    final ownedWriter = _requireOwnedWriter(writer);
    final sealedId = ownedWriter.sealedId;
    if (sealedId == null || ownedWriter.sealConsumed) {
      return;
    }
    if (!ownedWriter.isClosed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure finalized-file writer is still open.',
      );
    }
    final response = await ownedWriter.invokeOwned(
      'releaseFinalized',
      <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': _protocol.newRequestId(),
        'sealedId': sealedId,
      },
    );
    ownedWriter.requireResponseKeys(response, const <String>{
      'protocolVersion',
      'status',
    });
    if (response['status'] != 'released' &&
        response['status'] != 'alreadyClosed') {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure finalized-file release is indeterminate.',
      );
    }
    ownedWriter.consumeSeal();
  }

  PlatformSecureFileHandleWriter _requireOwnedWriter(
    ToolboxSecureFileHandleWriter writer,
  ) {
    if (writer is! PlatformSecureFileHandleWriter ||
        writer.protocol.channel.name != _protocol.channel.name) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure finalized-file writer is invalid.',
      );
    }
    return writer;
  }
}
