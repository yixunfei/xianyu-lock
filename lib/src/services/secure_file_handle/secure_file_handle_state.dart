import 'dart:typed_data';

import 'secure_file_handle_models.dart';
import 'secure_file_handle_protocol.dart';

final class PlatformSecureFileCapture implements ToolboxSecureFileCapture {
  PlatformSecureFileCapture({
    required this.protocol,
    required this.captureId,
    required this.absolutePath,
    required this.length,
    required this.sha256Hex,
  });

  final SecureFileHandleProtocol protocol;
  final String captureId;
  bool _closed = false;

  @override
  final String absolutePath;

  @override
  final int length;

  @override
  final String? sha256Hex;

  @override
  bool get isClosed => _closed;

  void consume() {
    _closed = true;
  }
}

final class PlatformSecureFileHandleWriter
    implements ToolboxSecureFileHandleWriter {
  PlatformSecureFileHandleWriter({
    required this.protocol,
    required this.handleId,
    required this.absolutePath,
    required this.maximumBytes,
  });

  final SecureFileHandleProtocol protocol;
  final String handleId;
  final int maximumBytes;

  int _offset = 0;
  bool _closed = false;
  String? _sealedId;
  bool _sealConsumed = false;

  String? get sealedId => _sealedId;
  bool get sealConsumed => _sealConsumed;

  @override
  final String absolutePath;

  @override
  int get offset => _offset;

  @override
  bool get isClosed => _closed;

  @override
  Future<void> write(Uint8List bytes, {int start = 0, int? end}) async {
    _requireOpen();
    final resolvedEnd = end ?? bytes.length;
    if (start < 0 ||
        resolvedEnd <= start ||
        resolvedEnd > bytes.length ||
        resolvedEnd - start > SecureFileHandleProtocol.maximumChunkBytes ||
        _offset > maximumBytes - (resolvedEnd - start)) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure file-handle chunk is invalid.',
      );
    }
    final chunk = start == 0 && resolvedEnd == bytes.length
        ? bytes
        : Uint8List.sublistView(bytes, start, resolvedEnd);
    final response = await _invoke('write', <String, Object>{
      'protocolVersion': SecureFileHandleProtocol.protocolVersion,
      'requestId': protocol.newRequestId(),
      'handleId': handleId,
      'offset': _offset,
      'bytes': chunk,
    });
    _requireResponseKeys(response, const <String>{
      'protocolVersion',
      'status',
      'writtenBytes',
    });
    final writtenBytes = response['writtenBytes'];
    if (writtenBytes is! int ||
        writtenBytes < 0 ||
        writtenBytes > chunk.length) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle write progress is invalid.',
      );
    }
    if (response['status'] == 'written' && writtenBytes == chunk.length) {
      _offset += writtenBytes;
      return;
    }
    _offset += writtenBytes;
    throw const ToolboxSecureFileHandleException(
      ToolboxSecureFileHandleError.writeFailed,
      'Secure file-handle chunk write failed.',
    );
  }

  @override
  Future<void> finalize({required int expectedLength}) async {
    _requireOpen();
    if (expectedLength != _offset ||
        expectedLength <= 0 ||
        expectedLength > maximumBytes) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.invalidInput,
        'Secure file-handle final length is invalid.',
      );
    }
    try {
      final response = await _invoke('finalize', <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': protocol.newRequestId(),
        'handleId': handleId,
        'expectedLength': expectedLength,
      });
      _requireResponseKeys(response, const <String>{
        'protocolVersion',
        'status',
        'length',
        'sealedId',
      });
      final sealedId = response['sealedId'];
      if (response['status'] != 'finalized' ||
          response['length'] != expectedLength ||
          sealedId is! String ||
          !SecureFileHandleProtocol.isOpaqueId(sealedId)) {
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.writeFailed,
          'Secure file-handle finalization failed.',
        );
      }
      _sealedId = sealedId;
    } finally {
      _closed = true;
    }
  }

  @override
  Future<void> abort() async {
    if (_closed) {
      return;
    }
    _closed = true;
    try {
      final response = await _invoke('abort', <String, Object>{
        'protocolVersion': SecureFileHandleProtocol.protocolVersion,
        'requestId': protocol.newRequestId(),
        'handleId': handleId,
      });
      _requireResponseKeys(response, const <String>{
        'protocolVersion',
        'status',
      });
      if (response['status'] != 'aborted' &&
          response['status'] != 'alreadyClosed') {
        throw const ToolboxSecureFileHandleException(
          ToolboxSecureFileHandleError.unavailable,
          'Secure file-handle abort is indeterminate.',
        );
      }
    } on ToolboxSecureFileHandleException {
      rethrow;
    } on Object {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle abort is indeterminate.',
      );
    }
  }

  Future<Map<Object?, Object?>> invokeOwned(
    String method,
    Map<String, Object> arguments,
  ) {
    return _invoke(method, arguments);
  }

  void requireResponseKeys(Map<Object?, Object?> value, Set<String> expected) {
    _requireResponseKeys(value, expected);
  }

  void consumeSeal() {
    _sealConsumed = true;
    _sealedId = null;
  }

  Future<Map<Object?, Object?>> _invoke(
    String method,
    Map<String, Object> arguments,
  ) {
    return protocol.invokeMap(method, arguments);
  }

  void _requireResponseKeys(Map<Object?, Object?> value, Set<String> expected) {
    if (value.length != expected.length ||
        value.keys.any((key) => key is! String || !expected.contains(key)) ||
        value['protocolVersion'] != SecureFileHandleProtocol.protocolVersion) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.unavailable,
        'Secure file-handle response schema is invalid.',
      );
    }
  }

  void _requireOpen() {
    if (_closed) {
      throw const ToolboxSecureFileHandleException(
        ToolboxSecureFileHandleError.closed,
        'Secure file-handle is closed.',
      );
    }
  }
}
