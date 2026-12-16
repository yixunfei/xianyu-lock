import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/services.dart';

import 'veracrypt_container_access.dart';

/// Opens stable Windows handles for fixed-length VeraCrypt container I/O.
final class MethodChannelVeraCryptContainerAccess {
  MethodChannelVeraCryptContainerAccess({MethodChannel? channel})
    : _channel = channel ?? const MethodChannel(channelName);

  static const String channelName =
      'app.vocabulary.cipher_vault_toolbox/veracrypt_container_access';
  static const int protocolVersion = 1;

  final MethodChannel _channel;

  Future<VeraCryptContainerAccessCapabilities> negotiate() async {
    final response = await _invokeMap('negotiate', const <String, Object?>{
      'protocolVersion': protocolVersion,
    });
    _requireProtocol(response);
    final maximumChunkBytes = response['maximumChunkBytes'];
    final platform = response['platform'];
    final identityKind = response['identityKind'];
    if (response['supported'] is! bool ||
        platform is! String ||
        maximumChunkBytes is! int ||
        maximumChunkBytes <= 0 ||
        identityKind is! String) {
      throw const VeraCryptContainerAccessException(
        'protocol_error',
        'The native capability response is malformed.',
      );
    }
    return VeraCryptContainerAccessCapabilities(
      supported: response['supported']! as bool,
      platform: platform,
      maximumChunkBytes: maximumChunkBytes,
      identityKind: identityKind,
    );
  }

  Future<VeraCryptContainerAccessLease> openExistingWritable(
    String absolutePath,
  ) async {
    if (absolutePath.isEmpty || absolutePath.contains('\u0000')) {
      throw const VeraCryptContainerAccessException(
        'unsafe_path',
        'A non-empty container path is required.',
      );
    }
    final capabilities = await negotiate();
    if (!capabilities.supported || capabilities.platform != 'windows') {
      throw const VeraCryptContainerAccessException(
        'unavailable',
        'Stable writable container access is unavailable.',
      );
    }
    final response = await _invokeMap('openExistingWritable', <String, Object?>{
      'protocolVersion': protocolVersion,
      'path': absolutePath,
    });
    _requireProtocol(response);
    final leaseId = response['leaseId'];
    final originalLength = response['length'];
    if (leaseId is! String ||
        leaseId.isEmpty ||
        originalLength is! int ||
        originalLength < 0) {
      throw const VeraCryptContainerAccessException(
        'protocol_error',
        'The native open response is malformed.',
      );
    }
    return _MethodChannelVeraCryptContainerAccessLease(
      channel: _channel,
      leaseId: leaseId,
      absolutePath: absolutePath,
      identity: _identity(response),
      originalLength: originalLength,
      maximumChunkBytes: capabilities.maximumChunkBytes,
    );
  }

  Future<Map<String, Object?>> _invokeMap(
    String method,
    Map<String, Object?> arguments,
  ) async {
    try {
      return _asMap(await _channel.invokeMethod<Object?>(method, arguments));
    } on MissingPluginException catch (error) {
      throw VeraCryptContainerAccessException(
        'unavailable',
        error.message ?? 'The native container channel is unavailable.',
      );
    } on PlatformException catch (error) {
      throw VeraCryptContainerAccessException(
        error.code,
        error.message ?? 'The native container operation failed.',
      );
    }
  }
}

final class _MethodChannelVeraCryptContainerAccessLease
    implements VeraCryptContainerAccessLease {
  _MethodChannelVeraCryptContainerAccessLease({
    required this._channel,
    required this._leaseId,
    required this.absolutePath,
    required this.identity,
    required this._originalLength,
    required this._maximumChunkBytes,
  });

  final MethodChannel _channel;
  final String _leaseId;
  final int _originalLength;
  final int _maximumChunkBytes;

  @override
  final String absolutePath;

  @override
  final VeraCryptContainerIdentity identity;

  bool _closed = false;
  Future<void>? _closeFuture;

  @override
  bool get isClosed => _closed;

  @override
  Future<int> length() async {
    final response = await _invokeLeaseMap('length');
    final value = response['length'];
    if (value is! int || value != _originalLength) {
      throw const VeraCryptContainerAccessException(
        'protocol_error',
        'The native length response is inconsistent.',
      );
    }
    return value;
  }

  @override
  Future<Uint8List> readAt(int offset, int length) async {
    _checkRange(offset, length, operation: 'read');
    if (length == 0) {
      return Uint8List(0);
    }
    final output = BytesBuilder(copy: false);
    var consumed = 0;
    while (consumed < length) {
      final chunkLength = _minimum(_maximumChunkBytes, length - consumed);
      final response = await _invokeLeaseMap('readAt', <String, Object?>{
        'offset': offset + consumed,
        'length': chunkLength,
      });
      final bytes = response['bytes'];
      if (bytes is! Uint8List || bytes.length != chunkLength) {
        throw const VeraCryptContainerAccessException(
          'protocol_error',
          'The native read response is malformed.',
        );
      }
      output.add(bytes);
      consumed += chunkLength;
    }
    return output.takeBytes();
  }

  @override
  Future<void> writeAt(int offset, Uint8List bytes) async {
    _checkRange(offset, bytes.length, operation: 'write');
    var consumed = 0;
    while (consumed < bytes.length) {
      final chunkLength = _minimum(_maximumChunkBytes, bytes.length - consumed);
      final chunk = Uint8List.sublistView(
        bytes,
        consumed,
        consumed + chunkLength,
      );
      final response = await _invokeLeaseMap('writeAt', <String, Object?>{
        'offset': offset + consumed,
        'bytes': chunk,
      });
      if (response['writtenBytes'] != chunkLength) {
        throw const VeraCryptContainerAccessException(
          'protocol_error',
          'The native write response is malformed.',
        );
      }
      consumed += chunkLength;
    }
  }

  @override
  Future<void> flush() async {
    await _invokeLeaseMap('flush');
  }

  @override
  Future<VeraCryptContainerAccessState> captureState() async {
    final response = await _invokeLeaseMap('identity');
    final currentIdentity = _identity(response);
    if (currentIdentity != identity) {
      throw const VeraCryptContainerAccessException(
        'identity_changed',
        'The native container identity changed.',
      );
    }
    final currentLength = response['length'];
    final modifiedMicrosUtc = response['modifiedMicrosUtc'];
    if (currentLength is! int ||
        currentLength != _originalLength ||
        modifiedMicrosUtc is! int) {
      throw const VeraCryptContainerAccessException(
        'protocol_error',
        'The native container state is malformed.',
      );
    }
    return VeraCryptContainerAccessState(
      identity: currentIdentity,
      length: currentLength,
      modifiedMicrosUtc: modifiedMicrosUtc,
    );
  }

  @override
  Future<VeraCryptContainerIdentity> verifyIdentity() async {
    return (await captureState()).identity;
  }

  @override
  Future<void> close() {
    final existing = _closeFuture;
    if (existing != null) {
      return existing;
    }
    _closed = true;
    final future = _invokeMapAllowClosed('close').then<void>((_) {});
    _closeFuture = future;
    return future;
  }

  Future<Map<String, Object?>> _invokeLeaseMap(
    String method, [
    Map<String, Object?> fields = const <String, Object?>{},
  ]) {
    if (_closed) {
      throw StateError('The VeraCrypt container access lease is closed.');
    }
    return _invokeMap(method, fields);
  }

  Future<Map<String, Object?>> _invokeMapAllowClosed(String method) =>
      _invokeMap(method, const <String, Object?>{});

  Future<Map<String, Object?>> _invokeMap(
    String method,
    Map<String, Object?> fields,
  ) async {
    try {
      final response = _asMap(
        await _channel.invokeMethod<Object?>(method, <String, Object?>{
          'protocolVersion':
              MethodChannelVeraCryptContainerAccess.protocolVersion,
          'leaseId': _leaseId,
          ...fields,
        }),
      );
      _requireProtocol(response);
      return response;
    } on MissingPluginException catch (error) {
      throw VeraCryptContainerAccessException(
        'unavailable',
        error.message ?? 'The native container channel is unavailable.',
      );
    } on PlatformException catch (error) {
      throw VeraCryptContainerAccessException(
        error.code,
        error.message ?? 'The native container operation failed.',
      );
    }
  }

  void _checkRange(int offset, int byteCount, {required String operation}) {
    if (_closed) {
      throw StateError('The VeraCrypt container access lease is closed.');
    }
    if (offset < 0 ||
        byteCount < 0 ||
        offset > _originalLength ||
        byteCount > _originalLength - offset) {
      throw RangeError(
        'The $operation range crosses the fixed container boundary.',
      );
    }
  }
}

Map<String, Object?> _asMap(Object? value) {
  if (value is! Map) {
    throw const VeraCryptContainerAccessException(
      'protocol_error',
      'The native container response is not a map.',
    );
  }
  return value.map<String, Object?>(
    (key, value) => MapEntry(key.toString(), value),
  );
}

void _requireProtocol(Map<String, Object?> response) {
  if (response['protocolVersion'] !=
      MethodChannelVeraCryptContainerAccess.protocolVersion) {
    throw const VeraCryptContainerAccessException(
      'protocol_error',
      'The native container protocol version does not match.',
    );
  }
}

VeraCryptContainerIdentity _identity(Map<String, Object?> response) {
  final volumeSerial = response['volumeSerial'];
  final fileIndex = response['fileIndex'];
  final validVolume =
      volumeSerial is String &&
      RegExp(r'^[0-9a-f]{16}$').hasMatch(volumeSerial);
  final validIndex =
      fileIndex is String && RegExp(r'^[0-9a-f]{32}$').hasMatch(fileIndex);
  if (!validVolume || !validIndex) {
    throw const VeraCryptContainerAccessException(
      'protocol_error',
      'The native container identity is malformed.',
    );
  }
  return VeraCryptContainerIdentity(
    volumeSerial: volumeSerial,
    fileIndex: fileIndex,
  );
}

int _minimum(int left, int right) => left < right ? left : right;
