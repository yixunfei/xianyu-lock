import 'package:flutter/services.dart';

import 'file_crypto_page_dependencies.dart';
import '../../../core/io/document_source_failure.dart';

const String fileCryptoAndroidContentUriChannelName =
    'app.vocabulary.cipher_vault_toolbox/file_crypto_content_uri';
const int _fileCryptoAndroidContentUriProtocolVersion = 1;
const Duration _fileCryptoAndroidContentUriCleanupTimeout = Duration(
  seconds: 2,
);

@visibleForTesting
Duration fileCryptoContentUriTimeoutForBytes(int bytes) {
  if (bytes <= 0) {
    throw ArgumentError.value(bytes, 'bytes');
  }
  const minimum = Duration(minutes: 2);
  const maximum = Duration(minutes: 45);
  const minimumBytesPerSecond = 256 * 1024;
  const setupAllowanceSeconds = 30;
  final transferSeconds =
      (bytes + minimumBytesPerSecond - 1) ~/ minimumBytesPerSecond;
  final estimated = Duration(seconds: transferSeconds + setupAllowanceSeconds);
  if (estimated < minimum) return minimum;
  if (estimated > maximum) return maximum;
  return estimated;
}

final class FileCryptoAndroidMaterializedSource {
  const FileCryptoAndroidMaterializedSource({
    required this.path,
    required this.length,
  });

  final String path;
  final int length;

  Future<void> dispose() async {
    await (await fileCryptoTempSession()).deleteOwnedFile(path);
  }
}

final class FileCryptoAndroidContentUriMaterializer {
  FileCryptoAndroidContentUriMaterializer({MethodChannel? channel})
    : _channel =
          channel ??
          const MethodChannel(fileCryptoAndroidContentUriChannelName);

  final MethodChannel _channel;
  static int _requestSequence = 0;

  Future<FileCryptoAndroidMaterializedSource> materialize({
    required String uri,
    required int declaredBytes,
    required int maximumBytes,
    required bool Function() isCancelled,
    required Future<void> whenCancelled,
  }) async {
    if (uri.length > 4096 ||
        Uri.tryParse(uri)?.scheme.toLowerCase() != 'content' ||
        declaredBytes < 0 ||
        maximumBytes <= 0) {
      throw DocumentSourceFailure.invalidSelection;
    }
    if (declaredBytes > maximumBytes) {
      throw DocumentSourceFailure.tooLarge;
    }
    _throwIfCancelled(isCancelled);
    final ToolboxCryptoTempSessionLease lease;
    try {
      lease = await fileCryptoTempSession();
    } on Object {
      throw DocumentSourceFailure.cacheUnavailable;
    }
    _throwIfCancelled(isCancelled);
    final String targetPath;
    try {
      targetPath = await lease.newOpaqueTarget();
    } on Object {
      throw DocumentSourceFailure.cacheUnavailable;
    }
    _throwIfCancelled(isCancelled);
    final requestId = _nextRequestId();
    final timeout = fileCryptoContentUriTimeoutForBytes(
      declaredBytes > 0 ? declaredBytes : maximumBytes,
    );
    try {
      final response = _invokeMaterialize(
        requestId: requestId,
        uri: uri,
        targetPath: targetPath,
        maximumBytes: maximumBytes,
        expectedBytes: declaredBytes > 0 ? declaredBytes : null,
      );
      final outcome = await Future.any<_ContentUriOutcome>([
        response.then<_ContentUriOutcome>(_ContentUriResponse.new),
        whenCancelled.then<_ContentUriOutcome>(
          (_) => const _ContentUriCancelled(),
        ),
        Future<void>.delayed(timeout)
            .then<_ContentUriOutcome>((_) => const _ContentUriTimedOut()),
      ]);
      if (outcome is _ContentUriCancelled) {
        await _cancelBounded(requestId);
        throw const ToolboxSecurityWorkCancelledException();
      }
      if (outcome is _ContentUriTimedOut) {
        await _cancelBounded(requestId);
        _throwIfCancelled(isCancelled);
        throw DocumentSourceFailure.readTimedOut;
      }
      _throwIfCancelled(isCancelled);
      return await _validateResponse(
        (outcome as _ContentUriResponse).value,
        requestId: requestId,
        targetPath: targetPath,
        maximumBytes: maximumBytes,
        expectedBytes: declaredBytes > 0 ? declaredBytes : null,
        isCancelled: isCancelled,
      );
    } catch (error, stackTrace) {
      try {
        await lease.deleteOwnedFile(targetPath);
      } on Object {
        // The native cancellation path also owns partial-file cleanup.
      }
      if (error is PlatformException || error is MissingPluginException) {
        Error.throwWithStackTrace(DocumentSourceFailure.readFailed, stackTrace);
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<Object?> _invokeMaterialize({
    required int requestId,
    required String uri,
    required String targetPath,
    required int maximumBytes,
    required int? expectedBytes,
  }) => _channel.invokeMethod<Object?>('materialize', {
    'protocolVersion': _fileCryptoAndroidContentUriProtocolVersion,
    'requestId': requestId,
    'uri': uri,
    'targetPath': targetPath,
    'maxBytes': maximumBytes,
    'expectedBytes': expectedBytes,
  });

  Future<FileCryptoAndroidMaterializedSource> _validateResponse(
    Object? value, {
    required int requestId,
    required String targetPath,
    required int maximumBytes,
    required int? expectedBytes,
    required bool Function() isCancelled,
  }) async {
    if (value is! Map ||
        !setEquals<Object?>(value.keys.toSet(), const <Object?>{
          'protocolVersion',
          'requestId',
          'status',
          'path',
          'length',
        }) ||
        value['protocolVersion'] is! int ||
        value['protocolVersion'] !=
            _fileCryptoAndroidContentUriProtocolVersion ||
        value['requestId'] is! int ||
        value['requestId'] != requestId) {
      throw DocumentSourceFailure.invalidSelection;
    }
    final status = value['status'];
    switch (status) {
      case 'cancelled':
        throw const ToolboxSecurityWorkCancelledException();
      case 'permissionDenied':
        throw DocumentSourceFailure.documentAccessDenied;
      case 'readFailed':
        throw DocumentSourceFailure.readFailed;
      case 'cacheUnavailable':
        throw DocumentSourceFailure.cacheUnavailable;
      case 'empty':
        throw DocumentSourceFailure.empty;
      case 'invalid':
        throw DocumentSourceFailure.invalidSelection;
      case 'busy':
        throw DocumentSourceFailure.pickerBusy;
      case 'unavailable':
        throw DocumentSourceFailure.readFailed;
    }
    if (status == 'tooLarge') {
      throw DocumentSourceFailure.tooLarge;
    }
    if (status == 'changed') {
      throw DocumentSourceFailure.changed;
    }
    final path = value['path'];
    final length = value['length'];
    if (status != 'selected' ||
        path is! String ||
        path != targetPath ||
        length is! int ||
        length <= 0 ||
        length > maximumBytes ||
        (expectedBytes != null && length != expectedBytes)) {
      throw DocumentSourceFailure.invalidSelection;
    }
    final type = await FileSystemEntity.type(path, followLinks: false);
    final persistedLength = type == FileSystemEntityType.file
        ? await File(path).length()
        : -1;
    _throwIfCancelled(isCancelled);
    if (persistedLength != length) {
      throw DocumentSourceFailure.changed;
    }
    return FileCryptoAndroidMaterializedSource(path: path, length: length);
  }

  Future<void> _cancelBounded(int requestId) async {
    try {
      await _channel
          .invokeMethod<Object?>('cancel', {
            'protocolVersion': _fileCryptoAndroidContentUriProtocolVersion,
            'requestId': requestId,
          })
          .timeout(_fileCryptoAndroidContentUriCleanupTimeout);
    } on Object {
      // Native cleanup is best-effort after the bounded cancellation signal.
    }
  }

  static int _nextRequestId() {
    _requestSequence = _requestSequence >= 0x3ffffffe
        ? 1
        : _requestSequence + 1;
    return _requestSequence;
  }

  static void _throwIfCancelled(bool Function() isCancelled) {
    if (isCancelled()) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }
}

sealed class _ContentUriOutcome {
  const _ContentUriOutcome();
}

final class _ContentUriResponse extends _ContentUriOutcome {
  const _ContentUriResponse(this.value);

  final Object? value;
}

final class _ContentUriCancelled extends _ContentUriOutcome {
  const _ContentUriCancelled();
}

final class _ContentUriTimedOut extends _ContentUriOutcome {
  const _ContentUriTimedOut();
}
