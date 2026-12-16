import 'package:flutter/services.dart';

import 'file_crypto_android_content_uri.dart';
import 'file_crypto_page_dependencies.dart';
import '../../../core/io/document_source_failure.dart';

const int _fileCryptoAndroidPickerProtocolVersion = 1;
const Duration _fileCryptoAndroidPickerCleanupTimeout = Duration(seconds: 2);

final class FileCryptoAndroidPickedDocument {
  const FileCryptoAndroidPickedDocument({
    required this.uri,
    required this.name,
    required this.declaredBytes,
  });

  final String uri;
  final String name;
  final int declaredBytes;
}

final class FileCryptoAndroidDocumentPicker {
  FileCryptoAndroidDocumentPicker({MethodChannel? channel})
    : _channel =
          channel ??
          const MethodChannel(fileCryptoAndroidContentUriChannelName);

  final MethodChannel _channel;
  static int _requestSequence = 0;

  Future<FileCryptoAndroidPickedDocument?> pick({
    required List<String>? allowedExtensions,
    required bool Function() isCancelled,
    required Future<void> whenCancelled,
  }) async {
    final extensions = _validatedExtensions(allowedExtensions);
    _throwIfCancelled(isCancelled);
    final requestId = _nextRequestId();
    final response = _invokePick(requestId, extensions);
    final outcome = await Future.any<_AndroidPickerOutcome>([
      response.then<_AndroidPickerOutcome>(_AndroidPickerResponse.new),
      whenCancelled.then<_AndroidPickerOutcome>(
        (_) => const _AndroidPickerCancelled(),
      ),
    ]);
    if (outcome is _AndroidPickerCancelled) {
      await _cancelBounded(requestId);
      throw const ToolboxSecurityWorkCancelledException();
    }
    _throwIfCancelled(isCancelled);
    return _validateResponse(
      (outcome as _AndroidPickerResponse).value,
      requestId: requestId,
      allowedExtensions: extensions,
    );
  }

  Future<Object?> _invokePick(int requestId, List<String>? extensions) async {
    try {
      return await _channel.invokeMethod<Object?>('pick', {
        'protocolVersion': _fileCryptoAndroidPickerProtocolVersion,
        'requestId': requestId,
        'allowedExtensions': extensions,
      });
    } on PlatformException {
      throw DocumentSourceFailure.pickerUnavailable;
    } on MissingPluginException {
      throw DocumentSourceFailure.pickerUnavailable;
    }
  }

  FileCryptoAndroidPickedDocument? _validateResponse(
    Object? value, {
    required int requestId,
    required List<String>? allowedExtensions,
  }) {
    if (value is! Map ||
        !setEquals<Object?>(value.keys.toSet(), const <Object?>{
          'protocolVersion',
          'requestId',
          'status',
          'uri',
          'name',
          'length',
        }) ||
        value['protocolVersion'] != _fileCryptoAndroidPickerProtocolVersion ||
        value['requestId'] != requestId) {
      throw DocumentSourceFailure.invalidSelection;
    }
    final status = value['status'];
    if (status == 'cancelled') return null;
    switch (status) {
      case 'permissionDenied':
        throw DocumentSourceFailure.documentAccessDenied;
      case 'unavailable':
        throw DocumentSourceFailure.pickerUnavailable;
      case 'busy':
        throw DocumentSourceFailure.pickerBusy;
      case 'wrongType':
        throw DocumentSourceFailure.wrongType;
      case 'readFailed':
        throw DocumentSourceFailure.readFailed;
      case 'invalid':
        throw DocumentSourceFailure.invalidSelection;
    }
    final uri = value['uri'];
    final name = value['name'];
    final length = value['length'];
    if (status != 'selected' ||
        uri is! String ||
        uri.length > 4096 ||
        Uri.tryParse(uri)?.scheme.toLowerCase() != 'content' ||
        name is! String ||
        name.isEmpty ||
        name.length > 255 ||
        length is! int ||
        length < 0 ||
        !_extensionIsAllowed(name, allowedExtensions)) {
      throw DocumentSourceFailure.invalidSelection;
    }
    return FileCryptoAndroidPickedDocument(
      uri: uri,
      name: name,
      declaredBytes: length,
    );
  }

  Future<void> _cancelBounded(int requestId) async {
    try {
      await _channel
          .invokeMethod<Object?>('cancel', {
            'protocolVersion': _fileCryptoAndroidPickerProtocolVersion,
            'requestId': requestId,
          })
          .timeout(_fileCryptoAndroidPickerCleanupTimeout);
    } on Object {
      // The native picker remains responsible for late result quarantine.
    }
  }

  static List<String>? _validatedExtensions(List<String>? values) {
    if (values == null) return null;
    if (values.isEmpty || values.length > 16) {
      throw ArgumentError.value(values, 'allowedExtensions');
    }
    final result = <String>[];
    for (final value in values) {
      final normalized = value.trim().toLowerCase();
      if (!RegExp(r'^[a-z0-9]{1,16}$').hasMatch(normalized) ||
          result.contains(normalized)) {
        throw ArgumentError.value(values, 'allowedExtensions');
      }
      result.add(normalized);
    }
    return List<String>.unmodifiable(result);
  }

  static bool _extensionIsAllowed(String name, List<String>? allowed) {
    if (allowed == null) return true;
    final separator = name.lastIndexOf('.');
    if (separator <= 0 || separator == name.length - 1) return false;
    return allowed.contains(name.substring(separator + 1).toLowerCase());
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

sealed class _AndroidPickerOutcome {
  const _AndroidPickerOutcome();
}

final class _AndroidPickerResponse extends _AndroidPickerOutcome {
  const _AndroidPickerResponse(this.value);

  final Object? value;
}

final class _AndroidPickerCancelled extends _AndroidPickerOutcome {
  const _AndroidPickerCancelled();
}
