// Public service injection intentionally retains a private client factory.
// ignore_for_file: prefer_initializing_formals

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import '../features/public_space/public_space.dart';
import '../features/secure_communication/application/transfer_use_cases.dart';
import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/infrastructure/transport/secure_public_carrier_bytes.dart';

/// Product bridge to the existing configured public-space providers. Each
/// attempt owns its HTTP client, cancellation token and downloaded temp file.
final class SecureCommunicationPublicSpace {
  SecureCommunicationPublicSpace({
    required this.provider,
    required this.fileName,
    required this.mediaType,
  }) : uploads = ToolboxPublicSpaceUploadService(
         registry: ToolboxPublicShareService.registry,
       ),
       downloads = ToolboxPublicSpaceDownloadService(
         registry: ToolboxPublicShareService.registry,
         gateway: createToolboxPublicSpaceDownloadGateway(
           requireConfirmedCleanup: true,
         ),
       ),
       _createClient = http.Client.new;

  @visibleForTesting
  SecureCommunicationPublicSpace.withServices({
    required this.provider,
    required this.fileName,
    required this.mediaType,
    required this.uploads,
    required this.downloads,
    required http.Client Function() createClient,
  }) : _createClient = createClient;

  final ToolboxPublicShareProviderId provider;
  final String fileName;
  final String mediaType;
  final ToolboxPublicSpaceUploadService uploads;
  final ToolboxPublicSpaceDownloadService downloads;
  final http.Client Function() _createClient;

  SecurePublicBlobSession openSession() {
    if (!downloads.isSupported) {
      throw StateError('Public download is unavailable.');
    }
    final info = uploads.providerInfo(provider);
    if (info.visibility != ToolboxPublicSpaceVisibility.publicAnonymous) {
      throw StateError('Public carrier requires an anonymous public provider.');
    }
    return _PublicSpaceSession(this, _createClient());
  }
}

final class _PublicSpaceSession implements SecurePublicBlobSession {
  _PublicSpaceSession(this.services, this.client);
  final SecureCommunicationPublicSpace services;
  final http.Client client;
  final token = ToolboxPublicShareCancellationToken();
  bool _closed = false;
  bool _uploadAttempted = false;
  bool _cleanupFailed = false;
  Completer<void>? _active;
  Future<void>? _closing;
  Uri? _uri;
  String? _fingerprint;
  int? _length;

  @override
  Future<Uri> upload({
    required Object carrier,
    required bool currentOperationConfirmed,
  }) {
    if (!currentOperationConfirmed || _uploadAttempted) {
      throw StateError('Public upload requires one current operation choice.');
    }
    final bytes = SecurePublicCarrierBytes.require(carrier);
    return _run(() async {
      _uploadAttempted = true;
      final owned = Uint8List.fromList(bytes);
      try {
        final digest = crypto.sha256.convert(owned).toString();
        final result = await services.uploads.uploadBytes(
          provider: services.provider,
          bytes: owned,
          fileName: services.fileName,
          mediaType: services.mediaType,
          client: client,
          cancellationToken: token,
        );
        token.throwIfCancelled();
        if (result.provider != services.provider ||
            result.sizeBytes != owned.length ||
            services.downloads.resolveProviderInfo(result.url.toString()).id !=
                services.provider) {
          throw StateError(
            'Public provider returned a different object route.',
          );
        }
        _uri = result.url;
        _fingerprint = digest;
        _length = owned.length;
        return result.url;
      } finally {
        SecurePublicCarrierBytes.dispose(owned);
      }
    });
  }

  @override
  Future<Object> download({
    required Uri uri,
    required int maximumBytes,
    required Duration timeout,
  }) {
    if (_uri != uri ||
        _length == null ||
        maximumBytes < _length! ||
        maximumBytes > SecurePublicCarrierBytes.maximumBytes ||
        timeout <= Duration.zero ||
        timeout > const Duration(minutes: 30)) {
      throw StateError('Readback must match this session\'s uploaded carrier.');
    }
    return _run(() async {
      final deadline = Timer(timeout, cancel);
      ToolboxPublicSpaceDownloadResult? downloaded;
      Uint8List? output;
      try {
        downloaded = await services.downloads.download(
          url: uri.toString(),
          expectedSha256: _fingerprint,
          maximumBytes: _length,
          cancellationToken: token,
        );
        token.throwIfCancelled();
        if (downloaded.connectorId != services.provider ||
            downloaded.sizeBytes != _length ||
            downloaded.sha256 != _fingerprint) {
          throw StateError(
            'Public readback metadata does not match the carrier.',
          );
        }
        output = await _readExact(downloaded.path, _length!);
        if (crypto.sha256.convert(output).toString() != _fingerprint) {
          throw StateError('Public readback bytes do not match the carrier.');
        }
        token.throwIfCancelled();
      } on Object {
        if (output != null) SecurePublicCarrierBytes.dispose(output);
        rethrow;
      } finally {
        deadline.cancel();
        if (downloaded != null) {
          try {
            await _discard(downloaded);
          } on Object {
            _cleanupFailed = true;
            if (output != null) SecurePublicCarrierBytes.dispose(output);
            rethrow;
          }
        }
      }
      if (token.isCancelled) {
        SecurePublicCarrierBytes.dispose(output);
        token.throwIfCancelled();
      }
      return output;
    });
  }

  Future<Uint8List> _readExact(String path, int length) async {
    final file = File(path);
    if (await FileSystemEntity.type(path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw StateError('Public readback is not a regular file.');
    }
    final handle = await file.open();
    final output = Uint8List(length);
    try {
      if (await handle.length() != length) {
        throw StateError('Public readback length changed.');
      }
      var offset = 0;
      while (offset < length) {
        token.throwIfCancelled();
        final count = await handle.readInto(
          output,
          offset,
          min(length, offset + 16 * 1024),
        );
        if (count == 0) throw StateError('Public readback was truncated.');
        offset += count;
      }
      if (await handle.length() != length) {
        throw StateError('Public readback length changed.');
      }
      return output;
    } on Object {
      SecurePublicCarrierBytes.dispose(output);
      rethrow;
    } finally {
      try {
        await handle.close();
      } on Object {
        _cleanupFailed = true;
        SecurePublicCarrierBytes.dispose(output);
        rethrow;
      }
    }
  }

  Future<void> _discard(ToolboxPublicSpaceDownloadResult downloaded) async {
    await services.downloads.discard(downloaded);
    // The public-space gateway uses best-effort deletion. Communication must
    // not convert a retained temporary carrier into confirmed local cleanup.
    if (await FileSystemEntity.type(downloaded.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const SecureTransportIndeterminateException();
    }
  }

  Future<T> _run<T>(Future<T> Function() action) async {
    if (_closed || _active != null) {
      throw StateError('Public session is closed or busy.');
    }
    token.throwIfCancelled();
    final completed = _active = Completer<void>();
    try {
      return await action();
    } on ToolboxPublicSpaceCleanupException {
      _cleanupFailed = true;
      throw const SecureTransportIndeterminateException();
    } finally {
      _active = null;
      completed.complete();
    }
  }

  @override
  void cancel() {
    try {
      token.cancel();
    } finally {
      client.close();
    }
  }

  @override
  Future<void> close() => _closing ??= _close();

  Future<void> _close() async {
    _closed = true;
    cancel();
    await _active?.future;
    if (_cleanupFailed) throw const SecureTransportIndeterminateException();
  }
}
