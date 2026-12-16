import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../features/public_space/public_space.dart';
import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/infrastructure/transport/secure_public_carrier_bytes.dart';

/// One explicitly requested public download. URL, DNS, redirects and HTTP limits
/// remain owned by the product public-space gateway.
final class SecureCommunicationPublicDownload {
  SecureCommunicationPublicDownload({
    ToolboxPublicSpaceDownloadService? service,
  }) : service =
           service ??
           ToolboxPublicSpaceDownloadService(
             registry: ToolboxPublicShareService.registry,
             gateway: createToolboxPublicSpaceDownloadGateway(
               requireConfirmedCleanup: true,
             ),
           );

  final ToolboxPublicSpaceDownloadService service;
  final _token = ToolboxPublicShareCancellationToken();
  Future<Uint8List>? _active;
  bool _cleanupFailed = false;

  Future<Uint8List> fetch(Uri uri, {String? expectedSha256}) {
    if (_active != null) throw StateError('Public download already started.');
    final info = service.resolveProviderInfo(uri.toString());
    if (info.visibility != ToolboxPublicSpaceVisibility.publicAnonymous) {
      throw StateError('An anonymous public carrier URL is required.');
    }
    _token.throwIfCancelled();
    final active = _active = _fetch(uri, info.id, expectedSha256);
    return active.timeout(
      const Duration(seconds: 35),
      onTimeout: () {
        cancel();
        throw const SecureTransportIndeterminateException();
      },
    );
  }

  Future<Uint8List> _fetch(
    Uri uri,
    ToolboxPublicShareProviderId provider,
    String? expectedSha256,
  ) async {
    final timer = Timer(const Duration(seconds: 30), cancel);
    ToolboxPublicSpaceDownloadResult? downloaded;
    Uint8List? bytes;
    try {
      downloaded = await service.download(
        url: uri.toString(),
        maximumBytes: SecurePublicCarrierBytes.maximumBytes,
        expectedSha256: expectedSha256,
        cancellationToken: _token,
      );
      _token.throwIfCancelled();
      if (downloaded.connectorId != provider ||
          downloaded.sizeBytes <= 0 ||
          downloaded.sizeBytes > SecurePublicCarrierBytes.maximumBytes) {
        throw const FormatException('Invalid public carrier download.');
      }
      bytes = await _read(downloaded);
      final digest = crypto.sha256.convert(bytes).toString();
      if (digest != downloaded.sha256 ||
          (expectedSha256 != null && digest != expectedSha256.toLowerCase())) {
        throw const FormatException('Public carrier fingerprint mismatch.');
      }
      return bytes;
    } on ToolboxPublicSpaceCleanupException {
      _cleanupFailed = true;
      if (bytes != null) SecurePublicCarrierBytes.dispose(bytes);
      throw const SecureTransportIndeterminateException();
    } on Object {
      if (bytes != null) SecurePublicCarrierBytes.dispose(bytes);
      rethrow;
    } finally {
      timer.cancel();
      if (downloaded != null) {
        try {
          await service.discard(downloaded);
          if (await FileSystemEntity.type(
                downloaded.path,
                followLinks: false,
              ) !=
              FileSystemEntityType.notFound) {
            throw const SecureTransportIndeterminateException();
          }
        } on Object {
          _cleanupFailed = true;
          if (bytes != null) SecurePublicCarrierBytes.dispose(bytes);
          throw const SecureTransportIndeterminateException();
        }
      }
      if (_token.isCancelled && bytes != null) {
        SecurePublicCarrierBytes.dispose(bytes);
        throw const SecureTransportCancelledException();
      }
    }
  }

  Future<Uint8List> _read(ToolboxPublicSpaceDownloadResult download) async {
    if (await FileSystemEntity.type(download.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const FormatException('Carrier is not a regular file.');
    }
    final handle = await File(download.path).open();
    final bytes = Uint8List(download.sizeBytes);
    try {
      if (await handle.length() != bytes.length) {
        throw const FormatException('Carrier size changed.');
      }
      var offset = 0;
      while (offset < bytes.length) {
        _token.throwIfCancelled();
        final count = await handle.readInto(
          bytes,
          offset,
          min(bytes.length, offset + 16384),
        );
        if (count == 0) throw const FormatException('Truncated carrier.');
        offset += count;
      }
      if (await handle.length() != bytes.length) {
        throw const FormatException('Carrier size changed.');
      }
      return bytes;
    } on Object {
      SecurePublicCarrierBytes.dispose(bytes);
      rethrow;
    } finally {
      try {
        await handle.close();
      } on Object {
        _cleanupFailed = true;
        SecurePublicCarrierBytes.dispose(bytes);
        throw const SecureTransportIndeterminateException();
      }
    }
  }

  void cancel() => _token.cancel();

  Future<void> close() async {
    cancel();
    try {
      await _active
          ?.then<void>((_) {}, onError: (Object _) {})
          .timeout(const Duration(seconds: 3));
    } on TimeoutException {
      throw const SecureTransportIndeterminateException();
    }
    if (_cleanupFailed) throw const SecureTransportIndeterminateException();
  }
}
