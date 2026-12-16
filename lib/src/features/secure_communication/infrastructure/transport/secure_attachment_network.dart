import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../../application/attachment_routes.dart';
import '../../application/attachment_transfer_ports.dart';
import 'secure_mailbox_exchange.dart';
import 'secure_mailbox_http_helpers.dart';
import 'secure_mailbox_models.dart';
import 'secure_mailbox_pinned_client.dart';

/// Serial exact chunk transfer. A durable attempt precedes every PUT. Once
/// uncertain, only a matching GET advances it; 404 leaves the barrier closed.
final class SecureAttachmentNetwork {
  SecureAttachmentNetwork._(
    this.routes,
    this.endpoint,
    this._client,
    this._binding,
    this._requestInterval,
  );
  factory SecureAttachmentNetwork.pinned({
    required AttachmentRoutes routes,
    required Uri endpoint,
    required Uint8List certificatePem,
  }) {
    BlindMailboxCapability(
      endpoint: endpoint,
      routeTag: Uint8List.fromList(List.filled(16, 1)),
      bucketBytes: 1,
    );
    if (certificatePem.isEmpty || certificatePem.length > 16384) {
      throw const FormatException('Invalid trust anchor.');
    }
    return SecureAttachmentNetwork._(
      routes,
      endpoint,
      createSecureMailboxPinnedClient(
        trustAnchorsPem: [certificatePem],
        connectionTimeout: const Duration(seconds: 10),
      ),
      routes.binding(endpoint, certificatePem),
      const Duration(seconds: 1),
    );
  }
  @visibleForTesting
  factory SecureAttachmentNetwork.withClient({
    required AttachmentRoutes routes,
    required Uri endpoint,
    required Uint8List certificatePem,
    required http.Client client,
  }) => SecureAttachmentNetwork._(
    routes,
    endpoint,
    client,
    routes.binding(endpoint, certificatePem),
    Duration.zero,
  );
  final AttachmentRoutes routes;
  final Uri endpoint;
  final http.Client _client;
  final Uint8List _binding;
  final Duration _requestInterval;
  final Stopwatch _requestClock = Stopwatch();
  SecureMailboxExchange? _exchange;
  bool _paused = false;
  bool _running = false;
  bool _closed = false;
  Stopwatch? _verifiedAge;

  Future<void> transfer({
    required AttachmentChunkPort attachment,
    required Future<void> Function() revalidate,
    required bool Function() isCurrent,
    required void Function(int completed, int total) onProgress,
  }) async {
    if (_running || _closed) {
      throw StateError('Attachment network unavailable.');
    }
    _running = true;
    _paused = false;
    final clock = Stopwatch()..start();
    try {
      await revalidate();
      _check(isCurrent, clock);
      final metadata = await attachment.metadata();
      _check(isCurrent, clock);
      routes.validate(metadata);
      await _verify();
      _check(isCurrent, clock);
      if (metadata.receiving) {
        await _download(attachment, revalidate, isCurrent, clock, onProgress);
      } else {
        await _upload(attachment, revalidate, isCurrent, clock, onProgress);
      }
    } finally {
      _running = false;
    }
  }

  Future<void> _upload(
    AttachmentChunkPort attachment,
    Future<void> Function() revalidate,
    bool Function() current,
    Stopwatch clock,
    void Function(int, int) progress,
  ) async {
    await revalidate();
    _check(current, clock);
    var state = await attachment.uploadState(_binding);
    _check(current, clock);
    if (state.next > 0) progress(state.next, routes.chunkCount);
    for (var index = state.next; index < routes.chunkCount; index++) {
      await revalidate();
      _check(current, clock);
      await _verify();
      _check(current, clock);
      await revalidate();
      _check(current, clock);
      final bytes = await attachment.readCiphertext(index);
      _check(current, clock);
      if (bytes.length != routes.ciphertextBytes(index)) {
        throw const FormatException('Invalid native chunk size.');
      }
      if (state.pending) {
        final remote = await _get(index);
        _check(current, clock);
        if (remote == null || !listEquals(remote, bytes)) {
          throw StateError('Attachment upload remains uncertain.');
        }
      } else {
        await _waitForRequestSlot();
        _check(current, clock);
        await attachment.beginUpload(_binding, index);
        try {
          _check(current, clock);
        } on StateError {
          // No transport call was made after creating this exact barrier.
          await attachment.abandonUnsentUpload(_binding, index);
          rethrow;
        }
        try {
          await _put(index, bytes);
        } on Object {
          _check(current, clock);
          final remote = await _get(index);
          _check(current, clock);
          if (remote == null || !listEquals(remote, bytes)) {
            rethrow;
          }
        }
      }
      await revalidate();
      _check(current, clock);
      await attachment.confirmUpload(_binding, index);
      _check(current, clock);
      state = (next: index + 1, pending: false);
      progress(index + 1, routes.chunkCount);
      if (clock.elapsed >= const Duration(minutes: 4)) return;
    }
  }

  Future<void> _download(
    AttachmentChunkPort attachment,
    Future<void> Function() revalidate,
    bool Function() current,
    Stopwatch clock,
    void Function(int, int) progress,
  ) async {
    final first = await attachment.nextMissingChunk();
    _check(current, clock);
    if (first > 0) progress(first, routes.chunkCount);
    for (var index = first; index < routes.chunkCount; index++) {
      await revalidate();
      _check(current, clock);
      final received = await attachment.hasReceivedChunk(index);
      _check(current, clock);
      if (received) {
        progress(index + 1, routes.chunkCount);
        continue;
      }
      await _verify();
      _check(current, clock);
      final bytes = await _get(index);
      _check(current, clock);
      if (bytes == null) {
        throw StateError('Attachment chunk is not available yet.');
      }
      await revalidate();
      _check(current, clock);
      await attachment.acceptCiphertext(index, bytes);
      _check(current, clock);
      progress(index + 1, routes.chunkCount);
      if (clock.elapsed >= const Duration(minutes: 4)) return;
    }
  }

  void _check(bool Function() current, Stopwatch clock) {
    if (_closed ||
        _paused ||
        !current() ||
        clock.elapsed > const Duration(minutes: 5)) {
      throw StateError('Attachment transfer paused or expired.');
    }
  }

  Future<void> pause() async {
    _paused = true;
    await _exchange?.cancel();
  }

  void close() {
    _closed = true;
    _paused = true;
    _client.close();
  }

  BlindMailboxCapability _capability(int index) => BlindMailboxCapability(
    endpoint: endpoint,
    routeTag: routes.route(index),
    bucketBytes: routes.ciphertextBytes(index),
  );

  Future<void> _verify() async {
    if (_verifiedAge != null &&
        _verifiedAge!.elapsed < const Duration(minutes: 1)) {
      return;
    }
    final capability = BlindMailboxCapability(
      endpoint: endpoint,
      routeTag: Uint8List.fromList(List.filled(16, 1)),
      bucketBytes: routes.chunkBytes + 16,
    );
    await _request('GET', capability.statusUri(), 1, null, (response) {
      if (response.statusCode != 204 ||
          response.headers['x-cvt-mailbox-protocol'] != '1' ||
          response.headers['cache-control'] != 'no-store' ||
          (int.tryParse(
                    response.headers['x-cvt-mailbox-max-object-bytes'] ?? '',
                  ) ??
                  0) <
              routes.chunkBytes + 16) {
        throw const FormatException('Attachment deployment not verified.');
      }
    }, (_) => 0);
    _verifiedAge = Stopwatch()..start();
  }

  Future<Uint8List?> _get(int index) async {
    final capability = _capability(index);
    final response = await _request(
      'GET',
      capability.objectUri(),
      capability.bucketBytes,
      null,
      (response) {
        if (response.statusCode != 200 && response.statusCode != 404) {
          throw const FormatException('Attachment GET rejected.');
        }
        if (response.statusCode == 200) {
          validateSecureMailboxObjectContentType(response);
        }
      },
      (response) => response.statusCode == 404 ? 0 : capability.bucketBytes,
    );
    return response.statusCode == 404 ? null : response.body;
  }

  Future<void> _waitForRequestSlot() async {
    // The self-hosted service admits 120 requests/minute per source IP. Keep
    // one transfer below 60, leaving room for probes and ordinary messages.
    // Pacing does not erase a journaled attempt or permit an ambiguous retry.
    if (_requestClock.isRunning) {
      final remaining = _requestInterval - _requestClock.elapsed;
      if (remaining > Duration.zero) await Future<void>.delayed(remaining);
    }
    if (_closed || _paused) {
      throw StateError('Attachment transfer paused.');
    }
  }

  Future<void> _put(int index, Uint8List bytes) async {
    await _request('PUT', _capability(index).objectUri(), 1, bytes, (response) {
      if (![200, 201, 204].contains(response.statusCode)) {
        throw const FormatException('Attachment PUT rejected.');
      }
    }, (_) => 0);
  }

  Future<SecureMailboxResponse> _request(
    String method,
    Uri uri,
    int maximumBytes,
    Uint8List? body,
    void Function(http.StreamedResponse) validate,
    int Function(http.StreamedResponse) exact,
  ) async {
    if (method != 'PUT') await _waitForRequestSlot();
    if (_closed || _paused) throw StateError('Attachment transfer paused.');
    _requestClock
      ..reset()
      ..start();
    final exchange = _exchange = SecureMailboxExchange();
    try {
      return await exchange.run(
        client: _client,
        method: method,
        uri: uri,
        timeout: const Duration(seconds: 20),
        idleTimeout: const Duration(seconds: 10),
        headers: {
          'accept-encoding': 'identity',
          'cache-control': 'no-store',
          if (body != null) 'content-type': 'application/octet-stream',
          if (body != null) 'if-none-match': '*',
        },
        maximumBytes: maximumBytes,
        body: body,
        validate: validate,
        exactBytes: exact,
      );
    } finally {
      _exchange = null;
      if (!exchange.abortConfirmed) {
        close();
      }
    }
  }
}
