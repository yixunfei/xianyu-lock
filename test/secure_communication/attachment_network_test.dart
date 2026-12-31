import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/attachment_routes.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/attachment_transfer_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_attachment_network.dart';

final _endpoint = Uri.parse('https://relay.example/v1/objects');
final _certificate = Uint8List.fromList([1, 2, 3]);
Map<String, Object> _descriptor() => {
  'version': 1,
  'type': 'cvt-attachment-routes',
  'fileId': '01010101010101010101010101010101',
  'totalBytes': 65537,
  'chunkBytes': 65536,
  'routes': [
    for (var i = 1; i <= 2; i++)
      base64Url.encode(List.filled(16, i)).replaceAll('=', ''),
  ],
};
AttachmentRoutes _routes([Map<String, Object>? value]) =>
    AttachmentRoutes.decode(
      Uint8List.fromList(utf8.encode(jsonEncode(value ?? _descriptor()))),
    );
http.Response _status() => http.Response(
  '',
  204,
  headers: {
    'x-cvt-mailbox-protocol': '1',
    'cache-control': 'no-store',
    'x-cvt-mailbox-max-object-bytes': '1048576',
  },
);
Future<void> _run(SecureAttachmentNetwork network, _Chunks chunks) =>
    network.transfer(
      attachment: chunks,
      revalidate: () async {},
      isCurrent: () => true,
      onProgress: (_, _) {},
    );

final class _Chunks implements AttachmentChunkPort {
  _Chunks({this.receiving = false});
  final bool receiving;
  final chunks = [
    Uint8List.fromList(List.filled(65552, 8)),
    Uint8List.fromList(List.filled(17, 9)),
  ];
  final received = <int, Uint8List>{};
  AttachmentUploadState state = (next: 0, pending: false);
  Uint8List? binding;
  @override
  Future<AttachmentMetadata> metadata() async => AttachmentMetadata(
    fileId: Uint8List.fromList(List.filled(16, 1)),
    plaintextBytes: 65537,
    chunkBytes: 65536,
    chunkCount: 2,
    receiving: receiving,
  );
  @override
  Future<Uint8List> readCiphertext(int index) async =>
      Uint8List.fromList(chunks[index]);
  @override
  Future<void> acceptCiphertext(int index, Uint8List ciphertext) async {
    expect(ciphertext, chunks[index]);
    received[index] = ciphertext;
  }

  @override
  Future<int> nextMissingChunk() async => received.containsKey(0) ? 1 : 0;
  @override
  Future<bool> hasReceivedChunk(int index) async => received.containsKey(index);
  @override
  Future<AttachmentUploadState> uploadState(Uint8List value) async {
    if (binding != null) expect(value, binding);
    return state;
  }

  @override
  Future<void> beginUpload(Uint8List value, int index) async {
    expect(state, (next: index, pending: false));
    binding = value;
    state = (next: index, pending: true);
  }

  @override
  Future<void> abandonUnsentUpload(Uint8List value, int index) async {
    expect(state, (next: index, pending: true));
    state = (next: index, pending: false);
  }

  @override
  Future<void> confirmUpload(Uint8List value, int index) async {
    expect(state, (next: index, pending: true));
    expect(value, binding);
    state = (next: index + 1, pending: false);
  }
}

void main() {
  test(
    'multi-chunk routes require 64 KiB while a single chunk can be smaller',
    () {
      expect(
        () => _routes({..._descriptor(), 'chunkBytes': 65535}),
        throwsFormatException,
      );
      expect(
        _routes({
          ..._descriptor(),
          'chunkBytes': 7,
          'totalBytes': 7,
          'routes': [(_descriptor()['routes'] as List).first],
        }).chunkCount,
        1,
      );
    },
  );
  _descriptorTests();
  _uploadRecoveryTests();
  _downloadAndLifecycleTests();
}

void _descriptorTests() {
  test('descriptor rejects duplicate routes, geometry mismatch, and surplus fields', () async {
    final duplicate = _descriptor();
    duplicate['routes'] = List.filled(
      2,
      (_descriptor()['routes'] as List).first,
    );
    expect(() => _routes(duplicate), throwsFormatException);
    expect(
      () => _routes({..._descriptor(), 'endpoint': 'https://wrong.example'}),
      throwsFormatException,
    );
    expect(
      () => _routes({..._descriptor(), 'totalBytes': 17}),
      throwsFormatException,
    );
    final metadata = await _Chunks().metadata();
    expect(
      () => _routes({
        ..._descriptor(),
        'fileId': '02020202020202020202020202020202',
      }).validate(metadata),
      throwsFormatException,
    );
  });
}

void _uploadRecoveryTests() {
  test(
    'lost PUT acknowledgement reconciles exact GET without resending',
    () async {
      final stored = <String, Uint8List>{};
      var puts = 0;
      final chunks = _Chunks();
      final network = SecureAttachmentNetwork.withClient(
        routes: _routes(),
        endpoint: _endpoint,
        certificatePem: _certificate,
        client: MockClient((request) async {
          if (request.url.path.endsWith('status')) return _status();
          if (request.method == 'PUT') {
            puts++;
            stored[request.url.path] = Uint8List.fromList(request.bodyBytes);
            if (puts == 1) throw http.ClientException('lost response');
            return http.Response('', 201);
          }
          return http.Response.bytes(
            stored[request.url.path]!,
            200,
            headers: {'content-type': 'application/octet-stream'},
          );
        }),
      );
      await _run(network, chunks);
      network.close();
      expect(puts, 2);
      expect(chunks.state, (next: 2, pending: false));
    },
  );

  test('404 cannot clear a durable uncertain upload after restart', () async {
    final chunks = _Chunks()..state = (next: 0, pending: true);
    chunks.binding = _routes().binding(_endpoint, _certificate);
    var puts = 0;
    final network = SecureAttachmentNetwork.withClient(
      routes: _routes(),
      endpoint: _endpoint,
      certificatePem: _certificate,
      client: MockClient((request) async {
        if (request.url.path.endsWith('status')) return _status();
        if (request.method == 'PUT') puts++;
        return http.Response('', 404);
      }),
    );
    await expectLater(_run(network, chunks), throwsStateError);
    network.close();
    expect(puts, 0);
    expect(chunks.state, (next: 0, pending: true));
  });

  test(
    'different bytes on an uncertain route are rejected without write',
    () async {
      final chunks = _Chunks()..state = (next: 0, pending: true);
      chunks.binding = _routes().binding(_endpoint, _certificate);
      var puts = 0;
      final network = SecureAttachmentNetwork.withClient(
        routes: _routes(),
        endpoint: _endpoint,
        certificatePem: _certificate,
        client: MockClient((request) async {
          if (request.url.path.endsWith('status')) return _status();
          if (request.method == 'PUT') puts++;
          return http.Response.bytes(
            List.filled(65552, 3),
            200,
            headers: {'content-type': 'application/octet-stream'},
          );
        }),
      );
      await expectLater(_run(network, chunks), throwsStateError);
      network.close();
      expect(puts, 0);
      expect(chunks.state.pending, isTrue);
    },
  );
}

void _downloadAndLifecycleTests() {
  test(
    'download starts at native missing chunk and does not delete routes',
    () async {
      final chunks = _Chunks(receiving: true);
      chunks.received[0] = chunks.chunks[0];
      final methods = <String>[];
      final network = SecureAttachmentNetwork.withClient(
        routes: _routes(),
        endpoint: _endpoint,
        certificatePem: _certificate,
        client: MockClient((request) async {
          if (request.url.path.endsWith('status')) return _status();
          methods.add(request.method);
          return http.Response.bytes(
            chunks.chunks[1],
            200,
            headers: {'content-type': 'application/octet-stream'},
          );
        }),
      );
      await _run(network, chunks);
      network.close();
      expect(methods, ['GET']);
      expect(chunks.received.length, 2);
    },
  );

  test(
    'changed session stops after in-flight response and before acknowledgement',
    () async {
      final chunks = _Chunks();
      var current = true;
      final network = SecureAttachmentNetwork.withClient(
        routes: _routes(),
        endpoint: _endpoint,
        certificatePem: _certificate,
        client: MockClient((request) async {
          if (request.url.path.endsWith('status')) return _status();
          current = false;
          return http.Response('', 201);
        }),
      );
      await expectLater(
        network.transfer(
          attachment: chunks,
          revalidate: () async {},
          isCurrent: () => current,
          onProgress: (_, _) {},
        ),
        throwsStateError,
      );
      network.close();
      expect(chunks.state, (next: 0, pending: true));
    },
  );
}
