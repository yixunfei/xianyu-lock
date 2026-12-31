import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'attachment_transfer_ports.dart';

/// Explicit service routes grant transport access only, never peer trust.
final class AttachmentRoutes {
  AttachmentRoutes._(
    Uint8List fileId,
    this.plaintextBytes,
    this.chunkBytes,
    this._routes,
  ) : _fileId = Uint8List.fromList(fileId);
  final Uint8List _fileId;
  Uint8List get fileId => Uint8List.fromList(_fileId);
  final int plaintextBytes;
  final int chunkBytes;
  final List<Uint8List> _routes;
  int get chunkCount => _routes.length;
  static const maximumDescriptorBytes = 128 * 1024;

  factory AttachmentRoutes.decode(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > maximumDescriptorBytes) {
      throw const FormatException('Invalid attachment routes.');
    }
    final value = jsonDecode(utf8.decode(bytes));
    if (value is! Map<String, dynamic> ||
        value.length != 6 ||
        value['version'] != 1 ||
        value['type'] != 'cvt-attachment-routes') {
      throw const FormatException('Invalid attachment route schema.');
    }
    final id = value['fileId'];
    final length = value['totalBytes'];
    final size = value['chunkBytes'];
    final routes = value['routes'];
    if (id is! String ||
        !RegExp(r'^[0-9a-f]{32}$').hasMatch(id) ||
        id == '00000000000000000000000000000000' ||
        length is! int ||
        length <= 0 ||
        length > 256 * 1024 * 1024 ||
        size is! int ||
        size < 1 ||
        size > 262088 ||
        (length > size && size < 64 * 1024) ||
        routes is! List ||
        routes.isEmpty ||
        routes.length > 4096 ||
        routes.length != (length + size - 1) ~/ size ||
        length + routes.length * 16 > 256 * 1024 * 1024) {
      throw const FormatException('Invalid attachment route geometry.');
    }
    final decoded = <Uint8List>[];
    final seen = <String>{};
    for (final route in routes) {
      if (route is! String ||
          !RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(route) ||
          !seen.add(route)) {
        throw const FormatException('Invalid or duplicate attachment route.');
      }
      final bytes = base64Url.decode(base64Url.normalize(route));
      if (base64Url.encode(bytes).replaceAll('=', '') != route ||
          bytes.every((byte) => byte == 0)) {
        throw const FormatException('Noncanonical attachment route.');
      }
      decoded.add(bytes);
    }
    final decodedId = Uint8List.fromList(
      List.generate(
        16,
        (i) => int.parse(id.substring(i * 2, i * 2 + 2), radix: 16),
      ),
    );
    return AttachmentRoutes._(decodedId, length, size, decoded);
  }

  void validate(AttachmentMetadata metadata) {
    if (!_sameBytes(fileId, metadata.fileId) ||
        plaintextBytes != metadata.plaintextBytes ||
        chunkBytes != metadata.chunkBytes ||
        chunkCount != metadata.chunkCount) {
      throw const FormatException(
        'Attachment routes do not match the native manifest.',
      );
    }
  }

  int ciphertextBytes(int index) {
    if (index < 0 || index >= chunkCount) {
      throw RangeError.range(index, 0, chunkCount - 1);
    }
    final remaining = plaintextBytes - index * chunkBytes;
    return (remaining < chunkBytes ? remaining : chunkBytes) + 16;
  }

  Uint8List route(int index) => Uint8List.fromList(_routes[index]);

  static bool _sameBytes(List<int> first, List<int> second) {
    if (first.length != second.length) return false;
    for (var index = 0; index < first.length; index++) {
      if (first[index] != second[index]) return false;
    }
    return true;
  }

  Uint8List binding(Uri endpoint, Uint8List certificatePem) =>
      Uint8List.fromList(
        sha256.convert([
          ...utf8.encode('cvt-attachment-upload-binding-v1\u0000'),
          ...utf8.encode(endpoint.toString()),
          0,
          ...sha256.convert(certificatePem).bytes,
          ...fileId,
          ...utf8.encode('$plaintextBytes/$chunkBytes/$chunkCount'),
          0,
          for (final route in _routes) ...route,
        ]).bytes,
      );
}
