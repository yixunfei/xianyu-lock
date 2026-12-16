import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../domain/public_space_models.dart';
import 'public_space_connector.dart';
import 'public_space_connector_registry.dart';

final class ToolboxPublicSpaceUploadService {
  const ToolboxPublicSpaceUploadService({required this.registry});

  final ToolboxPublicSpaceConnectorRegistry registry;

  List<ToolboxPublicShareProviderInfo> get providers =>
      List<ToolboxPublicShareProviderInfo>.unmodifiable(
        registry.uploadConnectors.map((provider) => provider.info),
      );

  ToolboxPublicShareProviderInfo providerInfo(
    ToolboxPublicShareProviderId id,
  ) => _provider(id).info;

  Future<ToolboxPublicShareResult> upload({
    required ToolboxPublicShareProviderId provider,
    required ToolboxPublicSharePayload payload,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) {
    final selected = _provider(provider);
    _validatePayload(payload, selected.info);
    cancellationToken?.throwIfCancelled();
    return selected.upload(
      payload: payload,
      client: client,
      cancellationToken: cancellationToken,
    );
  }

  Future<ToolboxPublicShareResult> uploadBytes({
    required ToolboxPublicShareProviderId provider,
    required Uint8List bytes,
    required String fileName,
    String? mediaType,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) => upload(
    provider: provider,
    payload: ToolboxPublicSharePayload.bytes(
      bytes: bytes,
      fileName: fileName,
      sizeBytes: bytes.length,
      mediaType: mediaType,
    ),
    client: client,
    cancellationToken: cancellationToken,
  );

  ToolboxPublicSpaceUploadConnector _provider(
    ToolboxPublicShareProviderId id,
  ) => registry.uploadConnector(id);

  static void _validatePayload(
    ToolboxPublicSharePayload payload,
    ToolboxPublicShareProviderInfo provider,
  ) {
    if (payload.sizeBytes <= 0) {
      throw const ToolboxPublicShareException(
        'The file to share is empty.',
        kind: ToolboxPublicShareFailureKind.invalidPayload,
      );
    }
    if (payload.fileName.trim().isEmpty ||
        payload.fileName != payload.fileName.trim() ||
        payload.fileName.length > 255 ||
        payload.fileName.contains('/') ||
        payload.fileName.contains('\\') ||
        _containsControlCharacter(payload.fileName)) {
      throw const ToolboxPublicShareException(
        'The file name is invalid.',
        kind: ToolboxPublicShareFailureKind.invalidPayload,
      );
    }
    final bytes = payload.bytes;
    if (bytes != null && bytes.length != payload.sizeBytes) {
      throw const ToolboxPublicShareException(
        'The file changed before the upload started.',
        kind: ToolboxPublicShareFailureKind.sourceChanged,
      );
    }
    final limit = provider.maxUploadBytes;
    if (limit != null && payload.sizeBytes > limit) {
      throw ToolboxPublicShareException(
        'The file exceeds ${provider.host} upload limit: ${_formatBytes(limit)}.',
        kind: ToolboxPublicShareFailureKind.uploadLimit,
      );
    }
  }

  static bool _containsControlCharacter(String value) {
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit < 0x20 || codeUnit == 0x7f) {
        return true;
      }
    }
    return false;
  }

  static String _formatBytes(int bytes) {
    if (bytes < 1024) {
      return '$bytes B';
    }
    var value = bytes / 1024;
    const units = <String>['KiB', 'MiB', 'GiB'];
    var index = 0;
    while (value >= 1024 && index < units.length - 1) {
      value /= 1024;
      index += 1;
    }
    return '${value.toStringAsFixed(value >= 10 ? 0 : 1)} ${units[index]}';
  }
}
