import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../application/public_space_connector.dart';
import '../application/public_space_connector_registry.dart';
import '../application/public_space_upload_service.dart';
import '../domain/public_space_models.dart';
import 'connectors/filebin_public_space_connector.dart';
import 'connectors/uguu_public_space_connector.dart';
import 'public_space_diagnostics.dart';

final class ToolboxPublicShareService {
  ToolboxPublicShareService._();

  static final ToolboxPublicSpaceConnectorRegistry registry =
      ToolboxPublicSpaceConnectorRegistry(<ToolboxPublicSpaceConnector>[
        const ToolboxPublicSpaceUguuConnector(),
        const ToolboxPublicSpaceFilebinConnector(),
      ]);

  static final ToolboxPublicSpaceUploadService _service =
      ToolboxPublicSpaceUploadService(registry: registry);

  static List<ToolboxPublicShareProviderInfo> get providers =>
      _service.providers;

  static ToolboxPublicShareProviderInfo providerInfo(
    ToolboxPublicShareProviderId id,
  ) => _service.providerInfo(id);

  static Future<ToolboxPublicShareResult> upload({
    required ToolboxPublicShareProviderId provider,
    required ToolboxPublicSharePayload payload,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) async {
    final info = _service.providerInfo(provider);
    ToolboxPublicShareDiagnostics.uploadStarted(info, payload);
    try {
      final result = await _service.upload(
        provider: provider,
        payload: payload,
        client: client,
        cancellationToken: cancellationToken,
      );
      ToolboxPublicShareDiagnostics.uploadSucceeded(provider);
      return result;
    } on ToolboxPublicShareCancelledException {
      rethrow;
    } on Object catch (error) {
      ToolboxPublicShareDiagnostics.uploadFailed(provider, error);
      rethrow;
    }
  }

  static Future<ToolboxPublicShareResult> uploadBytes({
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
}
