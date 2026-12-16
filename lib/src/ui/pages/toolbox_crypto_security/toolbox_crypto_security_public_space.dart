import '../../../features/public_space/public_space.dart';

import 'package:flutter/widgets.dart';

import '../../features/public_space/public_space_page.dart';

Widget buildPublicSpaceToolPage({
  bool download = false,
  ToolboxPublicSpaceConnectorRegistry? registry,
  ToolboxPublicSpaceDownloadService? downloadService,
  ToolboxPublicSpaceDownloadGateway? downloadGateway,
  ToolboxPublicSpaceUploadAction? uploadAction,
  ToolboxPublicSpaceFilePicker? filePicker,
  ToolboxPublicSpaceUploadSourceFactory? uploadSourceFactory,
  ToolboxPublicSpaceSavePicker? savePicker,
}) {
  final effectiveRegistry = registry ?? ToolboxPublicShareService.registry;
  final effectiveDownloadService =
      downloadService ??
      ToolboxPublicSpaceDownloadService(
        registry: effectiveRegistry,
        gateway: downloadGateway ?? createToolboxPublicSpaceDownloadGateway(),
      );
  return ToolboxPublicSpacePage(
    initialMode: download
        ? ToolboxPublicSpacePageMode.download
        : ToolboxPublicSpacePageMode.upload,
    registry: effectiveRegistry,
    downloadService: effectiveDownloadService,
    uploadAction: uploadAction ?? _upload,
    filePicker: filePicker,
    uploadSourceFactory: uploadSourceFactory,
    savePicker: savePicker,
  );
}

Future<ToolboxPublicShareResult> _upload({
  required ToolboxPublicShareProviderId provider,
  required ToolboxPublicSharePayload payload,
  ToolboxPublicShareCancellationToken? cancellationToken,
}) {
  return ToolboxPublicShareService.upload(
    provider: provider,
    payload: payload,
    cancellationToken: cancellationToken,
  );
}
