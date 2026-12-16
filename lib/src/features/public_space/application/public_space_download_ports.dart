import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';
import 'public_space_connector_registry.dart';

typedef ToolboxPublicSpaceProgressCallback = void Function(
  ToolboxPublicSpaceDownloadProgress progress,
);

final class ToolboxPublicSpaceExportResult {
  const ToolboxPublicSpaceExportResult({
    required this.displayedName,
    this.path,
  });

  final String displayedName;
  final String? path;
}

abstract interface class ToolboxPublicSpaceDownloadGateway {
  bool get isSupported;

  bool get requiresExplicitSavePath;

  Future<ToolboxPublicSpaceDownloadResult> download({
    required ToolboxPublicSpaceResolvedDownload resolved,
    required String? expectedSha256,
    required ToolboxPublicShareCancellationToken cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  });

  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  });

  Future<void> discard(ToolboxPublicSpaceDownloadResult download);
}
