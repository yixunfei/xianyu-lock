import '../application/public_space_connector_registry.dart';
import '../application/public_space_download_ports.dart';
import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';

ToolboxPublicSpaceDownloadGateway createToolboxPublicSpaceDownloadGateway({
  bool requireConfirmedCleanup = false,
}) => const _UnsupportedPublicSpaceDownloadGateway();

final class _UnsupportedPublicSpaceDownloadGateway
    implements ToolboxPublicSpaceDownloadGateway {
  const _UnsupportedPublicSpaceDownloadGateway();

  @override
  bool get isSupported => false;

  @override
  bool get requiresExplicitSavePath => false;

  @override
  Future<ToolboxPublicSpaceDownloadResult> download({
    required ToolboxPublicSpaceResolvedDownload resolved,
    required String? expectedSha256,
    required ToolboxPublicShareCancellationToken cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  }) => Future<ToolboxPublicSpaceDownloadResult>.error(_unsupported());

  @override
  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) => Future<ToolboxPublicSpaceExportResult>.error(_unsupported());

  @override
  Future<void> discard(ToolboxPublicSpaceDownloadResult download) =>
      Future<void>.value();

  static ToolboxPublicSpaceDownloadException _unsupported() =>
      const ToolboxPublicSpaceDownloadException(
        'Public-space downloads are not supported on this platform.',
        kind: ToolboxPublicSpaceDownloadFailureKind.unsupportedPlatform,
      );
}
