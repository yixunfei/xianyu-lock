import '../../../services/toolbox_public_space_network_interstitial.dart';
import '../domain/public_space_download_models.dart';

final class ToolboxPublicSpaceInterstitialTracker {
  final Set<ToolboxPublicShareInterstitialKind> _resolved =
      <ToolboxPublicShareInterstitialKind>{};

  void record(ToolboxPublicShareInterstitialKind kind) {
    if (!_resolved.add(kind)) {
      throw const ToolboxPublicSpaceDownloadException(
        'The public-space confirmation repeated.',
        kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
      );
    }
  }
}
