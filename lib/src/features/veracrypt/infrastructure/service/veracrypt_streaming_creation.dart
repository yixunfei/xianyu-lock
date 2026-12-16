import 'package:meta/meta.dart';

import '../creation/veracrypt_streaming_volume_writer.dart';
import 'veracrypt_creation_contracts.dart';
import 'veracrypt_data_probe.dart';

@internal
mixin VeraCryptStreamingCreation on VeraCryptDataProbe {
  Future<ToolboxVeraCryptCreateFileResult> createContainerFile({
    required ToolboxVeraCryptCreateFileRequest request,
    ToolboxVeraCryptCreateCancellationToken? cancellationToken,
    ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) {
    return const VeraCryptStreamingVolumeWriter().create(
      request: request,
      cancellationToken: cancellationToken,
      onProgress: onProgress,
    );
  }
}
