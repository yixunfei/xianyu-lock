import 'dart:async';
import 'dart:typed_data';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageNetworkMedia<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyLoadNetworkMedia() async {
    if (steganographyMediaKind != ToolboxSteganographyMediaKind.image) {
      steganographyReportMediaPickError(
        const ToolboxSteganographyException(
          'Network address loading currently supports image carriers only.',
        ),
        beginNewEpoch: true,
      );
      return;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    final Uri uri;
    try {
      final bounded = validateContentMediaNetworkUrlResource(
        steganographyMediaUrlController.text,
        invalidMessage: 'Network image URL is invalid.',
        emptyMessage: 'Network image URL is empty.',
      );
      uri = ToolboxContentMediaCodecService.normalizeNetworkImageUri(bounded);
    } catch (error) {
      steganographyReportMediaPickError(error, beginNewEpoch: false);
      return;
    }
    final cancellation = steganographyBeginStegoAdmission();
    final abortHandle = ToolboxNetworkIoAbortHandle();
    Uint8List? pendingDownload;
    steganographyActiveNetworkMediaAbort = abortHandle;
    unawaited(cancellation.whenCancelled.then((_) => abortHandle.cancel()));
    try {
      setState(() {
        steganographyBusy = true;
        steganographyError = null;
        steganographyStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.stego.network_image_loading',
        );
      });
      final bytes = await downloadSteganographyNetworkImage(uri, abortHandle);
      pendingDownload = bytes;
      steganographyEnsureStegoAdmissionCurrent(operationEpoch, cancellation);
      final file = CryptoPickedFile(
        name: ToolboxContentMediaCodecService.networkImageFileName(uri),
        bytes: bytes,
        extension: 'png',
      );
      await steganographyAdoptPickedImageCarrier(
        file: file,
        operationEpoch: operationEpoch,
      );
      pendingDownload = null;
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() {
          steganographyStatusMessage = cryptoToolText(
            context,
            'toolbox.crypto.stego.network_image_loaded',
            params: <String, Object?>{
              'name': steganographySourceName ?? file.name,
              'size': steganographyFormatBytes(
                steganographySourceBytes?.length ?? 0,
              ),
            },
          );
        });
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      steganographyReportMediaPickError(error, beginNewEpoch: false);
    } finally {
      wipeCryptoBytes(pendingDownload);
      if (identical(steganographyActiveNetworkMediaAbort, abortHandle)) {
        steganographyActiveNetworkMediaAbort = null;
      }
      steganographyFinishStegoAdmission(cancellation);
      if (mounted && steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }

  @override
  void steganographyReportMediaPickError(
    Object error, {
    required bool beginNewEpoch,
  }) {
    if (!mounted || !steganographyOperationEpoch.isActive) return;
    if (beginNewEpoch) {
      final operationEpoch = steganographyOperationEpoch.begin();
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
    }
    setState(() {
      steganographyError = cryptoToolText(
        context,
        'cipher_vault.ui.failed_to_pick_media.49d8cb7a65',
        params: <String, Object?>{
          'p0': steganographyFriendlyError(context, error),
        },
      );
    });
  }
}
