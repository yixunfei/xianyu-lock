import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageSession<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  void contentMediaClearResultOnly() {
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    contentMediaClipboardClearer.clear();
    contentMediaStopAudioPreviewSilently();
    contentMediaWipeResultBuffers();
  }

  @override
  void contentMediaWipeResultBuffers() {
    final detachedBuffers = contentMediaDetachResultBufferReferences();
    clearContentMediaDetachedBuffers(detachedBuffers);
  }

  @override
  List<Uint8List?> contentMediaDetachResultBufferReferences() {
    final encode = contentMediaEncodeResult;
    final decode = contentMediaDecodeResult;
    final detachedBuffers = <Uint8List?>[
      contentMediaOutputBytes,
      encode?.bytes,
      encode?.envelopeBytes,
      decode?.plainBytes,
      decode?.envelopeBytes,
    ];
    contentMediaEncodeResult = null;
    contentMediaDecodeResult = null;
    contentMediaShareResult = null;
    contentMediaOutputBytes = null;
    contentMediaOutputName = null;
    contentMediaRestoredText = null;
    contentMediaSavedPath = null;
    contentMediaPreviewPlaying = false;
    return detachedBuffers;
  }

  @override
  bool contentMediaIsOperationCurrent(int operationEpoch) {
    return mounted && contentMediaOperationEpoch.accepts(operationEpoch);
  }

  @override
  void contentMediaCancelActiveContentAdmission() {
    contentMediaActiveContentAdmissionCancellation?.cancel();
    contentMediaActiveContentAdmissionCancellation = null;
    contentMediaActiveContentIoAbort?.cancel();
    contentMediaActiveContentIoAbort = null;
    contentMediaActiveContentUploadCancellation?.cancel();
    contentMediaActiveContentUploadCancellation = null;
  }

  @override
  void contentMediaEnsureContentAdmissionCurrent(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellationToken,
  ) {
    if (cancellationToken.isCancelled ||
        !contentMediaIsOperationCurrent(operationEpoch)) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  @override
  int contentMediaBeginContentSaveOperation() {
    contentMediaSaveOperationEpoch += 1;
    return contentMediaSaveOperationEpoch;
  }

  @override
  bool contentMediaIsContentSaveOperationCurrent(int epoch) =>
      mounted && epoch == contentMediaSaveOperationEpoch;

  @override
  void contentMediaRecordContentSaveIndeterminate() {
    contentMediaPendingSaveIndeterminate = true;
    contentMediaPresentPendingSaveIndeterminateIfReady();
  }

  @override
  void contentMediaPresentPendingSaveIndeterminateIfReady() {
    if (!contentMediaPendingSaveIndeterminate ||
        !mounted ||
        !contentMediaPickerCoordinator.hostReady) {
      return;
    }
    contentMediaPendingSaveIndeterminate = false;
    setState(() {
      contentMediaBusy = false;
      contentMediaStatusMessage = null;
      contentMediaError = cryptoToolText(
        context,
        'toolbox.crypto.common.export_indeterminate',
      );
    });
  }

  @override
  void contentMediaDisposeCancelledContentEncodeResult(
    ToolboxContentMediaEncodeResult result,
  ) {
    wipeSensitiveBytes(result.bytes);
    if (!identical(result.envelopeBytes, result.bytes)) {
      wipeSensitiveBytes(result.envelopeBytes);
    }
  }

  @override
  void contentMediaDisposeCancelledContentDecodeResult(
    ToolboxContentMediaDecodeResult result,
  ) {
    wipeSensitiveBytes(result.plainBytes);
    if (!identical(result.envelopeBytes, result.plainBytes)) {
      wipeSensitiveBytes(result.envelopeBytes);
    }
  }

  @override
  void contentMediaDisposeContentMediaDecodeDescriptor(
    ToolboxContentMediaDecodeDescriptor descriptor,
  ) {
    wipeSensitiveBytes(descriptor.envelopeBytes);
  }

  @override
  void contentMediaClearSensitiveStateForBoundary({
    bool preserveActiveExport = false,
  }) {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    if (!preserveActiveExport) {
      contentMediaCancelActiveContentAdmission();
    }
    contentMediaOperationEpoch.invalidate();
    contentMediaCredentialInput.clear();
    contentMediaRecipientKeyCredentialInput.clear();
    contentMediaSigningKeyCredentialInput.clear();
    final detachedBuffers = <Uint8List?>[];
    if (mounted) {
      setState(() {
        // Cover and session invalidation become authoritative before any
        // bounded heap clearing work. Large buffers are detached only; they
        // are never synchronously traversed on this lifecycle path.
        contentMediaPrivacyBoundaryActive = true;
        detachedBuffers.addAll(
          contentMediaDetachAllSensitiveBufferReferences(),
        );
        contentMediaBusy = false;
        contentMediaUploading = false;
        contentMediaError = null;
        contentMediaStatusMessage = null;
      });
    } else {
      contentMediaPrivacyBoundaryActive = true;
      detachedBuffers.addAll(contentMediaDetachAllSensitiveBufferReferences());
      contentMediaBusy = false;
      contentMediaUploading = false;
      contentMediaError = null;
      contentMediaStatusMessage = null;
    }
    contentMediaClipboardClearer.invalidatePendingFlows();
    contentMediaStopAudioPreviewSilently();
    FocusManager.instance.primaryFocus?.unfocus();
    clearContentMediaDetachedBuffers(detachedBuffers);
  }

  @override
  void contentMediaReleasePrivacyBoundaryIfSafe() {
    if (!mounted ||
        !contentMediaPrivacyBoundaryActive ||
        !contentMediaLifecycleActive ||
        !contentMediaViewFocused) {
      return;
    }
    setState(() => contentMediaPrivacyBoundaryActive = false);
  }
}
