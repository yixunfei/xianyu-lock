import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

final class _ContentMediaPendingPreview {
  ContentMediaAudioPreviewHandle? handle;
}

mixin ContentMediaPageAudio<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  Future<void> contentMediaToggleAudioPreview() async {
    final bytes = contentMediaOutputBytes;
    if (bytes == null ||
        contentMediaEncodeResult?.format !=
            ToolboxContentMediaFormat.audioWav) {
      return;
    }
    final operationEpoch = contentMediaOperationEpoch.begin();
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    final pendingPreview = _ContentMediaPendingPreview();
    try {
      if (contentMediaPreviewPlaying || contentMediaPreviewHandle != null) {
        await contentMediaStopAudioPreview(updateState: true);
        return;
      }
      setState(() {
        contentMediaBusy = true;
        contentMediaError = null;
      });
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      contentMediaCancelActiveContentAdmission();
      contentMediaActiveContentAdmissionCancellation = cancellation;
      await _startContentMediaAudioPreview(
        bytes: bytes,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        pendingPreview: pendingPreview,
      );
      final startedHandle = pendingPreview.handle;
      final operationCurrent = contentMediaIsOperationCurrent(operationEpoch);
      if (!operationCurrent ||
          startedHandle == null ||
          !contentMediaPreviewOwnership.owns(
            startedHandle,
            startedHandle.generation,
          ) ||
          !identical(contentMediaPreviewHandle, startedHandle)) {
        await contentMediaStopAndReleaseAudioPreview(startedHandle);
        if (operationCurrent &&
            contentMediaIsOperationCurrent(operationEpoch)) {
          setState(() => contentMediaBusy = false);
        }
        return;
      }
      pendingPreview.handle = null;
      setState(() {
        contentMediaBusy = false;
        contentMediaError = null;
        contentMediaStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.content_media.preview_audio_playing',
        );
      });
    } on ToolboxSecurityWorkCancelledException {
      await contentMediaStopAndReleaseAudioPreview(pendingPreview.handle);
      if (contentMediaIsOperationCurrent(operationEpoch)) {
        setState(() {
          contentMediaPreviewPlaying = false;
          contentMediaBusy = false;
        });
      }
    } catch (error) {
      await contentMediaStopAndReleaseAudioPreview(pendingPreview.handle);
      if (!contentMediaIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() => contentMediaPreviewPlaying = false);
      contentMediaSetError(
        'toolbox.crypto.content_media.preview_audio_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(
        contentMediaActiveContentAdmissionCancellation,
        admissionCancellation,
      )) {
        contentMediaActiveContentAdmissionCancellation = null;
      }
      final unadoptedHandle = pendingPreview.handle;
      if (unadoptedHandle != null &&
          !identical(contentMediaPreviewHandle, unadoptedHandle)) {
        await unadoptedHandle.cleanup();
      }
    }
  }

  Future<void> _startContentMediaAudioPreview({
    required Uint8List bytes,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required _ContentMediaPendingPreview pendingPreview,
  }) {
    return scheduleContentMediaAudioPreview(
      controller: contentMediaAdmissionController,
      operationId: nextContentMediaAdmissionOperationId('audio-preview'),
      sourceBytes: bytes,
      cancellationToken: cancellation,
      ensureCurrent: () {
        contentMediaEnsureContentAdmissionCurrent(operationEpoch, cancellation);
        if (!identical(contentMediaOutputBytes, bytes) ||
            contentMediaEncodeResult?.format !=
                ToolboxContentMediaFormat.audioWav) {
          throw const ToolboxSecurityWorkCancelledException();
        }
      },
      startPreview: (playbackBytes) async {
        final handle = ContentMediaAudioPreviewHandle();
        pendingPreview.handle = handle;
        handle.completionSubscription = handle.player.onPlayerComplete.listen((
          _,
        ) {
          unawaited(contentMediaHandleAudioPreviewComplete(handle));
        });
        await AudioPlayerSourceHelper.play(
          handle.player,
          BytesSource(playbackBytes, mimeType: 'audio/wav'),
          volume: 1,
          tag: 'toolbox_content_media_preview',
          data: <String, Object?>{'bytes': bytes.length},
        );
      },
      cleanupPreview: () =>
          contentMediaStopAndReleaseAudioPreview(pendingPreview.handle),
      cleanupPreviewAfterLateStart: () {
        final handle = pendingPreview.handle;
        return handle == null
            ? Future<void>.value()
            : handle.cleanupAgainAfterLateStart();
      },
      onPreviewReady: () {
        final handle = pendingPreview.handle;
        if (handle == null) {
          throw const ToolboxSecurityWorkCancelledException();
        }
        contentMediaAdoptAudioPreviewHandle(handle);
      },
      startTimeout: contentMediaAudioStartTimeout,
    );
  }

  @override
  Future<void> contentMediaStopAudioPreview({required bool updateState}) async {
    final handle = contentMediaPreviewHandle;
    await contentMediaStopAndReleaseAudioPreview(handle);
    if (!mounted) {
      return;
    }
    if (updateState) {
      setState(() => contentMediaPreviewPlaying = false);
    } else {
      contentMediaPreviewPlaying = false;
    }
  }

  @override
  void contentMediaStopAudioPreviewSilently() {
    contentMediaPreviewPlaying = false;
    unawaited(
      contentMediaStopAndReleaseAudioPreview(contentMediaPreviewHandle),
    );
  }

  @override
  void contentMediaAdoptAudioPreviewHandle(
    ContentMediaAudioPreviewHandle handle,
  ) {
    if (contentMediaPreviewHandle != null ||
        handle.completionObserved ||
        handle.retired) {
      throw const ToolboxSecurityWorkCancelledException();
    }
    final generation = contentMediaPreviewOwnership.adopt(handle);
    handle.generation = generation;
    handle.adopted = true;
    contentMediaPreviewHandle = handle;
    contentMediaPreviewPlaying = true;
  }

  @override
  Future<void> contentMediaHandleAudioPreviewComplete(
    ContentMediaAudioPreviewHandle handle,
  ) async {
    handle.completionObserved = true;
    if (!handle.adopted && !handle.retired) {
      // The event can race with source preparation. Adoption rechecks this bit
      // and fails closed after the admitted start call has settled.
      return;
    }
    final wasCurrent =
        identical(contentMediaPreviewHandle, handle) &&
        contentMediaPreviewOwnership.release(handle, handle.generation);
    if (wasCurrent) {
      contentMediaPreviewHandle = null;
      if (mounted) {
        setState(() => contentMediaPreviewPlaying = false);
      } else {
        contentMediaPreviewPlaying = false;
      }
    }
    await handle.cleanup();
  }

  @override
  Future<void> contentMediaStopAndReleaseAudioPreview(
    ContentMediaAudioPreviewHandle? handle,
  ) async {
    if (handle == null) {
      return;
    }
    if (identical(contentMediaPreviewHandle, handle)) {
      if (!contentMediaPreviewOwnership.release(handle, handle.generation)) {
        contentMediaPreviewOwnership.invalidate();
      }
      contentMediaPreviewHandle = null;
      contentMediaPreviewPlaying = false;
    }
    await handle.cleanup();
  }

  @override
  Future<void> contentMediaDisposeAudioPreview() async {
    final handle = contentMediaPreviewHandle;
    contentMediaPreviewOwnership.invalidate();
    contentMediaPreviewHandle = null;
    contentMediaPreviewPlaying = false;
    await handle?.cleanup();
  }
}
