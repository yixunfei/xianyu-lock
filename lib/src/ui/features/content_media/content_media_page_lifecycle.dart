import 'dart:ui' as ui;

import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageLifecycle<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final lifecycleState = WidgetsBinding.instance.lifecycleState;
    if (lifecycleState != null) {
      contentMediaNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycleState),
      );
      contentMediaPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycleState),
      );
      contentMediaExternalNavigationCoordinator.updateLifecycle(
        externalNavigationHostLifecycle(lifecycleState),
      );
    }
    contentMediaLifecycleActive =
        lifecycleState == null || lifecycleState == AppLifecycleState.resumed;
    contentMediaPrivacyBoundaryActive = !contentMediaLifecycleActive;
    contentMediaOperationEpoch.setLifecycleActive(contentMediaLifecycleActive);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final settings = CipherVaultSettingsScope.maybeOf(context);
    contentMediaConfirmNewCredentials =
        settings?.confirmNewEncryptionCredentials ?? false;
    if (contentMediaDefaultsApplied) {
      return;
    }
    if (settings != null) {
      contentMediaStrength = settings.defaultCryptoStrength;
      contentMediaKeyBits = settings.defaultCryptoKeyBits;
    }
    contentMediaDefaultsApplied = true;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    contentMediaSaveOperationEpoch += 1;
    contentMediaNativePromptBoundaryGuard.dispose();
    contentMediaNativePromptCoordinator.dispose();
    contentMediaPickerBoundaryGuard.dispose();
    contentMediaPickerCoordinator.dispose();
    contentMediaExternalNavigationBoundaryGuard.dispose();
    contentMediaExternalNavigationCoordinator.dispose();
    contentMediaExternalOperationDomain.dispose();
    contentMediaCancelActiveContentAdmission();
    contentMediaOperationEpoch.invalidate();
    contentMediaPrivacyBoundaryActive = true;
    contentMediaClipboardClearer.invalidatePendingFlows();
    contentMediaCredentialInput.dispose();
    contentMediaRecipientKeyCredentialInput.dispose();
    contentMediaSigningKeyCredentialInput.dispose();
    unawaited(contentMediaDisposeAudioPreview());
    final detachedBuffers = contentMediaDetachAllSensitiveBufferReferences();
    clearContentMediaDetachedBuffers(detachedBuffers);
    contentMediaTextController.dispose();
    contentMediaKeyFileLengthController.dispose();
    contentMediaMediaUrlController.dispose();
    contentMediaMaxErrorsController.dispose();
    contentMediaMaxDecryptsController.dispose();
    contentMediaClipboardClearer.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    contentMediaNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    contentMediaPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    contentMediaExternalNavigationCoordinator.updateLifecycle(
      externalNavigationHostLifecycle(state),
    );
    contentMediaLifecycleActive = state == AppLifecycleState.resumed;
    final preserveNativePromptGeneration = contentMediaNativePromptBoundaryGuard
        .hasControlledBoundary(contentMediaNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      contentMediaPickerCoordinator,
    ];
    final preservePickerGeneration = contentMediaPickerBoundaryGuard
        .hasControlledBoundary(
          coordinators,
          accept: (_) => !contentMediaExternalSaveInteraction,
        );
    final preserveNavigationGeneration =
        contentMediaExternalNavigationBoundaryGuard.hasControlledBoundary(
          contentMediaExternalNavigationCoordinator,
        );
    contentMediaOperationEpoch.setLifecycleActive(
      contentMediaLifecycleActive,
      preserveGeneration:
          preserveNativePromptGeneration ||
          preservePickerGeneration ||
          preserveNavigationGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: contentMediaNativePromptCoordinator,
      guard: contentMediaNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !contentMediaOperationEpoch.isActive &&
          !contentMediaNativePromptBoundaryGuard.hasControlledBoundary(
            contentMediaNativePromptCoordinator,
          ) &&
          !contentMediaPickerBoundaryGuard.hasControlledBoundary(
            coordinators,
          ) &&
          !contentMediaExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: contentMediaClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: contentMediaPickerBoundaryGuard,
      coordinators: coordinators,
      accept: (_) => !contentMediaExternalSaveInteraction,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !contentMediaOperationEpoch.isActive &&
          !contentMediaNativePromptBoundaryGuard.hasControlledBoundary(
            contentMediaNativePromptCoordinator,
          ) &&
          !contentMediaPickerBoundaryGuard.hasControlledBoundary(
            coordinators,
          ) &&
          !contentMediaExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: contentMediaClearSensitiveStateForBoundary,
    );
    final preserveForNavigation =
        preserveSensitiveUiForExternalNavigationLifecycle(
          state: state,
          coordinator: contentMediaExternalNavigationCoordinator,
          guard: contentMediaExternalNavigationBoundaryGuard,
          shouldClearAfterAbandonment: () =>
              mounted &&
              !contentMediaOperationEpoch.isActive &&
              !contentMediaNativePromptBoundaryGuard.hasControlledBoundary(
                contentMediaNativePromptCoordinator,
              ) &&
              !contentMediaPickerBoundaryGuard.hasControlledBoundary(
                coordinators,
              ) &&
              !contentMediaExternalNavigationCoordinator.hasControlledBoundary,
          onAbandoned: contentMediaClearSensitiveStateForBoundary,
        );
    if (preserveForNativePrompt || preserveForPicker || preserveForNavigation) {
      setState(() => contentMediaPrivacyBoundaryActive = true);
      contentMediaClipboardClearer.invalidatePendingFlows();
      contentMediaStopAudioPreviewSilently();
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      contentMediaClearSensitiveStateForBoundary(
        preserveActiveExport:
            state == AppLifecycleState.inactive &&
            contentMediaExternalSaveInteraction &&
            contentMediaPickerCoordinator.active != null,
      );
    } else {
      contentMediaReleasePrivacyBoundaryIfSafe();
      contentMediaPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    contentMediaViewFocused = event.state == ui.ViewFocusState.focused;
    contentMediaNativePromptCoordinator.updateViewFocused(
      contentMediaViewFocused,
    );
    contentMediaPickerCoordinator.updateViewFocused(contentMediaViewFocused);
    contentMediaExternalNavigationCoordinator.updateViewFocused(
      contentMediaViewFocused,
    );
    final preserveNativePromptGeneration = contentMediaNativePromptBoundaryGuard
        .hasControlledBoundary(contentMediaNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      contentMediaPickerCoordinator,
    ];
    final preservePickerGeneration = contentMediaPickerBoundaryGuard
        .hasControlledBoundary(
          coordinators,
          accept: (_) => !contentMediaExternalSaveInteraction,
        );
    final preserveNavigationGeneration =
        contentMediaExternalNavigationBoundaryGuard.hasControlledBoundary(
          contentMediaExternalNavigationCoordinator,
        );
    contentMediaOperationEpoch.setViewFocused(
      contentMediaViewFocused,
      preserveGeneration:
          preserveNativePromptGeneration ||
          preservePickerGeneration ||
          preserveNavigationGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: contentMediaViewFocused,
      coordinator: contentMediaNativePromptCoordinator,
      guard: contentMediaNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !contentMediaOperationEpoch.isActive &&
          !contentMediaNativePromptBoundaryGuard.hasControlledBoundary(
            contentMediaNativePromptCoordinator,
          ) &&
          !contentMediaPickerBoundaryGuard.hasControlledBoundary(
            coordinators,
          ) &&
          !contentMediaExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: contentMediaClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: contentMediaViewFocused,
      guard: contentMediaPickerBoundaryGuard,
      coordinators: coordinators,
      accept: (_) => !contentMediaExternalSaveInteraction,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !contentMediaOperationEpoch.isActive &&
          !contentMediaNativePromptBoundaryGuard.hasControlledBoundary(
            contentMediaNativePromptCoordinator,
          ) &&
          !contentMediaPickerBoundaryGuard.hasControlledBoundary(
            coordinators,
          ) &&
          !contentMediaExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: contentMediaClearSensitiveStateForBoundary,
    );
    final preserveForNavigation = preserveSensitiveUiForExternalNavigationFocus(
      focused: contentMediaViewFocused,
      coordinator: contentMediaExternalNavigationCoordinator,
      guard: contentMediaExternalNavigationBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !contentMediaOperationEpoch.isActive &&
          !contentMediaNativePromptBoundaryGuard.hasControlledBoundary(
            contentMediaNativePromptCoordinator,
          ) &&
          !contentMediaPickerBoundaryGuard.hasControlledBoundary(
            coordinators,
          ) &&
          !contentMediaExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: contentMediaClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker || preserveForNavigation) {
      if (!contentMediaPrivacyBoundaryActive) {
        setState(() => contentMediaPrivacyBoundaryActive = true);
      }
      contentMediaClipboardClearer.invalidatePendingFlows();
      contentMediaStopAudioPreviewSilently();
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      contentMediaClearSensitiveStateForBoundary(
        preserveActiveExport:
            contentMediaExternalSaveInteraction &&
            contentMediaPickerCoordinator.active != null,
      );
    } else {
      contentMediaReleasePrivacyBoundaryIfSafe();
      contentMediaPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  Widget build(BuildContext context) => RetainedToolCleanup(
    clear: () {
      contentMediaClearSensitiveStateForBoundary();
      contentMediaReleasePrivacyBoundaryIfSafe();
    },
    child: _buildContent(context),
  );

  Widget _buildContent(BuildContext context) {
    if (contentMediaPrivacyBoundaryActive) {
      return ColoredBox(
        key: const ValueKey<String>('content_media_privacy_cover'),
        color: Theme.of(context).scaffoldBackgroundColor,
        child: const SizedBox.expand(),
      );
    }
    return CipherVaultToolPage(
      title: cryptoToolText(context, 'toolbox.crypto.content_media.title'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.content_media.subtitle',
      ),
      bodyOverlay: contentMediaBusy || contentMediaUploading
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('content_media_busy_overlay'),
              message:
                  contentMediaStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          contentMediaBuildStageCard(context),
          const SizedBox(height: 10),
          contentMediaBuildModePanel(context),
          const SizedBox(height: 10),
          if (contentMediaIsEncode)
            contentMediaBuildInputPanel(context)
          else
            contentMediaBuildMediaPickPanel(context),
          if (contentMediaIsEncode) ...<Widget>[
            const SizedBox(height: 10),
            contentMediaBuildFormatPanel(context),
            const SizedBox(height: 10),
            contentMediaBuildEncryptionPanel(context),
          ],
          const SizedBox(height: 10),
          contentMediaBuildCredentialPanel(context),
          const SizedBox(height: 12),
          contentMediaBuildActionPanel(context),
          const SizedBox(height: 10),
          contentMediaBuildResultPanel(context),
        ],
      ),
    );
  }
}
