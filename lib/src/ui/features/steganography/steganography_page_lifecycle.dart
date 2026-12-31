import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageLifecycle<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    steganographySecretController.text = widget.initialText;
    if (widget.initiallyReveal) steganographyMode = SteganographyMode.reveal;
    steganographyDualLayerEnabled = widget.initialDualLayerEnabled;
    steganographyMediaKind = widget.initialMediaKindForTesting;
    if (widget.initialFileWorkspace) {
      steganographyWorkspace = SteganographyWorkspace.file;
    }
    final initialKeyFileBytes = widget.initialKeyFileBytesForTesting;
    if (initialKeyFileBytes != null) {
      steganographyKeyFileBytes = Uint8List.fromList(initialKeyFileBytes);
      steganographyKeyFileName = widget.initialKeyFileNameForTesting;
      steganographyKeyFileEntryNames = <String>[
        widget.initialKeyFileNameForTesting,
      ];
      steganographyUseKeyFiles = true;
    }
    WidgetsBinding.instance.addObserver(this);
    unawaited(
      steganographyDecodeFailureTracker.ready.then((_) {
        if (mounted &&
            (steganographySourceBytes != null ||
                steganographySourceFilePath != null)) {
          setState(() {});
        }
      }),
    );
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      steganographyNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      steganographySavePickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
      steganographyOpenPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
      steganographyExternalNavigationCoordinator.updateLifecycle(
        externalNavigationHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final settings = CipherVaultSettingsScope.maybeOf(context);
    steganographyConfirmNewCredentials =
        settings?.confirmNewEncryptionCredentials ?? false;
    if (steganographyDefaultsApplied) {
      return;
    }
    if (settings != null) {
      steganographyStrength = settings.defaultCryptoStrength;
      steganographyKeyBits = settings.defaultCryptoKeyBits;
      steganographyLocatorStrength =
          settings.defaultSteganographyLocatorStrength;
    }
    steganographyDefaultsApplied = true;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    steganographyNativePromptBoundaryGuard.dispose();
    steganographyNativePromptCoordinator.dispose();
    steganographySavePickerCoordinator.dispose();
    steganographyOpenPickerCoordinator.dispose();
    steganographyExternalNavigationBoundaryGuard.dispose();
    steganographyExternalNavigationCoordinator.dispose();
    steganographyExternalOperationDomain.dispose();
    steganographyActiveStegoAdmissionCancellation?.cancel();
    steganographyActiveStegoAdmissionCancellation = null;
    steganographyActiveNetworkMediaAbort?.cancel();
    steganographyActiveNetworkMediaAbort = null;
    steganographyActivePublicShareCancellation?.cancel();
    steganographyActivePublicShareCancellation = null;
    steganographyOperationEpoch.dispose();
    steganographyClearSensitiveStateValues();
    steganographyHiddenCredentialInput.dispose();
    steganographyCoverCredentialInput.dispose();
    steganographyRecipientKeyCredentialInput.dispose();
    steganographySigningKeyCredentialInput.dispose();
    steganographySecretController.dispose();
    steganographyCoverSecretController.dispose();
    steganographyMediaUrlController.dispose();
    steganographyKeyFileLengthController.dispose();
    steganographyDecodeUnlockTimer?.cancel();
    steganographyClipboardClearer.dispose();
    steganographySourcePreview?.dispose();
    steganographyOutputPreview?.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    steganographyNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    steganographySavePickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    steganographyOpenPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    steganographyExternalNavigationCoordinator.updateLifecycle(
      externalNavigationHostLifecycle(state),
    );
    final preserveNativePromptGeneration =
        steganographyNativePromptBoundaryGuard.hasControlledBoundary(
          steganographyNativePromptCoordinator,
        );
    final preservePickerGeneration =
        steganographyHasControlledPickerSoftBoundary;
    final preserveNavigationGeneration =
        steganographyExternalNavigationBoundaryGuard.hasControlledBoundary(
          steganographyExternalNavigationCoordinator,
        );
    steganographyOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration:
          preserveNativePromptGeneration ||
          preservePickerGeneration ||
          preserveNavigationGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: steganographyNativePromptCoordinator,
      guard: steganographyNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !steganographyOperationEpoch.isActive &&
          !steganographyNativePromptBoundaryGuard.hasControlledBoundary(
            steganographyNativePromptCoordinator,
          ) &&
          !steganographyHasControlledPickerSoftBoundary &&
          !steganographyExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: steganographyClearSensitiveStateForBoundary,
    );
    final preserveForPicker =
        steganographyOpenPickerCoordinator.preservesPendingPickerAcross(
          cryptoPickerHostLifecycle(state),
        ) ||
        steganographySavePickerCoordinator.preservesPendingPickerAcross(
          cryptoPickerHostLifecycle(state),
        );
    final preserveForNavigation =
        preserveSensitiveUiForExternalNavigationLifecycle(
          state: state,
          coordinator: steganographyExternalNavigationCoordinator,
          guard: steganographyExternalNavigationBoundaryGuard,
          shouldClearAfterAbandonment: () =>
              mounted &&
              !steganographyOperationEpoch.isActive &&
              !steganographyNativePromptBoundaryGuard.hasControlledBoundary(
                steganographyNativePromptCoordinator,
              ) &&
              !steganographyHasControlledPickerSoftBoundary &&
              !steganographyExternalNavigationCoordinator.hasControlledBoundary,
          onAbandoned: steganographyClearSensitiveStateForBoundary,
        );
    if (preserveForNativePrompt) {
      FocusManager.instance.primaryFocus?.unfocus();
    }
    if (preserveForPicker) {
      steganographyWatchControlledPickerSoftBoundaryCancellation();
    }
    if (preserveForNativePrompt || preserveForPicker || preserveForNavigation) {
      return;
    }
    if (shouldClearSensitiveUiForLifecycle(state)) {
      steganographyClearSensitiveStateForBoundary();
    } else {
      steganographyPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    steganographyNativePromptCoordinator.updateViewFocused(focused);
    steganographySavePickerCoordinator.updateViewFocused(focused);
    steganographyOpenPickerCoordinator.updateViewFocused(focused);
    steganographyExternalNavigationCoordinator.updateViewFocused(focused);
    final preserveNativePromptGeneration =
        steganographyNativePromptBoundaryGuard.hasControlledBoundary(
          steganographyNativePromptCoordinator,
        );
    final preservePickerGeneration =
        steganographyHasControlledPickerSoftBoundary;
    final preserveNavigationGeneration =
        steganographyExternalNavigationBoundaryGuard.hasControlledBoundary(
          steganographyExternalNavigationCoordinator,
        );
    steganographyOperationEpoch.setViewFocused(
      focused,
      preserveGeneration:
          preserveNativePromptGeneration ||
          preservePickerGeneration ||
          preserveNavigationGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: steganographyNativePromptCoordinator,
      guard: steganographyNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !steganographyOperationEpoch.isActive &&
          !steganographyNativePromptBoundaryGuard.hasControlledBoundary(
            steganographyNativePromptCoordinator,
          ) &&
          !steganographyHasControlledPickerSoftBoundary &&
          !steganographyExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: steganographyClearSensitiveStateForBoundary,
    );
    final preserveForPicker =
        !focused && steganographyHasControlledPickerSoftBoundary;
    final preserveForNavigation = preserveSensitiveUiForExternalNavigationFocus(
      focused: focused,
      coordinator: steganographyExternalNavigationCoordinator,
      guard: steganographyExternalNavigationBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !steganographyOperationEpoch.isActive &&
          !steganographyNativePromptBoundaryGuard.hasControlledBoundary(
            steganographyNativePromptCoordinator,
          ) &&
          !steganographyHasControlledPickerSoftBoundary &&
          !steganographyExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: steganographyClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt) {
      FocusManager.instance.primaryFocus?.unfocus();
    }
    if (preserveForPicker) {
      steganographyWatchControlledPickerSoftBoundaryCancellation();
    }
    if (preserveForNativePrompt || preserveForPicker || preserveForNavigation) {
      return;
    }
    if (shouldClearSensitiveUiForViewFocus(context, event)) {
      steganographyClearSensitiveStateForBoundary();
    } else if (focused) {
      steganographyPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  bool get steganographyHasControlledPickerSoftBoundary {
    return steganographyIsControlledPickerSoftBoundary(
          steganographyOpenPickerCoordinator.active,
        ) ||
        steganographyIsControlledPickerSoftBoundary(
          steganographySavePickerCoordinator.active,
        );
  }

  @override
  bool steganographyIsControlledPickerSoftBoundary(
    ToolboxPickerInteraction? interaction,
  ) {
    return interaction != null &&
        (interaction.phase == ToolboxPickerInteractionPhase.invokingPicker ||
            interaction.phase ==
                ToolboxPickerInteractionPhase.awaitingHostAdoption);
  }

  @override
  void steganographyWatchControlledPickerSoftBoundaryCancellation() {
    final openInteraction = steganographyOpenPickerCoordinator.active;
    if (steganographyIsControlledPickerSoftBoundary(openInteraction) &&
        !identical(
          steganographyWatchedOpenPickerSoftBoundary,
          openInteraction,
        )) {
      steganographyWatchedOpenPickerSoftBoundary = openInteraction;
      unawaited(
        openInteraction!.whenCancelled.then((_) {
          if (identical(
            steganographyWatchedOpenPickerSoftBoundary,
            openInteraction,
          )) {
            steganographyWatchedOpenPickerSoftBoundary = null;
          }
          steganographyClearAfterAbandonedPickerSoftBoundary(openInteraction);
        }),
      );
    }

    final saveInteraction = steganographySavePickerCoordinator.active;
    if (steganographyIsControlledPickerSoftBoundary(saveInteraction) &&
        !identical(
          steganographyWatchedSavePickerSoftBoundary,
          saveInteraction,
        )) {
      steganographyWatchedSavePickerSoftBoundary = saveInteraction;
      unawaited(
        saveInteraction!.whenCancelled.then((_) {
          if (identical(
            steganographyWatchedSavePickerSoftBoundary,
            saveInteraction,
          )) {
            steganographyWatchedSavePickerSoftBoundary = null;
          }
          steganographyClearAfterAbandonedPickerSoftBoundary(saveInteraction);
        }),
      );
    }
  }

  @override
  void steganographyClearAfterAbandonedPickerSoftBoundary(
    ToolboxPickerInteraction interaction,
  ) {
    if (interaction.wasAbandoned &&
        mounted &&
        !steganographyOperationEpoch.isActive &&
        !steganographyNativePromptBoundaryGuard.hasControlledBoundary(
          steganographyNativePromptCoordinator,
        ) &&
        !steganographyHasControlledPickerSoftBoundary &&
        !steganographyExternalNavigationCoordinator.hasControlledBoundary) {
      steganographyClearSensitiveStateForBoundary();
    }
  }
}
