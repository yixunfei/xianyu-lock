import 'dart:ui' as ui;

import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPageLifecycle<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    if (widget.initiallyDecrypt) fileCryptoMode = FileCryptoMode.decrypt;
    final initialOutput = widget.initialOutput;
    if (initialOutput != null) {
      fileCryptoOutputPath = initialOutput.path;
      fileCryptoOutputLength = initialOutput.length;
      fileCryptoOutputSha256 = initialOutput.sha256;
      fileCryptoOutputName = initialOutput.name;
    }
    if (widget.initialBusyForTesting) {
      fileCryptoBusy = true;
      fileCryptoStatusMessage = widget.initialStatusMessageForTesting;
    }
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      fileCryptoNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      fileCryptoPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
      fileCryptoExternalNavigationCoordinator.updateLifecycle(
        externalNavigationHostLifecycle(lifecycle),
      );
    }
    primeFileCryptoTempSessionsAtStartup();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final settings = CipherVaultSettingsScope.maybeOf(context);
    fileCryptoConfirmNewCredentials =
        settings?.confirmNewEncryptionCredentials ?? false;
    if (fileCryptoDefaultsApplied) {
      return;
    }
    if (settings != null) {
      fileCryptoStrength = settings.defaultCryptoStrength;
      fileCryptoKeyBits = settings.defaultCryptoKeyBits;
    }
    fileCryptoDefaultsApplied = true;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    fileCryptoSaveOperationEpoch += 1;
    fileCryptoNativePromptBoundaryGuard.dispose();
    fileCryptoNativePromptCoordinator.dispose();
    fileCryptoPickerBoundaryGuard.dispose();
    fileCryptoPickerCoordinator.dispose();
    fileCryptoExternalNavigationBoundaryGuard.dispose();
    fileCryptoExternalNavigationCoordinator.dispose();
    fileCryptoExternalOperationDomain.dispose();
    fileCryptoCancelActiveFileAdmission();
    fileCryptoCancelPublicSourceLoad();
    fileCryptoCancelPublicShare();
    fileCryptoClipboardClearer.invalidatePendingFlows();
    fileCryptoOperationEpoch.dispose();
    fileCryptoWipeAndClearSensitiveState();
    fileCryptoCredentialInput.dispose();
    fileCryptoRecipientKeyCredentialInput.dispose();
    fileCryptoMaxErrorsController.dispose();
    fileCryptoMaxDecryptsController.dispose();
    fileCryptoFixedTargetMiBController.dispose();
    fileCryptoMaximumCoverChunksController.dispose();
    fileCryptoDerivedKeyMaterialController.dispose();
    fileCryptoPublicSourceUrlController.dispose();
    fileCryptoPublicSourceSha256Controller.dispose();
    fileCryptoClipboardClearer.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    fileCryptoNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    fileCryptoPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    fileCryptoExternalNavigationCoordinator.updateLifecycle(
      externalNavigationHostLifecycle(state),
    );
    if (state != AppLifecycleState.resumed) {
      fileCryptoCancelPublicSourceLoad(rebuild: true);
      fileCryptoCancelPublicShare();
    }
    final preserveNativePromptGeneration = fileCryptoNativePromptBoundaryGuard
        .hasControlledBoundary(fileCryptoNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      fileCryptoPickerCoordinator,
    ];
    final preservePickerGeneration = fileCryptoPickerBoundaryGuard
        .hasControlledBoundary(
          coordinators,
          accept: (_) => !fileCryptoExternalSaveInteraction,
        );
    final preserveNavigationGeneration =
        fileCryptoExternalNavigationBoundaryGuard.hasControlledBoundary(
          fileCryptoExternalNavigationCoordinator,
        );
    if (state != AppLifecycleState.resumed &&
        !preserveNativePromptGeneration &&
        !preservePickerGeneration &&
        !preserveNavigationGeneration) {
      fileCryptoCancelActiveFileAdmission();
    }
    fileCryptoOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration:
          preserveNativePromptGeneration ||
          preservePickerGeneration ||
          preserveNavigationGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: fileCryptoNativePromptCoordinator,
      guard: fileCryptoNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !fileCryptoOperationEpoch.isActive &&
          !fileCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            fileCryptoNativePromptCoordinator,
          ) &&
          !fileCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators) &&
          !fileCryptoExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: fileCryptoClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: fileCryptoPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !fileCryptoOperationEpoch.isActive &&
          !fileCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            fileCryptoNativePromptCoordinator,
          ) &&
          !fileCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators) &&
          !fileCryptoExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: fileCryptoClearSensitiveStateForBoundary,
      accept: (_) => !fileCryptoExternalSaveInteraction,
    );
    final preserveForNavigation =
        preserveSensitiveUiForExternalNavigationLifecycle(
          state: state,
          coordinator: fileCryptoExternalNavigationCoordinator,
          guard: fileCryptoExternalNavigationBoundaryGuard,
          shouldClearAfterAbandonment: () =>
              mounted &&
              !fileCryptoOperationEpoch.isActive &&
              !fileCryptoNativePromptBoundaryGuard.hasControlledBoundary(
                fileCryptoNativePromptCoordinator,
              ) &&
              !fileCryptoPickerBoundaryGuard.hasControlledBoundary(
                coordinators,
              ) &&
              !fileCryptoExternalNavigationCoordinator.hasControlledBoundary,
          onAbandoned: fileCryptoClearSensitiveStateForBoundary,
        );
    if (preserveForNativePrompt || preserveForPicker || preserveForNavigation) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      if (fileCryptoExternalSaveInteraction &&
          state != AppLifecycleState.detached) {
        fileCryptoClearSensitiveInputsForExternalSave();
      } else {
        fileCryptoClearSensitiveStateForBoundary();
      }
    } else {
      fileCryptoPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    fileCryptoNativePromptCoordinator.updateViewFocused(focused);
    fileCryptoPickerCoordinator.updateViewFocused(focused);
    fileCryptoExternalNavigationCoordinator.updateViewFocused(focused);
    final preserveNativePromptGeneration = fileCryptoNativePromptBoundaryGuard
        .hasControlledBoundary(fileCryptoNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      fileCryptoPickerCoordinator,
    ];
    final preservePickerGeneration = fileCryptoPickerBoundaryGuard
        .hasControlledBoundary(
          coordinators,
          accept: (_) => !fileCryptoExternalSaveInteraction,
        );
    final preserveNavigationGeneration =
        fileCryptoExternalNavigationBoundaryGuard.hasControlledBoundary(
          fileCryptoExternalNavigationCoordinator,
        );
    if (!focused &&
        !preserveNativePromptGeneration &&
        !preservePickerGeneration &&
        !preserveNavigationGeneration) {
      fileCryptoCancelPublicSourceLoad(rebuild: true);
      fileCryptoCancelActiveFileAdmission();
    }
    fileCryptoOperationEpoch.setViewFocused(
      focused,
      preserveGeneration:
          preserveNativePromptGeneration ||
          preservePickerGeneration ||
          preserveNavigationGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: fileCryptoNativePromptCoordinator,
      guard: fileCryptoNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !fileCryptoOperationEpoch.isActive &&
          !fileCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            fileCryptoNativePromptCoordinator,
          ) &&
          !fileCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators) &&
          !fileCryptoExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: fileCryptoClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: fileCryptoPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !fileCryptoOperationEpoch.isActive &&
          !fileCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            fileCryptoNativePromptCoordinator,
          ) &&
          !fileCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators) &&
          !fileCryptoExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: fileCryptoClearSensitiveStateForBoundary,
      accept: (_) => !fileCryptoExternalSaveInteraction,
    );
    final preserveForNavigation = preserveSensitiveUiForExternalNavigationFocus(
      focused: focused,
      coordinator: fileCryptoExternalNavigationCoordinator,
      guard: fileCryptoExternalNavigationBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !fileCryptoOperationEpoch.isActive &&
          !fileCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            fileCryptoNativePromptCoordinator,
          ) &&
          !fileCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators) &&
          !fileCryptoExternalNavigationCoordinator.hasControlledBoundary,
      onAbandoned: fileCryptoClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker || preserveForNavigation) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      if (fileCryptoExternalSaveInteraction) {
        fileCryptoClearSensitiveInputsForExternalSave();
      } else {
        fileCryptoClearSensitiveStateForBoundary();
      }
    } else {
      fileCryptoPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  int fileCryptoBeginFileSaveOperation() {
    fileCryptoSaveOperationEpoch += 1;
    return fileCryptoSaveOperationEpoch;
  }

  @override
  bool fileCryptoIsFileSaveOperationCurrent(int epoch) =>
      mounted && epoch == fileCryptoSaveOperationEpoch;

  @override
  void fileCryptoRecordFileSaveIndeterminate() {
    fileCryptoPendingSaveIndeterminate = true;
    fileCryptoPresentPendingSaveIndeterminateIfReady();
  }

  @override
  void fileCryptoPresentPendingSaveIndeterminateIfReady() {
    if (!fileCryptoPendingSaveIndeterminate ||
        !mounted ||
        !fileCryptoPickerCoordinator.hostReady) {
      return;
    }
    fileCryptoPendingSaveIndeterminate = false;
    setState(() {
      fileCryptoBusy = false;
      fileCryptoStatusMessage = null;
      fileCryptoError = cryptoToolText(
        context,
        'toolbox.crypto.common.export_indeterminate',
      );
    });
  }
}
