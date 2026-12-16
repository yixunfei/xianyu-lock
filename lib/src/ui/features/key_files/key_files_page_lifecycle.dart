import 'dart:ui' as ui;

import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageLifecycle<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    keyFilesMode = widget.initiallyCombineMode
        ? KeyFileMode.combine
        : widget.initiallyPassphraseMode
        ? KeyFileMode.passphrase
        : KeyFileMode.random;
    keyFilesStrength = widget.initialStrength;
    keyFilesSaltController.text =
        ToolboxCryptoService.generateDerivationSaltText();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      keyFilesNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      keyFilesKeyFilePickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final settings = CipherVaultSettingsScope.maybeOf(context);
    keyFilesConfirmNewCredentials =
        settings?.confirmNewEncryptionCredentials ?? false;
    if (keyFilesDefaultsApplied) {
      return;
    }
    if (settings != null) {
      keyFilesStrength = settings.defaultCryptoStrength;
    }
    keyFilesDefaultsApplied = true;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    keyFilesNativePromptBoundaryGuard.dispose();
    keyFilesNativePromptCoordinator.dispose();
    keyFilesPickerBoundaryGuard.dispose();
    keyFilesKeyFilePickerCoordinator.dispose();
    keyFilesExternalOperationDomain.dispose();
    keyFilesActiveDeriveAdmissionCancellation?.cancel();
    keyFilesActiveDeriveAdmissionCancellation = null;
    keyFilesOperationEpoch.dispose();
    keyFilesSaltController.clear();
    keyFilesWipeBytes(keyFilesKeyBytes);
    keyFilesKeyBytes = null;
    keyFilesCredentialInput.dispose();
    keyFilesLengthController.dispose();
    keyFilesSaltController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    keyFilesNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    keyFilesKeyFilePickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    final preserveNativePromptGeneration = keyFilesNativePromptBoundaryGuard
        .hasControlledBoundary(keyFilesNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      keyFilesKeyFilePickerCoordinator,
    ];
    final preservePickerGeneration = keyFilesPickerBoundaryGuard
        .hasControlledBoundary(coordinators, accept: _preservesKeyPicker);
    keyFilesOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration:
          preserveNativePromptGeneration || preservePickerGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: keyFilesNativePromptCoordinator,
      guard: keyFilesNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !keyFilesOperationEpoch.isActive &&
          !keyFilesNativePromptBoundaryGuard.hasControlledBoundary(
            keyFilesNativePromptCoordinator,
          ) &&
          !keyFilesPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: keyFilesClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: keyFilesPickerBoundaryGuard,
      coordinators: coordinators,
      accept: _preservesKeyPicker,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !keyFilesOperationEpoch.isActive &&
          !keyFilesNativePromptBoundaryGuard.hasControlledBoundary(
            keyFilesNativePromptCoordinator,
          ) &&
          !keyFilesPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: keyFilesClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      keyFilesClearSensitiveStateForBoundary();
    } else {
      keyFilesPresentPendingExportIndeterminateIfReady();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    keyFilesNativePromptCoordinator.updateViewFocused(focused);
    keyFilesKeyFilePickerCoordinator.updateViewFocused(focused);
    final preserveNativePromptGeneration = keyFilesNativePromptBoundaryGuard
        .hasControlledBoundary(keyFilesNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      keyFilesKeyFilePickerCoordinator,
    ];
    final preservePickerGeneration = keyFilesPickerBoundaryGuard
        .hasControlledBoundary(coordinators, accept: _preservesKeyPicker);
    keyFilesOperationEpoch.setViewFocused(
      focused,
      preserveGeneration:
          preserveNativePromptGeneration || preservePickerGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: keyFilesNativePromptCoordinator,
      guard: keyFilesNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !keyFilesOperationEpoch.isActive &&
          !keyFilesNativePromptBoundaryGuard.hasControlledBoundary(
            keyFilesNativePromptCoordinator,
          ) &&
          !keyFilesPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: keyFilesClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: keyFilesPickerBoundaryGuard,
      coordinators: coordinators,
      accept: _preservesKeyPicker,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !keyFilesOperationEpoch.isActive &&
          !keyFilesNativePromptBoundaryGuard.hasControlledBoundary(
            keyFilesNativePromptCoordinator,
          ) &&
          !keyFilesPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: keyFilesClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      keyFilesClearSensitiveStateForBoundary();
    } else if (focused) {
      keyFilesPresentPendingExportIndeterminateIfReady();
    }
  }

  bool _preservesKeyPicker(ToolboxPickerInteraction interaction) =>
      interaction.purpose == 'key-file-manager-combine' ||
      interaction.purpose == 'key-file-manager-export' &&
          !cryptoPickerSubmitsBytesDuringSelection;

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      title: cryptoToolText(context, 'toolbox.crypto.keyfile.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.keyfile.subtitle'),
      bodyOverlay: keyFilesBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('key_files_busy_overlay'),
              message:
                  keyFilesStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          keyFilesBuildStageCard(context),
          const SizedBox(height: 14),
          keyFilesBuildModePanel(context),
          const SizedBox(height: 14),
          keyFilesBuildModeBody(context),
          const SizedBox(height: 14),
          keyFilesBuildResultPanel(context),
        ],
      ),
    );
  }
}
