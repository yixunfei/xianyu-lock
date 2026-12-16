import 'dart:ui' as ui;

import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

mixin TextCryptoPageLifecycle<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    textCryptoMode = widget.initiallyDecrypt
        ? TextCryptoMode.decrypt
        : TextCryptoMode.encrypt;
    textCryptoStrength = widget.initialStrength;
    textCryptoCombinedKeyFile = widget.initialKeyFileForTesting;
    textCryptoInputController.text = widget.initialText;
    textCryptoHandleInputChanged(widget.initialText);
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      textCryptoNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      textCryptoKeyFilePickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final settings = CipherVaultSettingsScope.maybeOf(context);
    textCryptoConfirmNewCredentials =
        settings?.confirmNewEncryptionCredentials ?? false;
    if (textCryptoDefaultsApplied) {
      return;
    }
    if (settings != null) {
      textCryptoStrength = settings.defaultCryptoStrength;
      textCryptoKeyBits = settings.defaultCryptoKeyBits;
    }
    textCryptoDefaultsApplied = true;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    textCryptoNativePromptBoundaryGuard.dispose();
    textCryptoNativePromptCoordinator.dispose();
    textCryptoPickerBoundaryGuard.dispose();
    textCryptoKeyFilePickerCoordinator.dispose();
    textCryptoExternalOperationDomain.dispose();
    textCryptoCancelActiveTextAdmission();
    textCryptoOperationEpoch.dispose();
    textCryptoInputController.clear();
    textCryptoOutputText = null;
    textCryptoWipeKeyFile();
    textCryptoCombinedKeyFile = null;
    textCryptoCredentialInput.dispose();
    textCryptoRecipientKeyCredentialInput.dispose();
    textCryptoSigningKeyCredentialInput.dispose();
    textCryptoInputController.dispose();
    textCryptoClipboardClearer.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    textCryptoNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    textCryptoKeyFilePickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    final preserveNativePromptGeneration = textCryptoNativePromptBoundaryGuard
        .hasControlledBoundary(textCryptoNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      textCryptoKeyFilePickerCoordinator,
    ];
    final preservePickerGeneration = textCryptoPickerBoundaryGuard
        .hasControlledBoundary(coordinators);
    textCryptoOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration:
          preserveNativePromptGeneration || preservePickerGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: textCryptoNativePromptCoordinator,
      guard: textCryptoNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !textCryptoOperationEpoch.isActive &&
          !textCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            textCryptoNativePromptCoordinator,
          ) &&
          !textCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: textCryptoClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: textCryptoPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !textCryptoOperationEpoch.isActive &&
          !textCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            textCryptoNativePromptCoordinator,
          ) &&
          !textCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: textCryptoClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      textCryptoClearSensitiveStateForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    textCryptoNativePromptCoordinator.updateViewFocused(focused);
    textCryptoKeyFilePickerCoordinator.updateViewFocused(focused);
    final preserveNativePromptGeneration = textCryptoNativePromptBoundaryGuard
        .hasControlledBoundary(textCryptoNativePromptCoordinator);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      textCryptoKeyFilePickerCoordinator,
    ];
    final preservePickerGeneration = textCryptoPickerBoundaryGuard
        .hasControlledBoundary(coordinators);
    textCryptoOperationEpoch.setViewFocused(
      focused,
      preserveGeneration:
          preserveNativePromptGeneration || preservePickerGeneration,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: textCryptoNativePromptCoordinator,
      guard: textCryptoNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !textCryptoOperationEpoch.isActive &&
          !textCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            textCryptoNativePromptCoordinator,
          ) &&
          !textCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: textCryptoClearSensitiveStateForBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: textCryptoPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !textCryptoOperationEpoch.isActive &&
          !textCryptoNativePromptBoundaryGuard.hasControlledBoundary(
            textCryptoNativePromptCoordinator,
          ) &&
          !textCryptoPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: textCryptoClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      textCryptoClearSensitiveStateForBoundary();
    }
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      showPageHeader: false,
      clearOnRetainedBlur: textCryptoClearSensitiveStateForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.text.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.text.subtitle'),
      bodyOverlay: textCryptoBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('text_crypto_busy_overlay'),
              message:
                  textCryptoStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          textCryptoBuildModePanel(context),
          const SizedBox(height: 14),
          textCryptoBuildInputPanel(context),
          if (textCryptoIsEncrypt) ...<Widget>[
            const SizedBox(height: 14),
            textCryptoBuildEncryptionPanel(context),
          ],
          const SizedBox(height: 14),
          textCryptoBuildCredentialPanel(context),
          const SizedBox(height: 14),
          textCryptoBuildActionPanel(context),
          const SizedBox(height: 14),
          textCryptoBuildStageCard(context),
          const SizedBox(height: 14),
          textCryptoBuildResultPanel(context),
        ],
      ),
    );
  }
}
