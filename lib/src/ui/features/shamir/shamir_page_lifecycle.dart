import 'dart:ui' as ui;

import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

mixin ShamirPageLifecycle<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    shamirMode = widget.initialMode;
    shamirSplitSource = widget.initialSplitSource;
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      shamirNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    shamirConfirmNewCredentials =
        CipherVaultSettingsScope.maybeOf(context)
            ?.confirmNewEncryptionCredentials ??
        false;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    shamirNativePromptBoundaryGuard.dispose();
    shamirNativePromptCoordinator.dispose();
    shamirCancelActiveShamirAdmission();
    shamirOperationToken += 1;
    shamirSplitInputRevision += 1;
    shamirRecoverInputRevision += 1;
    shamirWipeResultBuffers();
    shamirSecretController.clear();
    shamirSharesController.clear();
    shamirCredentialInput.dispose();
    shamirClipboardClearer.dispose();
    shamirSecretController.dispose();
    shamirSaltController.dispose();
    shamirThresholdController.dispose();
    shamirShareCountController.dispose();
    shamirSharesController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    shamirNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: shamirNativePromptCoordinator,
      guard: shamirNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !shamirNativePromptCoordinator.hostReady &&
          !shamirNativePromptBoundaryGuard.hasControlledBoundary(
            shamirNativePromptCoordinator,
          ),
      onAbandoned: shamirClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt) {
      FocusManager.instance.primaryFocus?.unfocus();
      return;
    }
    if (state == AppLifecycleState.resumed) {
      return;
    }
    shamirClearSensitiveStateForBoundary();
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    shamirNativePromptCoordinator.updateViewFocused(focused);
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: shamirNativePromptCoordinator,
      guard: shamirNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !shamirNativePromptCoordinator.hostReady &&
          !shamirNativePromptBoundaryGuard.hasControlledBoundary(
            shamirNativePromptCoordinator,
          ),
      onAbandoned: shamirClearSensitiveStateForBoundary,
    );
    if (preserveForNativePrompt) {
      FocusManager.instance.primaryFocus?.unfocus();
      return;
    }
    if (shouldClearSensitiveUiForViewFocus(context, event)) {
      shamirClearSensitiveStateForBoundary();
    }
  }

  @override
  void shamirClearSensitiveStateForBoundary() {
    shamirCredential.memoryConsent.clearWorkspace();
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    shamirCancelActiveShamirAdmission();
    shamirOperationToken += 1;
    shamirSplitInputRevision += 1;
    shamirRecoverInputRevision += 1;
    shamirCredentialInput.clear();
    shamirClipboardClearer.invalidatePendingFlows();
    shamirSecretController.clear();
    shamirSharesController.clear();
    shamirWipeResultBuffers();
    if (mounted) {
      setState(() {
        shamirSplitResult = null;
        shamirRecoverResult = null;
        shamirRecoverDisplay = null;
        shamirSaltedDefinitionFingerprint = null;
        shamirShowTextSecret = false;
        shamirShowShares = false;
        shamirShowRecoveredSecret = false;
        shamirBusy = false;
        shamirStatusMessage = null;
        shamirError = null;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      clearOnRetainedBlur: shamirClearSensitiveStateForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.shamir.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.shamir.subtitle'),
      bodyOverlay: shamirBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('shamir_busy_overlay'),
              message:
                  shamirStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          shamirBuildStageCard(context),
          const SizedBox(height: 14),
          shamirBuildModePanel(context),
          const SizedBox(height: 14),
          shamirMode == ShamirMode.split
              ? shamirBuildSplitPanel(context)
              : shamirBuildRecoverPanel(context),
          const SizedBox(height: 14),
          shamirBuildActionButton(context),
          const SizedBox(height: 14),
          shamirBuildResultPanel(context),
        ],
      ),
    );
  }
}
