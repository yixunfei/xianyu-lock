import 'dart:ui' as ui;

import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageLifecycle<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    if (widget.file) hashCheckMode = HashInputMode.file;
    hashCheckService = widget.service ?? ToolboxCryptoHashStreamService();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      hashCheckFilePickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    hashCheckPickerBoundaryGuard.dispose();
    hashCheckFilePickerCoordinator.dispose();
    hashCheckCancelActiveOperation();
    hashCheckOperationEpoch.dispose();
    hashCheckTextController.clear();
    hashCheckExpectedController.clear();
    hashCheckPickedFile?.dispose();
    hashCheckPickedFile = null;
    hashCheckResult = null;
    hashCheckTextController.dispose();
    hashCheckExpectedController.dispose();
    hashCheckClipboardClearer.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    hashCheckFilePickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      hashCheckFilePickerCoordinator,
    ];
    final preservePickerGeneration = hashCheckPickerBoundaryGuard
        .hasControlledBoundary(coordinators);
    hashCheckOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration: preservePickerGeneration,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: hashCheckPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !hashCheckOperationEpoch.isActive &&
          !hashCheckPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: hashCheckClearSensitiveStateForBoundary,
    );
    if (preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      hashCheckClearSensitiveStateForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    hashCheckFilePickerCoordinator.updateViewFocused(focused);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      hashCheckFilePickerCoordinator,
    ];
    final preservePickerGeneration = hashCheckPickerBoundaryGuard
        .hasControlledBoundary(coordinators);
    hashCheckOperationEpoch.setViewFocused(
      focused,
      preserveGeneration: preservePickerGeneration,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: hashCheckPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !hashCheckOperationEpoch.isActive &&
          !hashCheckPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: hashCheckClearSensitiveStateForBoundary,
    );
    if (preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      hashCheckClearSensitiveStateForBoundary();
    }
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      clearOnRetainedBlur: hashCheckClearSensitiveStateForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.hash.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hash.subtitle'),
      bodyOverlay: hashCheckBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('hash_check_busy_overlay'),
              message:
                  hashCheckStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
              onCancel: hashCheckCancelHash,
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          hashCheckBuildStageCard(context),
          const SizedBox(height: 14),
          hashCheckBuildInputPanel(context),
          const SizedBox(height: 14),
          hashCheckBuildAlgorithmPanel(context),
          const SizedBox(height: 14),
          hashCheckBuildComparePanel(context),
          const SizedBox(height: 14),
          hashCheckBuildActionPanel(context),
          const SizedBox(height: 14),
          hashCheckBuildResultPanel(context),
        ],
      ),
    );
  }
}
