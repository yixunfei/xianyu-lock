import 'dart:ui' as ui;

import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageLifecycle<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      hmacFilePickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    hmacPickerBoundaryGuard.dispose();
    hmacFilePickerCoordinator.dispose();
    hmacCancelActiveHmacAdmission();
    hmacOperationEpoch.dispose();
    hmacTextController.clear();
    hmacSecretController.clear();
    hmacExpectedController.clear();
    wipeCryptoBytes(hmacPickedFile?.bytes);
    hmacPickedFile = null;
    hmacResult = null;
    hmacTextController.dispose();
    hmacSecretController.dispose();
    hmacExpectedController.dispose();
    hmacClipboardClearer.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    hmacFilePickerCoordinator.updateLifecycle(cryptoPickerHostLifecycle(state));
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      hmacFilePickerCoordinator,
    ];
    final preservePickerGeneration = hmacPickerBoundaryGuard
        .hasControlledBoundary(coordinators);
    hmacOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration: preservePickerGeneration,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: hmacPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !hmacOperationEpoch.isActive &&
          !hmacPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: hmacClearSensitiveStateForBoundary,
    );
    if (preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      hmacClearSensitiveStateForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    hmacFilePickerCoordinator.updateViewFocused(focused);
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      hmacFilePickerCoordinator,
    ];
    final preservePickerGeneration = hmacPickerBoundaryGuard
        .hasControlledBoundary(coordinators);
    hmacOperationEpoch.setViewFocused(
      focused,
      preserveGeneration: preservePickerGeneration,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: hmacPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !hmacOperationEpoch.isActive &&
          !hmacPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: hmacClearSensitiveStateForBoundary,
    );
    if (preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      hmacClearSensitiveStateForBoundary();
    }
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      clearOnRetainedBlur: hmacClearSensitiveStateForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.hmac.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hmac.subtitle'),
      bodyOverlay: hmacBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('hmac_busy_overlay'),
              message:
                  hmacStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          hmacBuildStageCard(context),
          const SizedBox(height: 14),
          hmacBuildInputPanel(context),
          const SizedBox(height: 14),
          hmacBuildSecretPanel(context),
          const SizedBox(height: 14),
          hmacBuildAlgorithmPanel(context),
          const SizedBox(height: 14),
          hmacBuildComparePanel(context),
          const SizedBox(height: 14),
          hmacBuildActionButton(context),
          const SizedBox(height: 14),
          hmacBuildResultPanel(context),
        ],
      ),
    );
  }
}
