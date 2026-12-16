import 'dart:ui' as ui;

import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageLifecycle<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  Timer? _externalNavigationLockTimer;

  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _externalNavigationLockTimer?.cancel();
      _externalNavigationLockTimer = null;
    }
    if (state != AppLifecycleState.resumed) {
      passwordVaultV1InvalidateSecretAuthorization();
    }
    passwordVaultV1NativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    passwordVaultV1TransferPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    final pickerCoordinators = <ToolboxPickerInteractionCoordinator>[
      passwordVaultV1TransferPickerCoordinator,
    ];
    final controlledPrompt = isControlledNativePromptSoftBoundary(
      passwordVaultV1NativePromptCoordinator.active,
    );
    final controlledPicker = passwordVaultV1TransferPickerBoundaryGuard
        .hasControlledBoundary(pickerCoordinators);
    final controlledDataEntry = _preserveDataEntryForLifecycle(state);
    passwordVaultV1OperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration:
          controlledPrompt || controlledPicker || controlledDataEntry,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: passwordVaultV1NativePromptCoordinator,
      guard: passwordVaultV1NativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !passwordVaultV1NativePromptCoordinator.hostReady &&
          !passwordVaultV1NativePromptBoundaryGuard.hasControlledBoundary(
            passwordVaultV1NativePromptCoordinator,
          ) &&
          !passwordVaultV1TransferPickerBoundaryGuard.hasControlledBoundary(
            pickerCoordinators,
          ),
      onAbandoned: () => passwordVaultV1LockVault(silent: true),
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: passwordVaultV1TransferPickerBoundaryGuard,
      coordinators: pickerCoordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !passwordVaultV1TransferPickerCoordinator.hostReady &&
          !passwordVaultV1NativePromptBoundaryGuard.hasControlledBoundary(
            passwordVaultV1NativePromptCoordinator,
          ) &&
          !passwordVaultV1TransferPickerBoundaryGuard.hasControlledBoundary(
            pickerCoordinators,
          ),
      onAbandoned: () => passwordVaultV1LockVault(silent: true),
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (controlledDataEntry) {
      return;
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      _scheduleExternalNavigationLock();
    }
  }

  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    if (focused) {
      _externalNavigationLockTimer?.cancel();
      _externalNavigationLockTimer = null;
    }
    if (!focused) {
      passwordVaultV1InvalidateSecretAuthorization();
    }
    passwordVaultV1NativePromptCoordinator.updateViewFocused(focused);
    passwordVaultV1TransferPickerCoordinator.updateViewFocused(focused);
    final pickerCoordinators = <ToolboxPickerInteractionCoordinator>[
      passwordVaultV1TransferPickerCoordinator,
    ];
    final controlledPrompt = isControlledNativePromptSoftBoundary(
      passwordVaultV1NativePromptCoordinator.active,
    );
    final controlledPicker = passwordVaultV1TransferPickerBoundaryGuard
        .hasControlledBoundary(pickerCoordinators);
    final controlledDataEntry = _preserveDataEntryForFocus();
    passwordVaultV1OperationEpoch.setViewFocused(
      focused,
      preserveGeneration:
          controlledPrompt || controlledPicker || controlledDataEntry,
    );
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: passwordVaultV1NativePromptCoordinator,
      guard: passwordVaultV1NativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !passwordVaultV1NativePromptCoordinator.hostReady &&
          !passwordVaultV1NativePromptBoundaryGuard.hasControlledBoundary(
            passwordVaultV1NativePromptCoordinator,
          ) &&
          !passwordVaultV1TransferPickerBoundaryGuard.hasControlledBoundary(
            pickerCoordinators,
          ),
      onAbandoned: () => passwordVaultV1LockVault(silent: true),
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: passwordVaultV1TransferPickerBoundaryGuard,
      coordinators: pickerCoordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !passwordVaultV1TransferPickerCoordinator.hostReady &&
          !passwordVaultV1NativePromptBoundaryGuard.hasControlledBoundary(
            passwordVaultV1NativePromptCoordinator,
          ) &&
          !passwordVaultV1TransferPickerBoundaryGuard.hasControlledBoundary(
            pickerCoordinators,
          ),
      onAbandoned: () => passwordVaultV1LockVault(silent: true),
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (controlledDataEntry) {
      return;
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      _scheduleExternalNavigationLock();
    }
  }

  void _scheduleExternalNavigationLock() {
    if (!passwordVaultV1Unlocked) {
      passwordVaultV1Consent.clearWorkspace();
      return;
    }
    _externalNavigationLockTimer?.cancel();
    // Preserve the copy -> switch app -> paste workflow while still locking
    // when the user leaves the app for more than a short grace period.
    _externalNavigationLockTimer = Timer(const Duration(seconds: 10), () {
      _externalNavigationLockTimer = null;
      if (mounted) {
        passwordVaultV1LockVault(silent: true);
      }
    });
  }

  bool _preserveDataEntryForLifecycle(AppLifecycleState state) {
    if (!passwordVaultV1DataEntrySessionActive) {
      return false;
    }
    if (state == AppLifecycleState.detached) {
      passwordVaultV1DataEntrySessionController.end(
        PasswordVaultV1DataEntrySessionEndReason.detached,
      );
      return false;
    }
    return _reconcileDataEntrySession();
  }

  bool _preserveDataEntryForFocus() {
    if (!passwordVaultV1DataEntrySessionActive) {
      return false;
    }
    return _reconcileDataEntrySession();
  }

  bool _reconcileDataEntrySession() {
    final session = passwordVaultV1Session;
    if (session == null) {
      return false;
    }
    try {
      return passwordVaultV1DataEntrySessionController.reconcile(
        sessionIdentity: session,
        lineage: session.lineage(),
      );
    } on Object {
      passwordVaultV1DataEntrySessionController.end(
        PasswordVaultV1DataEntrySessionEndReason.identityChanged,
      );
      return false;
    }
  }
}
