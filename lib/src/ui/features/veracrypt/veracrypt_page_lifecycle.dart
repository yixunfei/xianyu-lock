import 'dart:ui' as ui;

import 'veracrypt_external_editor_interaction.dart';
import 'veracrypt_output_export.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';

mixin VeraCryptPageLifecycle<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  Timer? _workspaceExpiryTimer;
  bool _expiryCleanupRunning = false;
  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    veraCryptConfirmNewCredentials =
        CipherVaultSettingsScope.maybeOf(context)
            ?.confirmNewEncryptionCredentials ??
        false;
  }

  @override
  void initState() {
    super.initState();
    veraCryptExternalOperationDomain = ToolboxExternalOperationDomain(
      scope: 'veracrypt-workspace',
      allowsConcurrentOperations: false,
    );
    veraCryptNativePromptCoordinator =
        ToolboxNativePromptInteractionCoordinator(
          operationDomain: veraCryptExternalOperationDomain,
        );
    veraCryptOpenPickerCoordinator = createCryptoPickerInteractionCoordinator(
      gate: veraCryptPickerGate,
      operationDomain: veraCryptExternalOperationDomain,
    );
    veraCryptSavePickerCoordinator = createCryptoPickerInteractionCoordinator(
      gate: veraCryptPickerGate,
      operationDomain: veraCryptExternalOperationDomain,
    );
    veraCryptExternalEditorCoordinator =
        VeraCryptExternalEditorInteractionCoordinator(
          operationDomain: veraCryptExternalOperationDomain,
          purpose: 'editor',
        );
    veraCryptWorkspaceLocationCoordinator =
        VeraCryptExternalEditorInteractionCoordinator(
          operationDomain: veraCryptExternalOperationDomain,
          purpose: 'location',
        );
    WidgetsBinding.instance.addObserver(this);
    veraCryptHiddenCreatePimController.addListener(
      veraCryptHandleCreateConfirmationChanged,
    );
    veraCryptHiddenCreateSizeController.addListener(
      veraCryptHandleCreateConfirmationChanged,
    );
    veraCryptCreateFileNameController.addListener(
      veraCryptHandleCreateFileNameChanged,
    );
    veraCryptCreateSizeController.addListener(
      veraCryptHandleCreateConfirmationChanged,
    );
    veraCryptPimController.addListener(veraCryptHandleUnlockMaterialChanged);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      veraCryptNativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
      veraCryptOpenPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
      veraCryptSavePickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycle),
      );
      if (lifecycle == AppLifecycleState.resumed) {
        veraCryptExternalEditorCoordinator.handleLifecycleResumed();
        veraCryptWorkspaceLocationCoordinator.handleLifecycleResumed();
      } else if (lifecycle == AppLifecycleState.inactive) {
        veraCryptExternalEditorCoordinator.handleLifecycleInactive();
        veraCryptWorkspaceLocationCoordinator.handleLifecycleInactive();
      } else {
        veraCryptExternalEditorCoordinator.handleHardLifecycleBoundary();
        veraCryptWorkspaceLocationCoordinator.handleHardLifecycleBoundary();
      }
    }
    unawaited(cleanupStaleVeraCryptFallbackExports());
    veraCryptWorkspaceStartupCleanup = _cleanupOrphanedWorkspaceCache();
    _workspaceExpiryTimer = Timer.periodic(const Duration(minutes: 1), (_) {
      unawaited(_cleanupExpiredWorkspaces());
    });
  }

  Future<void> _cleanupOrphanedWorkspaceCache() async {
    try {
      await veraCryptWorkspaceManager.cleanupOrphanedCache();
      await _cleanupExpiredWorkspaces();
    } on Object {
      // Cache cleanup is best effort. Staging still fails closed if its private
      // cache root cannot be resolved later.
    }
  }

  Future<void> _cleanupExpiredWorkspaces() async {
    if (_expiryCleanupRunning ||
        veraCryptWorkspaceBusy ||
        veraCryptManagementBusy) {
      return;
    }
    _expiryCleanupRunning = true;
    try {
      await veraCryptWorkspaceManager.cleanupExpiredWorkspaces();
    } on Object catch (error) {
      if (mounted) {
        setState(
          () => veraCryptWorkspaceStatus = cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.workspace.check_failed',
            params: {'error': veraCryptFriendlyVeraCryptError(error)},
          ),
        );
      }
    } finally {
      _expiryCleanupRunning = false;
    }
  }

  @override
  void dispose() {
    _workspaceExpiryTimer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    veraCryptSaveOperationEpoch += 1;
    veraCryptNativePromptBoundaryGuard.dispose();
    veraCryptNativePromptCoordinator.dispose();
    veraCryptPickerBoundaryGuard.dispose();
    veraCryptOpenPickerCoordinator.dispose();
    veraCryptSavePickerCoordinator.dispose();
    veraCryptHiddenCreatePimController.removeListener(
      veraCryptHandleCreateConfirmationChanged,
    );
    veraCryptHiddenCreateSizeController.removeListener(
      veraCryptHandleCreateConfirmationChanged,
    );
    veraCryptCreateFileNameController.removeListener(
      veraCryptHandleCreateFileNameChanged,
    );
    veraCryptCreateSizeController.removeListener(
      veraCryptHandleCreateConfirmationChanged,
    );
    veraCryptPimController.removeListener(veraCryptHandleUnlockMaterialChanged);
    veraCryptInvalidateSensitiveState(
      clearCredentials: true,
      clearKeyFile: true,
    );
    veraCryptPrimaryCredentialInput.dispose();
    veraCryptHiddenCredentialInput.dispose();
    veraCryptClearExternalEditorTracking();
    veraCryptClearWorkspaceLocationTracking();
    veraCryptExternalEditorCoordinator.dispose();
    veraCryptWorkspaceLocationCoordinator.dispose();
    veraCryptExternalOperationDomain.dispose();
    veraCryptHiddenCreatePimController.dispose();
    veraCryptHiddenCreateSizeController.dispose();
    veraCryptCreateFileNameController.dispose();
    veraCryptCreateSizeController.dispose();
    veraCryptPimController.dispose();
    veraCryptPageScrollController.dispose();
    veraCryptFileManagerRevision.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    veraCryptNativePromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    veraCryptOpenPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    veraCryptSavePickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    final externalEditorDisposition = switch (state) {
      AppLifecycleState.resumed =>
        veraCryptExternalEditorCoordinator.handleLifecycleResumed(),
      AppLifecycleState.inactive =>
        veraCryptExternalEditorCoordinator.handleLifecycleInactive(),
      AppLifecycleState.hidden ||
      AppLifecycleState.paused ||
      AppLifecycleState.detached => () {
        veraCryptExternalEditorCoordinator.handleHardLifecycleBoundary();
        return VeraCryptExternalEditorBoundaryDisposition.ordinary;
      }(),
    };
    final workspaceLocationDisposition = switch (state) {
      AppLifecycleState.resumed =>
        veraCryptWorkspaceLocationCoordinator.handleLifecycleResumed(),
      AppLifecycleState.inactive =>
        veraCryptWorkspaceLocationCoordinator.handleLifecycleInactive(),
      AppLifecycleState.hidden ||
      AppLifecycleState.paused ||
      AppLifecycleState.detached => () {
        veraCryptWorkspaceLocationCoordinator.handleHardLifecycleBoundary();
        return VeraCryptExternalEditorBoundaryDisposition.ordinary;
      }(),
    };
    if (state == AppLifecycleState.resumed) {
      veraCryptPresentPendingSaveIndeterminateIfReady();
      if (workspaceLocationDisposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledReturn) {
        veraCryptWorkspaceLocationFocusTransferTimer?.cancel();
        veraCryptWorkspaceLocationFocusTransferTimer = null;
      }
      if (externalEditorDisposition ==
              VeraCryptExternalEditorBoundaryDisposition.controlledReturn &&
          !veraCryptWorkspaceBusy) {
        veraCryptExternalEditorFocusTransferTimer?.cancel();
        veraCryptExternalEditorFocusTransferTimer = null;
        unawaited(veraCryptSynchronizeExternalEditOnResume());
        return;
      }
      if (veraCryptWorkspaceManifest != null && !veraCryptWorkspaceBusy) {
        unawaited(veraCryptDetectWorkspaceChanges());
      }
      return;
    }
    if (externalEditorDisposition ==
            VeraCryptExternalEditorBoundaryDisposition.controlledDeparture ||
        workspaceLocationDisposition ==
            VeraCryptExternalEditorBoundaryDisposition.controlledDeparture) {
      if (externalEditorDisposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledDeparture) {
        veraCryptExternalEditorFocusTransferTimer?.cancel();
        veraCryptExternalEditorFocusTransferTimer = null;
      }
      if (workspaceLocationDisposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledDeparture) {
        veraCryptWorkspaceLocationFocusTransferTimer?.cancel();
        veraCryptWorkspaceLocationFocusTransferTimer = null;
      }
      FocusManager.instance.primaryFocus?.unfocus();
      return;
    }
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      veraCryptOpenPickerCoordinator,
      veraCryptSavePickerCoordinator,
    ];
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: veraCryptNativePromptCoordinator,
      guard: veraCryptNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !veraCryptNativePromptCoordinator.hostReady &&
          !veraCryptNativePromptBoundaryGuard.hasControlledBoundary(
            veraCryptNativePromptCoordinator,
          ),
      onAbandoned: veraCryptInvalidateVeraCryptForSecurityBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: veraCryptPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !veraCryptOpenPickerCoordinator.hostReady &&
          !veraCryptPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: veraCryptInvalidateVeraCryptForSecurityBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      veraCryptInvalidateVeraCryptForSecurityBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ui.ViewFocusState.focused;
    veraCryptNativePromptCoordinator.updateViewFocused(focused);
    veraCryptOpenPickerCoordinator.updateViewFocused(focused);
    veraCryptSavePickerCoordinator.updateViewFocused(focused);
    final externalEditorDisposition = veraCryptExternalEditorCoordinator
        .handleViewFocused(focused);
    final workspaceLocationDisposition = veraCryptWorkspaceLocationCoordinator
        .handleViewFocused(focused);
    if (externalEditorDisposition ==
            VeraCryptExternalEditorBoundaryDisposition.controlledDeparture ||
        workspaceLocationDisposition ==
            VeraCryptExternalEditorBoundaryDisposition.controlledDeparture) {
      if (externalEditorDisposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledDeparture) {
        veraCryptExternalEditorFocusTransferTimer?.cancel();
        veraCryptExternalEditorFocusTransferTimer = null;
      }
      if (workspaceLocationDisposition ==
          VeraCryptExternalEditorBoundaryDisposition.controlledDeparture) {
        veraCryptWorkspaceLocationFocusTransferTimer?.cancel();
        veraCryptWorkspaceLocationFocusTransferTimer = null;
      }
      FocusManager.instance.primaryFocus?.unfocus();
      return;
    }
    if (externalEditorDisposition ==
        VeraCryptExternalEditorBoundaryDisposition.controlledReturn) {
      veraCryptExternalEditorFocusTransferTimer?.cancel();
      veraCryptExternalEditorFocusTransferTimer = null;
      if (!veraCryptWorkspaceBusy) {
        unawaited(veraCryptSynchronizeExternalEditOnResume());
      }
      return;
    }
    if (workspaceLocationDisposition ==
        VeraCryptExternalEditorBoundaryDisposition.controlledReturn) {
      veraCryptWorkspaceLocationFocusTransferTimer?.cancel();
      veraCryptWorkspaceLocationFocusTransferTimer = null;
      return;
    }
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      veraCryptOpenPickerCoordinator,
      veraCryptSavePickerCoordinator,
    ];
    final preserveForNativePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: veraCryptNativePromptCoordinator,
      guard: veraCryptNativePromptBoundaryGuard,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !veraCryptNativePromptCoordinator.hostReady &&
          !veraCryptNativePromptBoundaryGuard.hasControlledBoundary(
            veraCryptNativePromptCoordinator,
          ),
      onAbandoned: veraCryptInvalidateVeraCryptForSecurityBoundary,
    );
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: veraCryptPickerBoundaryGuard,
      coordinators: coordinators,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !veraCryptOpenPickerCoordinator.hostReady &&
          !veraCryptPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: veraCryptInvalidateVeraCryptForSecurityBoundary,
    );
    if (preserveForNativePrompt || preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      veraCryptInvalidateVeraCryptForSecurityBoundary();
    } else if (focused) {
      veraCryptPresentPendingSaveIndeterminateIfReady();
    }
  }
}
