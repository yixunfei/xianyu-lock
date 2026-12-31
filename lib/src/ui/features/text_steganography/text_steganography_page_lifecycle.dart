import 'text_steganography_page_base.dart';
import 'text_steganography_page_dependencies.dart';
import 'text_steganography_key_prompt.dart';
import 'text_steganography_secret_interactor.dart';

mixin TextSteganographyPageLifecycle<
  TConfig extends TextSteganographyPageConfig
>
    on TextSteganographyPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    final secureSecretService =
        (widget.secureSecretService ?? ToolboxSecureSecretService())
            .withPromptInteractionCoordinator(
              textSteganographyPromptCoordinator,
            );
    final injectedController = widget.controllerForTesting;
    textSteganographyController =
        injectedController ??
        TextSteganographyController(
          keyProvider:
              widget.keyProvider ??
              NativePassphraseTextSteganographyKeyProvider(
                promptPassphrase: () => secureSecretService.promptCredential(
                  buildTextSteganographyKeyPrompt(context),
                ),
              ),
          sessionFactory: widget.sessionFactory,
          carrierImporter: widget.carrierImporter,
          carrierTextImporter: widget.carrierTextImporter,
          admissionPlanner: widget.admissionPlanner,
          initialProfile: widget.initialProfile,
        );
    textSteganographyController.addListener(
      textSteganographyHandleControllerChanged,
    );
    if (widget.initialPublicIdentity != null) {
      textSteganographyController.setBucket(TextSteganographyBucket.large);
    }
    if (widget.initiallyDecode) {
      textSteganographyController.setMode(TextSteganographyMode.decode);
    }
    textSteganographySecrets =
        widget.secretInteractorForTesting ??
        NativeTextSteganographySecretInteractor(secureSecretService);
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _updateCoordinatorLifecycle(lifecycle);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    textSteganographyController.removeListener(
      textSteganographyHandleControllerChanged,
    );
    textSteganographyController.dispose();
    textSteganographyCarrierTextController.dispose();
    textSteganographyPromptBoundaryGuard.dispose();
    textSteganographyPickerBoundaryGuard.dispose();
    textSteganographyPromptCoordinator.dispose();
    textSteganographyOpenPickerCoordinator.dispose();
    textSteganographySavePickerCoordinator.dispose();
    textSteganographyExternalDomain.dispose();
    textSteganographyOperationEpoch.dispose();
    super.dispose();
  }

  void textSteganographyHandleControllerChanged() {
    if (!textSteganographyState.encodedOutputAvailable) {
      textSteganographySavedName = null;
    }
    if (!textSteganographyState.decodedPayloadAvailable) {
      textSteganographyDecodedIdentity = null;
    }
    if (mounted) {
      setState(() {});
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    _updateCoordinatorLifecycle(state);
    final pickerCoordinators = textSteganographyPickerCoordinators;
    final preservePromptGeneration = textSteganographyPromptBoundaryGuard
        .hasControlledBoundary(textSteganographyPromptCoordinator);
    final preservePickerGeneration = textSteganographyPickerBoundaryGuard
        .hasControlledBoundary(pickerCoordinators);
    textSteganographyOperationEpoch.setLifecycleActive(
      state == AppLifecycleState.resumed,
      preserveGeneration: preservePromptGeneration || preservePickerGeneration,
    );
    final preservePrompt = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: textSteganographyPromptCoordinator,
      guard: textSteganographyPromptBoundaryGuard,
      shouldClearAfterAbandonment: _shouldClearAfterSoftBoundary,
      onAbandoned: textSteganographyClearForBoundary,
    );
    final preservePicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: textSteganographyPickerBoundaryGuard,
      coordinators: pickerCoordinators,
      shouldClearAfterAbandonment: _shouldClearAfterSoftBoundary,
      onAbandoned: textSteganographyClearForBoundary,
    );
    _finishBoundaryTransition(
      preserve: preservePrompt || preservePicker,
      shouldClear: shouldClearSensitiveUiForLifecycle(state),
    );
  }

  @override
  void didChangeViewFocus(ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    final focused = event.state == ViewFocusState.focused;
    textSteganographyPromptCoordinator.updateViewFocused(focused);
    textSteganographyOpenPickerCoordinator.updateViewFocused(focused);
    textSteganographySavePickerCoordinator.updateViewFocused(focused);
    final pickerCoordinators = textSteganographyPickerCoordinators;
    final preservePromptGeneration = textSteganographyPromptBoundaryGuard
        .hasControlledBoundary(textSteganographyPromptCoordinator);
    final preservePickerGeneration = textSteganographyPickerBoundaryGuard
        .hasControlledBoundary(pickerCoordinators);
    textSteganographyOperationEpoch.setViewFocused(
      focused,
      preserveGeneration: preservePromptGeneration || preservePickerGeneration,
    );
    final preservePrompt = preserveSensitiveUiForNativePromptFocus(
      focused: focused,
      coordinator: textSteganographyPromptCoordinator,
      guard: textSteganographyPromptBoundaryGuard,
      shouldClearAfterAbandonment: _shouldClearAfterSoftBoundary,
      onAbandoned: textSteganographyClearForBoundary,
    );
    final preservePicker = preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: textSteganographyPickerBoundaryGuard,
      coordinators: pickerCoordinators,
      shouldClearAfterAbandonment: _shouldClearAfterSoftBoundary,
      onAbandoned: textSteganographyClearForBoundary,
    );
    _finishBoundaryTransition(
      preserve: preservePrompt || preservePicker,
      shouldClear: shouldClearSensitiveUiForViewFocus(context, event),
    );
  }

  @override
  void textSteganographyClearForBoundary() {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    textSteganographyOperationEpoch.invalidate();
    textSteganographyCarrierTextController.clear();
    textSteganographyController.handleLifecycleInactive();
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      textSteganographyIssue = null;
      textSteganographySavedName = null;
      textSteganographyPromptBusy = false;
      textSteganographySaveBusy = false;
    });
  }

  bool _shouldClearAfterSoftBoundary() {
    return mounted &&
        !textSteganographyOperationEpoch.isActive &&
        !textSteganographyPromptBoundaryGuard.hasControlledBoundary(
          textSteganographyPromptCoordinator,
        ) &&
        !textSteganographyPickerBoundaryGuard.hasControlledBoundary(
          textSteganographyPickerCoordinators,
        );
  }

  void _finishBoundaryTransition({
    required bool preserve,
    required bool shouldClear,
  }) {
    if (preserve) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClear) {
      textSteganographyClearForBoundary();
    }
  }

  void _updateCoordinatorLifecycle(AppLifecycleState state) {
    final pickerLifecycle = cryptoPickerHostLifecycle(state);
    textSteganographyPromptCoordinator.updateLifecycle(
      nativePromptHostLifecycle(state),
    );
    textSteganographyOpenPickerCoordinator.updateLifecycle(pickerLifecycle);
    textSteganographySavePickerCoordinator.updateLifecycle(pickerLifecycle);
  }
}
