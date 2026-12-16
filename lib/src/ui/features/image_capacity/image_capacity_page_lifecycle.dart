import 'dart:ui' as ui;

import 'image_capacity_page_base.dart';
import 'image_capacity_page_dependencies.dart';

mixin ImageCapacityPageLifecycle<TConfig extends ImageCapacityPageConfig>
    on ImageCapacityPageStateBase<TConfig> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final lifecycleState = WidgetsBinding.instance.lifecycleState;
    if (lifecycleState != null) {
      imageCapacityPickerCoordinator.updateLifecycle(
        cryptoPickerHostLifecycle(lifecycleState),
      );
    }
    imageCapacityAdoptInitialSourceForTesting(widget.initialSourceForTesting);
    imageCapacityApplyInitialSettingsForTesting(
      widget.initialSettingsForTesting,
    );
  }

  @override
  void didUpdateWidget(covariant TConfig oldWidget) {
    super.didUpdateWidget(oldWidget);
    final oldSource = oldWidget.initialSourceForTesting;
    final nextSource = widget.initialSourceForTesting;
    if (!identical(oldSource?.bytes, nextSource?.bytes)) {
      imageCapacitySaveOperationEpoch += 1;
      imageCapacityPickerCoordinator.reset();
      imageCapacityReplaceInitialSourceForTesting(nextSource);
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    imageCapacityPickerCoordinator.updateLifecycle(
      cryptoPickerHostLifecycle(state),
    );
    if (state != AppLifecycleState.resumed &&
        state != AppLifecycleState.inactive &&
        !(imageCapacityPickerCoordinator.active?.purpose ==
                'image-capacity-upscaled-result-export' &&
            !_submitsBytesDuringSelection &&
            imageCapacityPickerCoordinator.preservesPendingPickerAcross(
              cryptoPickerHostLifecycle(state),
            ))) {
      // A queued save has not begun a picker interaction yet, so the
      // coordinator alone cannot revoke it at a hard lifecycle boundary.
      imageCapacitySaveOperationEpoch += 1;
    }
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      imageCapacityPickerCoordinator,
    ];
    final preserveForPicker = preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: imageCapacityPickerBoundaryGuard,
      coordinators: coordinators,
      accept: _preservesImagePicker,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !imageCapacityPickerCoordinator.hostReady &&
          !imageCapacityPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: imageCapacityClearSensitiveImageStateForBoundary,
    );
    if (preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      imageCapacityClearSensitiveImageStateForBoundary();
    } else {
      imageCapacityPresentPendingSaveIndeterminateIfReady();
    }
  }

  bool _preservesImagePicker(ToolboxPickerInteraction interaction) =>
      interaction.purpose == 'image-capacity-source' ||
      !_submitsBytesDuringSelection &&
          interaction.purpose == 'image-capacity-upscaled-result-export';

  bool get _submitsBytesDuringSelection =>
      widget.platformWritesSaveBytesForTesting ??
      cryptoPickerSubmitsBytesDuringSelection;

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    imageCapacityPickerCoordinator.updateViewFocused(
      event.state == ui.ViewFocusState.focused,
    );
    final coordinators = <ToolboxPickerInteractionCoordinator>[
      imageCapacityPickerCoordinator,
    ];
    final preserveForPicker = preserveSensitiveUiForPickerFocus(
      focused: event.state == ui.ViewFocusState.focused,
      guard: imageCapacityPickerBoundaryGuard,
      coordinators: coordinators,
      accept: _preservesImagePicker,
      shouldClearAfterAbandonment: () =>
          mounted &&
          !imageCapacityPickerCoordinator.hostReady &&
          !imageCapacityPickerBoundaryGuard.hasControlledBoundary(coordinators),
      onAbandoned: imageCapacityClearSensitiveImageStateForBoundary,
    );
    if (preserveForPicker) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
      imageCapacityClearSensitiveImageStateForBoundary();
    } else {
      imageCapacityPresentPendingSaveIndeterminateIfReady();
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    imageCapacitySaveOperationEpoch += 1;
    imageCapacityPickerBoundaryGuard.dispose();
    imageCapacityPickerCoordinator.dispose();
    imageCapacityInvalidateActiveOperation(updateBusyState: false);
    imageCapacityClearOwnedSourceAndResult(updateState: false);
    imageCapacityCustomScaleController.clear();
    imageCapacityCustomScaleController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      clearOnRetainedBlur: () {
        imageCapacitySaveOperationEpoch++;
        imageCapacityClearSensitiveImageStateForBoundary();
      },
      title: cryptoToolText(context, 'cipher_vault.image_capacity.title'),
      subtitle: cryptoToolText(context, 'cipher_vault.image_capacity.subtitle'),
      bodyOverlay: imageCapacityProcessing || imageCapacitySaving
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('image_capacity_busy_overlay'),
              message: cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          imageCapacityBuildStagePanel(context),
          const SizedBox(height: 12),
          imageCapacityBuildConfigPanel(context),
          const SizedBox(height: 12),
          imageCapacityBuildActionRow(context),
          if (imageCapacityError != null) ...<Widget>[
            const SizedBox(height: 10),
            imageCapacityBuildErrorPanel(context),
          ],
          if (imageCapacitySavedPath != null) ...<Widget>[
            const SizedBox(height: 10),
            imageCapacityBuildSavedPanel(context),
          ],
          const SizedBox(height: 12),
          imageCapacityBuildMetricsPanel(context),
          const SizedBox(height: 12),
          imageCapacityBuildPreviewPanel(context),
        ],
      ),
    );
  }
}
