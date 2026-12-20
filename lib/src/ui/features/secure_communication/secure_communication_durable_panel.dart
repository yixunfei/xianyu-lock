import 'secure_communication_artifact_labels.dart';
import 'secure_communication_receive_controls.dart';
import 'secure_communication_exchange_actions.dart';
import 'secure_communication_exchange_import_panel.dart';
import 'secure_communication_public_identity_panel.dart';
import 'secure_communication_diagnostic_export.dart';

import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';

import '../../../features/secure_communication/application/durable_workflow_controller.dart';
import '../../../features/secure_communication/application/durable_identity_ports.dart';
import '../../../features/secure_communication/application/communication_rendezvous_ports.dart';
import '../../../features/secure_communication/application/durable_inbox_commands.dart';
import '../../../features/secure_communication/application/pairing_setup_store.dart';
import '../../../features/secure_communication/application/public_contact_card_rate_limiter.dart';
import '../../../features/secure_communication/application/runtime_operation_gate.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_admitted_transport_bindings.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_runtime_probe.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_diagnostics.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_runtime_revocation.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_workflow_factory.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_pairing_setup.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart'
    show cryptoPickerHostLifecycle;
import '../../shared/sensitive_clipboard_coordinator.dart';
import '../../../features/secure_communication/communication_artifacts.dart';
import 'secure_communication_artifact_io.dart';
import 'secure_communication_export_controls.dart';
import 'secure_communication_identity_exchange_controls.dart';
import 'secure_communication_tool_handoff.dart';
import 'secure_communication_identity_state.dart';
import 'secure_communication_operation_status.dart';
import 'secure_communication_recovery_actions.dart';
import 'secure_communication_status_banner.dart';

import 'secure_communication_durable_state.dart';
import 'secure_communication_pairing_actions.dart';
import 'secure_communication_public_card_actions.dart';
import 'secure_communication_online_return_actions.dart';
import 'secure_communication_public_card_panel.dart';
import 'secure_communication_message_actions.dart';
import 'secure_communication_pairing_progress.dart';
import 'secure_communication_pairing_controls.dart';
import 'secure_communication_lan_panel.dart';
import 'secure_communication_channel_panel.dart';
import 'secure_communication_section.dart';
import 'secure_communication_destination.dart';
import 'secure_communication_attachment_panel.dart';
import 'secure_communication_direct_panel.dart';
import 'secure_communication_session_picker.dart';
import 'secure_communication_session_controls.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_lan.dart';
import '../../../services/secure_communication_channel_session.dart';
import '../../../services/secure_communication_native_send_record_store.dart';
import '../../../services/secure_communication_native_inbox_store.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native_inbox_catalog.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native_send_catalog.dart';
import 'secure_communication_send_history.dart';
import 'secure_communication_public_carrier_actions.dart';
import 'secure_communication_public_carrier_panel.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../services/secure_communication_channel_controls.dart';

/// Actual native workflow surface. No capability override or test-provider
/// fallback is introduced here, including while a platform probe is pending.
final class SecureCommunicationDurablePanel extends StatefulWidget {
  const SecureCommunicationDurablePanel({
    required this.runtimeAdmitted,
    required this.nativePromptCoordinator,
    required this.pickerCoordinator,
    this.runtimeProbe,
    this.onRuntimeChanged,
    this.onIdentityChanged,
    this.workflowFactory = createSecureCommunicationDurableWorkflow,
    this.supportDirectory = getApplicationSupportDirectory,
    this.localPreparationAdmitted = false,
    this.selectedTransport = SecureTransportKind.automatic,
    this.explicitTransportChoice = false,
    this.pairingSetupStore = const SecureCommunicationNativePairingSetupStore(),
    this.onChannelCapabilitiesChanged,
    this.admittedTransportFactory,
    this.rendezvousPort,
    this.onSelectRelay,
    this.initialExchangePayload,
    super.key,
  });
  final SecureCommunicationExchangePayload? initialExchangePayload;
  final bool runtimeAdmitted;
  final ToolboxNativePromptInteractionCoordinator nativePromptCoordinator;
  final ToolboxPickerInteractionCoordinator pickerCoordinator;
  final SecureCommunicationRuntimeProbePort? runtimeProbe;
  final ValueChanged<SecureCommunicationRuntimeProbeResult>? onRuntimeChanged;
  final ValueChanged<SecureCommunicationIdentityState>? onIdentityChanged;
  final SecureCommunicationDurableWorkflowFactory workflowFactory;
  final Future<Directory> Function() supportDirectory;
  final bool localPreparationAdmitted;
  final SecureTransportKind selectedTransport;
  final bool explicitTransportChoice;
  final SecureCommunicationPairingSetupStore pairingSetupStore;
  final ValueChanged<List<SecureTransportCapability>>?
  onChannelCapabilitiesChanged;
  final SecureCommunicationAdmittedTransportFactory? admittedTransportFactory;
  final CommunicationRendezvousPort? rendezvousPort;
  final VoidCallback? onSelectRelay;
  @override
  State<SecureCommunicationDurablePanel> createState() => _DurablePanelState();
}

class _DurablePanelState
    extends SecureCommunicationDurableState<SecureCommunicationDurablePanel>
    with
        WidgetsBindingObserver,
        SecureCommunicationPairingActions<SecureCommunicationDurablePanel>,
        SecureCommunicationPublicCardActions<SecureCommunicationDurablePanel>,
        SecureCommunicationOnlineReturnActions<SecureCommunicationDurablePanel>,
        SecureCommunicationRecoveryActions<SecureCommunicationDurablePanel>,
        SecureCommunicationMessageActions<SecureCommunicationDurablePanel>,
        SecureCommunicationExchangeActions<SecureCommunicationDurablePanel> {
  @override
  Future<Directory> Function() get supportDirectory => widget.supportDirectory;
  @override
  SecureCommunicationPairingSetupStore get pairingSetupStore =>
      widget.pairingSetupStore;
  bool _busy = false;
  bool _active = true;
  bool _receptionProcessingAbandoned = false;
  final _pickerBoundaryGuard = ToolboxPickerSoftBoundaryGuard();
  final _clipboard = SensitiveClipboardCoordinator();
  int _activityGeneration = 0;
  int? _operationGeneration;
  bool _startupAttempted = false;
  SecureCommunicationIdentityState _identityState =
      SecureCommunicationIdentityState.checking;
  late final SecureCommunicationRuntimeOperationGate _gate;
  late final CommunicationLanController _lan;
  late final SecureCommunicationChannelSession _channels;
  @override
  SecureCommunicationChannelSession get publicCardChannels => _channels;
  String? _status;
  SecureCommunicationOperationStatusKind? _statusKind;
  @override
  bool get available =>
      mounted && _active && !_receptionProcessingAbandoned && _gate.available;
  @override
  Future<void> revalidateRuntime() async {
    _requireCurrentOperation();
    await _gate.revalidate();
    _requireCurrentOperation();
  }

  Future<void> _copySensitiveClipboard(
    BuildContext context,
    String text,
  ) async {
    await _clipboard.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.bearerLink,
      isCurrent: () => mounted && _active,
    );
  }

  void _requireCurrentOperation() {
    if (!mounted ||
        !_active ||
        _receptionProcessingAbandoned ||
        (_operationGeneration != null &&
            _operationGeneration != _activityGeneration)) {
      throw CommunicationOperationIssue.cancelled;
    }
  }

  @override
  Future<void> requireLocalPreparation() async {
    _requireCurrentOperation();
    await _gate.revalidate(localPreparation: true);
    _requireCurrentOperation();
    if (!mounted || !_active || !_gate.localAvailable) {
      throw StateError('Local preparation unavailable.');
    }
  }

  SecureCommunicationExchangePayload? _pendingExchange;

  @override
  void initState() {
    super.initState();
    _pendingExchange = widget.initialExchangePayload;
    secrets = ToolboxSecureSecretService(
      promptInteractionCoordinator: widget.nativePromptCoordinator,
    );
    artifacts = _createArtifactIo();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    _active = lifecycle == null || lifecycle == AppLifecycleState.resumed;
    _gate = SecureCommunicationRuntimeOperationGate(
      probe: () async {
        final generation = _activityGeneration;
        final result =
            await (widget.runtimeProbe ?? SecureCommunicationRuntimeProbe())
                .probe();
        SecureCommunicationDiagnostics.record(
          CommunicationDiagnosticEvent.probeCompleted,
          bits: result.nativeCapabilities.bits,
          active: _active,
        );
        if (mounted && _active && generation == _activityGeneration) {
          widget.onRuntimeChanged?.call(result);
        }
        return result.admission;
      },
      revokeNative: revokeSecureCommunicationRuntime,
    );
    _gate.setActive(_active);
    workflow = widget.workflowFactory(
      runtimeAdmitted: () => available,
      revalidate: requireAvailable,
    );
    _lan = CommunicationLanController(
      factory: createCommunicationLanEndpoint,
      revalidate: requireAvailable,
      receive: receiver.accept,
      isCurrent: () => mounted && _active,
    );
    _channels = _createChannelSession()..addListener(_channelStateChanged);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _channelStateChanged();
    });
    _scheduleIdentityRestore();
  }

  @override
  void didUpdateWidget(covariant SecureCommunicationDurablePanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    _scheduleIdentityRestore();
  }

  void _scheduleIdentityRestore() {
    if (_startupAttempted || _busy || !widget.localPreparationAdmitted) return;
    _startupAttempted = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      if (!_active || !widget.localPreparationAdmitted) {
        _startupAttempted = false;
        return;
      }
      unawaited(
        _run(() => openIdentity(create: false), localPreparation: true),
      );
    });
  }

  void _setIdentityState(SecureCommunicationIdentityState state) {
    if (!mounted) return;
    _identityState = state;
    widget.onIdentityChanged?.call(state);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _active = state == AppLifecycleState.resumed;
    final controlled =
        (state == AppLifecycleState.inactive &&
            isControlledNativePromptSoftBoundary(
              widget.nativePromptCoordinator.active,
            )) ||
        widget.pickerCoordinator.preservesPendingPickerAcross(
          cryptoPickerHostLifecycle(state),
        );
    if (!_active && !controlled) _activityGeneration++;
    if (!controlled) _gate.setActive(_active);
    if (!_active && !controlled) _suspendChannelWork();
    if (!_active && controlled) {
      _pickerBoundaryGuard.preserveActiveBoundaries(
        coordinators: [widget.pickerCoordinator],
        shouldClear: () => mounted && !_active,
        onAbandoned: () {
          _activityGeneration++;
          _gate.setActive(false);
          _suspendChannelWork();
        },
      );
    }
    if (_active) _scheduleIdentityRestore();
    if (mounted) setState(() {});
  }

  Future<void> _run(
    Future<void> Function() action, {
    bool localPreparation = false,
  }) async {
    final admitted = widget.localPreparationAdmitted || widget.runtimeAdmitted;
    if (!mounted || !_active || !admitted || _busy) return;
    final generation = _activityGeneration;
    _operationGeneration = generation;
    completion = CommunicationOperationCompletion.completed;
    final elapsed = Stopwatch()..start();
    SecureCommunicationDiagnostics.record(
      CommunicationDiagnosticEvent.operationStarted,
    );
    setState(() {
      _busy = true;
      _status = null;
      _statusKind = null;
    });
    if (localPreparation) {
      _setIdentityState(SecureCommunicationIdentityState.checking);
    }
    try {
      if (localPreparation) {
        await requireLocalPreparation();
      } else {
        await requireAvailable();
      }
      await action();
      if (!mounted || !_active || generation != _activityGeneration) return;
      if (localPreparation && identity != null) {
        _setIdentityState(SecureCommunicationIdentityState.ready);
        await revalidateRuntime();
      }
      if (mounted && _active) {
        _status = communicationOperationSuccess(
          completion,
          i18n: communicationI18n,
        );
        _statusKind = SecureCommunicationOperationStatusKind.success;
        SecureCommunicationDiagnostics.record(
          CommunicationDiagnosticEvent.operationCompleted,
          code: completion.index,
          elapsedMs: elapsed.elapsedMilliseconds,
        );
      }
    } on Object catch (error) {
      SecureCommunicationDiagnostics.record(
        CommunicationDiagnosticEvent.operationFailed,
        code: error is SecureCommunicationNativeException ? error.code : null,
        active: _active,
        elapsedMs: elapsed.elapsedMilliseconds,
      );
      if (!mounted) return;
      if (!_active || generation != _activityGeneration) {
        if (localPreparation && identity == null) _startupAttempted = false;
        return;
      }
      final missing =
          error is SecureCommunicationNativeException &&
          error.operation == 'durable_identity_recover' &&
          error.code == 14;
      if (localPreparation && identity == null) {
        _setIdentityState(
          missing
              ? SecureCommunicationIdentityState.missing
              : SecureCommunicationIdentityState.recoveryRequired,
        );
        // Native recovery revokes its lease even when no identity exists yet.
        // Refresh only local preparation so first-use creation remains reachable.
        try {
          await requireLocalPreparation();
        } on Object {
          // The refreshed platform snapshot supplies the actual missing gates.
        }
      }
      if (!mounted) return;
      _status = missing
          ? communicationText('durable_panel.no_local_communication_identity')
          : communicationOperationError(error, i18n: communicationI18n);
      _statusKind = SecureCommunicationOperationStatusKind.error;
    } finally {
      _operationGeneration = null;
      if (mounted) {
        setState(() => _busy = false);
        _scheduleIdentityRestore();
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final enabled =
        _active &&
        !_busy &&
        (widget.runtimeAdmitted ||
            (identity != null && widget.localPreparationAdmitted));
    final paired = sessionKey != null;
    final recover = paired && workflow.requiresRecovery(sessionKey!);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SecureCommunicationPairingProgress(
          identityReady: identity != null,
          pairingStarted: generation != null,
          localInvitationReady: hasCurrentInvitation,
          peerInvitationReady: hasCurrentPeerInvitation,
          paired: paired,
          recoveryRequired: recover,
          role: role,
          phase: phase,
          epoch: epoch,
        ),
        if (_busy || _status != null)
          SecureCommunicationStatusBanner(
            busy: _busy,
            message: _status,
            kind: _statusKind,
          ),
        _incomingExchangeControls(),
        _nextStep(paired, recover),
        _pairingControls(enabled, paired),
        if (identity is SecureCommunicationDurableIdentityHandle)
          _identityExchangeControls(enabled),
        _destination(
          {SecureCommunicationDestination.pairing},
          [
            if ((identity != null && storageRoot != null) ||
                importedPublicCard != null)
              _publicCardControls(enabled && identity != null),
          ],
        ),
        _destination(
          {
            SecureCommunicationDestination.conversation,
            SecureCommunicationDestination.history,
          },
          [
            if (workflow.sessionKeys.isNotEmpty)
              _sessionPicker(enabled, recover),
          ],
        ),
        if (paired) _sessionControls(enabled, recover),
        _attachmentControls(enabled, paired, recover),
        _destination(
          {
            SecureCommunicationDestination.conversation,
            SecureCommunicationDestination.pairing,
          },
          [
            SecureCommunicationReceiveControls(
              enabled: _active && !_busy && widget.localPreparationAdmitted,
              file: () => _run(importArtifact, localPreparation: true),
              paste: () => _run(pasteArtifact, localPreparation: true),
              image: () =>
                  _run(receiveFromImageSteganography, localPreparation: true),
              text: () =>
                  _run(receiveFromTextSteganography, localPreparation: true),
            ),
          ],
        ),
        _connectionControls(enabled, paired, recover),
        _channelControls(enabled && identity != null),
        _outgoingControls(enabled),
        _destination(
          {SecureCommunicationDestination.security},
          [
            SecureCommunicationDiagnosticExport(
              coordinator: widget.pickerCoordinator,
              enabled: _active && !_busy,
            ),
          ],
        ),
      ],
    );
  }

  Future<void> _dispatchOutgoing(
    SecureCommunicationArtifact artifact,
    String peerCode,
  ) async {
    if (artifact.kind == 'snapshot') {
      throw const FormatException(
        'Recovery snapshots require explicit export.',
      );
    }
    final endpoint = _lan.endpoint;
    if (endpoint == null || peerCode.isEmpty) {
      throw const CommunicationLanException(12);
    }
    _channels.bindLan(endpoint, peerCode);
    await _channels.send(
      artifact: artifact,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.lan,
        explicitUserChoice: true,
      ),
    );
    if (identical(outgoing, artifact)) outgoingTransferred = true;
    completion = CommunicationOperationCompletion.transportQueued;
  }

  Future<void> _sendSelectedChannel() async {
    final artifact = outgoing;
    if (artifact == null) throw CommunicationOperationIssue.noOutgoingArtifact;
    if (widget.selectedTransport == SecureTransportKind.airGap) {
      await saveOutgoingArtifact();
      return;
    }
    await _channels.send(
      artifact: artifact,
      selection: SecureTransportSelection(
        kind: widget.selectedTransport,
        explicitUserChoice: widget.explicitTransportChoice,
      ),
    );
    if (identical(outgoing, artifact)) outgoingTransferred = true;
    completion = CommunicationOperationCompletion.transportQueued;
  }

  void _suspendChannelWork() {
    unawaited(_channels.suspend().catchError((Object _) {}));
    _lan.stop();
    unawaited(secrets.cancelActiveSensitiveAction());
  }

  @override
  Future<void> applyAdmittedTransports() async {
    if (!mounted || !_active) return;
    final factory = widget.admittedTransportFactory;
    if (factory == null &&
        _channels.direct == null &&
        _channels.relay == null) {
      return;
    }
    final currentAdmission = transportAdmission;
    final bindings = factory == null || currentAdmission == null
        ? const SecureCommunicationAdmittedTransportBindings()
        : factory(currentAdmission);
    await _channels.bindAdmittedTransports(
      directAdapter: bindings.direct,
      relayAdapter: bindings.relay,
    );
  }

  Future<void> _cancelChannel() async {
    try {
      await _channels.cancel();
    } on Object catch (error) {
      if (mounted) {
        setState(
          () => _status = communicationOperationError(
            error,
            i18n: communicationI18n,
          ),
        );
      }
    }
  }

  Future<void> _bindDirectTransport(SecureTransportAdapter? direct) async {
    await _channels.bindAdmittedTransports(
      directAdapter: direct,
      relayAdapter: _channels.relay,
    );
  }

  @override
  void dispose() {
    _pickerBoundaryGuard.dispose();
    _clipboard.dispose();
    _channels.removeListener(_channelStateChanged);
    _channels.dispose();
    _lan.dispose();
    _gate.setActive(false);
    unawaited(secrets.cancelActiveSensitiveAction());
    WidgetsBinding.instance.removeObserver(this);
    workflow.dispose();
    localPrivate?.dispose();
    localInvitation?.dispose();
    peerInvitation?.dispose();
    admission?.dispose();
    for (final retained in retainedAdmissions) {
      retained.dispose();
    }
    if (ownsIdentity) identity?.dispose();
    portableIdentity?.dispose();
    super.dispose();
  }
}

extension _DurableChannelControls on _DurablePanelState {
  Widget _pairingControls(bool enabled, bool paired) {
    final local = widget.localPreparationAdmitted && _active && !_busy;
    return SecureCommunicationPairingControls(
      identityReady: identity != null,
      enabledActions: {
        if (local &&
            identity == null &&
            _identityState == SecureCommunicationIdentityState.missing)
          SecureCommunicationPairingAction.identity,
        if (local && identity == null)
          SecureCommunicationPairingAction.restoreIdentity,
        if (local &&
            (identity == null ||
                (ownsIdentity && workflow.restoredIdentity == null)))
          SecureCommunicationPairingAction.restore,
        if (local &&
            identity == null &&
            _identityState == SecureCommunicationIdentityState.missing &&
            workflow.sessionKeys.isEmpty)
          SecureCommunicationPairingAction.importRecovery,
        if (enabled && identity != null && workflow.canExportIdentityRecovery)
          SecureCommunicationPairingAction.exportRecovery,
        if (enabled && identity != null && generation == null)
          SecureCommunicationPairingAction.pair,
        if (enabled && identity != null) ...{
          SecureCommunicationPairingAction.restorePair,
          SecureCommunicationPairingAction.resetPair,
        },
        if (enabled && hasCurrentInvitation)
          SecureCommunicationPairingAction.invitation,
        if (enabled &&
            hasCurrentInvitation &&
            hasCurrentPeerInvitation &&
            !paired)
          SecureCommunicationPairingAction.confirm,
      },
      onAction: (action) => unawaited(
        _run(
          switch (action) {
            SecureCommunicationPairingAction.identity => () => openIdentity(
              create: true,
            ),
            SecureCommunicationPairingAction.restoreIdentity =>
              recoverLocalIdentity,
            SecureCommunicationPairingAction.restore => () => openIdentity(
              create: false,
            ),
            SecureCommunicationPairingAction.pair => startPairing,
            SecureCommunicationPairingAction.restorePair =>
              restorePendingPairing,
            SecureCommunicationPairingAction.resetPair => resetPairing,
            SecureCommunicationPairingAction.invitation => exportInvitation,
            SecureCommunicationPairingAction.confirm => confirmPairing,
            SecureCommunicationPairingAction.exportRecovery =>
              exportPortableIdentityRecovery,
            SecureCommunicationPairingAction.importRecovery =>
              importPortableIdentityRecovery,
          },
          localPreparation: {
            SecureCommunicationPairingAction.identity,
            SecureCommunicationPairingAction.restoreIdentity,
            SecureCommunicationPairingAction.restore,
            SecureCommunicationPairingAction.importRecovery,
          }.contains(action),
        ),
      ),
    );
  }

  Widget _sessionPicker(bool enabled, bool recover) =>
      SecureCommunicationSessionPicker(
        keys: workflow.sessionKeys,
        selected: sessionKey,
        onAdd: identity == null || sessionKey == null || recover
            ? null
            : () {
                final navigation = SecureCommunicationNavigation.maybeOf(
                  context,
                );
                unawaited(
                  _run(() async {
                    await resetPairing();
                    if (mounted && _active && sessionKey == null) {
                      navigation?.onSelected(
                        SecureCommunicationDestination.pairing,
                      );
                    }
                  }),
                );
              },
        enabled: enabled,
        onSelected: (key) => unawaited(
          _run(() async {
            await activateSession(key);
            await inspectSession();
          }),
        ),
      );
  Widget _sessionControls(bool enabled, bool recover) =>
      SecureCommunicationSessionControls(
        enabled: enabled,
        recoveryRequired: recover,
        canRecover: workflow.canRecoverCommand(sessionKey!),
        role: role,
        phase: phase,
        epoch: epoch,
        coordinatesEpoch: workflow.localCoordinatesEpoch(sessionKey!, epoch),
        onAction: (action) => unawaited(
          _run(switch (action) {
            SecureCommunicationSessionAction.bootstrap => bootstrap,
            SecureCommunicationSessionAction.recover => recoverCommand,
            SecureCommunicationSessionAction.inspect => inspectSession,
            SecureCommunicationSessionAction.send => send,
            SecureCommunicationSessionAction.commit => commit,
            SecureCommunicationSessionAction.outbox => readOutbox,
            SecureCommunicationSessionAction.snapshot => exportSnapshot,
          }),
        ),
      );
  void _channelStateChanged() {
    if (!mounted) return;
    widget.onChannelCapabilitiesChanged?.call(_channels.capabilities);
  }

  void _abandonReceptionProcessing() {
    _receptionProcessingAbandoned = true;
    _gate.setActive(false);
    _suspendChannelWork();
  }

  SecureCommunicationChannelSession _createChannelSession() {
    final factory = widget.admittedTransportFactory;
    final currentAdmission = transportAdmission;
    final bindings = factory == null || currentAdmission == null
        ? const SecureCommunicationAdmittedTransportBindings()
        : factory(currentAdmission);
    return SecureCommunicationChannelSession(
      revalidate: requireAvailable,
      receive: receiver.accept,
      direct: bindings.direct,
      relay: bindings.relay,
      prepareDurableReceive: receiver.prepare,
      inboxCommands: SecureCommunicationDurableInboxCommands(
        workflow: workflow,
        sessionKey: () =>
            sessionKey ?? (throw StateError('No active session.')),
        currentSlot: slot,
        revalidate: requireAvailable,
        acceptResult: (result, operation) => acceptResult(
          result,
          recoveredOperation: operation,
          inboxResult: true,
        ),
        afterConsumed: prepareScheduledUpdate,
      ),
      onReceptionProcessingAbandoned: _abandonReceptionProcessing,
      // F-012: production public-card ingress always carries the anti-abuse
      // limiter; over-limit attempts surface a user-visible throttle message.
      publicCardRateLimiter: PublicContactCardRateLimiter.productionDefaults(),
      isCurrent: () => mounted && _active,
      inboxStore: NativeSecureCommunicationInboxStore.inSupportDirectory(
        widget.supportDirectory,
        catalog: const SecureCommunicationNativeInboxCatalog(),
      ),
      publicReceptionStore:
          NativeSecureCommunicationInboxStore.publicReceptionInSupportDirectory(
            widget.supportDirectory,
            catalog:
                const SecureCommunicationNativeInboxCatalog.publicReception(),
          ),
      sendRecordStore:
          NativeSecureCommunicationSendRecordStore.inSupportDirectory(
            widget.supportDirectory,
            catalog: const SecureCommunicationNativeSendCatalog(),
          ),
    );
  }

  SecureCommunicationArtifactIo _createArtifactIo() =>
      SecureCommunicationArtifactIo(
        coordinator: widget.pickerCoordinator,
        isCurrent: () => mounted && _active,
        deliver: (artifact, target) => _channels.send(
          artifact: artifact,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.airGap,
            explicitUserChoice: true,
          ),
          fileTarget: target,
        ),
        deliverProvider: (artifact, operation) => _channels.saveProviderFile(
          artifact: artifact,
          operation: operation,
        ),
        retryFile: (id, target) => _channels.resumeSend(
          id,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.airGap,
            explicitUserChoice: true,
          ),
          fileTarget: target,
        ),
        retryProvider: (id, operation) => _channels.resumeProviderFile(
          logicalOperationId: id,
          operation: operation,
        ),
      );

  SecureCommunicationPublicCarrierActions get _publicCarriers =>
      SecureCommunicationPublicCarrierActions(
        session: _channels,
        picker: widget.pickerCoordinator,
        prompt: () =>
            prompt(communicationText('durable_panel.carrier_locator_password')),
        revalidate: requireAvailable,
        isCurrent: () => mounted && _active,
      );

  Future<void> _runChannelAction(Future<void> Function() action) =>
      _run(() async {
        if (_channels.direct == null && _channels.relay == null) {
          await applyAdmittedTransports();
        }
        await action();
      });

  Widget _channelControls(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      SecureCommunicationChannelPanel(
        session: _channels,
        relayAllowed: transportAdmission != null,
        relayAdmission: transportAdmission,
        relayGeneration: generation,
        relayScopeCurrent: (expected, expectedGeneration) =>
            available &&
            identical(transportAdmission, expected) &&
            generation != null &&
            generation!.join(',') == expectedGeneration.join(','),
        enabled: enabled,
        outgoing: outgoing,
        selectedTransport: widget.selectedTransport,
        run: _runChannelAction,
        send: _sendSelectedChannel,
        save: saveOutgoingArtifact,
        importFile: importArtifact,
        cancel: _cancelChannel,
        exportPending: () async {
          final bytes = _channels.pendingMailboxRecord?.capsule;
          if (bytes == null) {
            throw const FormatException('No pending ciphertext.');
          }
          await exportOriginalCiphertext(bytes);
        },
      ),
      _historyControls(enabled),
      _publicCarrierControls(enabled),
    ],
  );
  Widget _historyControls(bool enabled) => _destination(
    {SecureCommunicationDestination.history},
    [
      SecureCommunicationSection(
        key: const ValueKey('communication_history_section'),
        title: communicationText('send_history.send_history_and_recovery'),
        reveal:
            SecureCommunicationNavigation.maybeOf(context)?.selected ==
            SecureCommunicationDestination.history,
        child: SecureCommunicationSendHistory(
          session: _channels,
          enabled: enabled,
          selection: SecureTransportSelection(
            kind: widget.selectedTransport,
            explicitUserChoice: widget.explicitTransportChoice,
          ),
          run: _runChannelAction,
          export: (record) => exportOriginalCiphertext(record.capsule),
          verifyFile: (record) =>
              _channels.verifySavedFile(record: record, pick: artifacts.pick),
          retryFile: (record) async {
            final result = await artifacts.retry(
              record,
              title: communicationText(
                'send_history.save_original_ciphertext_again',
              ),
            );
            await requireAvailable();
            if (result.outcome ==
                ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
              throw SecureCommunicationArtifactSaveFailure.cancelled;
            }
            if (result.outcome != ToolboxPickerSaveOutcome.committed) {
              throw SecureCommunicationArtifactSaveFailure.indeterminate;
            }
            completion = CommunicationOperationCompletion.exported;
          },
          onAccepted: () =>
              completion = CommunicationOperationCompletion.transportQueued,
        ),
      ),
    ],
  );

  Widget _publicCarrierControls(bool enabled) => _destination(
    {
      SecureCommunicationDestination.channels,
      SecureCommunicationDestination.history,
    },
    [
      SecureCommunicationSection(
        key: const ValueKey('communication_public_section'),
        title: communicationText('durable_panel.public_image_carriers'),
        reveal:
            widget.selectedTransport == SecureTransportKind.publicCarrier ||
            _channels.pendingPublicRecord != null,
        child: SecureCommunicationPublicCarrierPanel(
          session: _channels,
          enabled: enabled,
          outgoing: outgoing,
          run: (action) => _run(action),
          publish: (provider) async {
            final artifact = outgoing;
            if (artifact == null) {
              throw CommunicationOperationIssue.noOutgoingArtifact;
            }
            await _publicCarriers.publish(artifact, provider);
            completion = CommunicationOperationCompletion.transportQueued;
          },
          receive: _publicCarriers.receive,
          exportPending: () async {
            final bytes = _channels.pendingPublicRecord?.capsule;
            if (bytes == null) {
              throw const FormatException('No pending ciphertext.');
            }
            await exportOriginalCiphertext(bytes);
          },
        ),
      ),
    ],
  );
}

extension _DurableWorkspacePresentation on _DurablePanelState {
  Widget _incomingExchangeControls() => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      if (_pendingExchange != null)
        SecureCommunicationExchangeImportPanel(
          payload: _pendingExchange!,
          enabled: _active && !_busy && widget.localPreparationAdmitted,
          onImport: () => _run(() async {
            final payload = _pendingExchange!;
            await receiveExchangePayload(payload);
            _pendingExchange = null;
          }, localPreparation: true),
        ),
      if (importedPublicIdentity != null)
        SecureCommunicationPublicIdentityPanel(
          identity: importedPublicIdentity!,
          peer: transportAdmission?.facts ?? peerInvitation?.facts,
        ),
    ],
  );

  Widget _identityExchangeControls(bool enabled) {
    final handle = identity;
    if (handle is! SecureCommunicationDurableIdentityHandle) {
      return const SizedBox.shrink();
    }
    final publicIdentity = SecureCommunicationPublicIdentity.fromFacts(
      handle.facts,
    );
    final payload = SecureCommunicationExchangePayload.publicIdentity(
      publicIdentity,
    );
    return _destination(
      {
        SecureCommunicationDestination.pairing,
        SecureCommunicationDestination.security,
      },
      [
        SecureCommunicationIdentityExchangeControls(
          identity: publicIdentity,
          enabled: enabled,
          run: (action) => _run(action),
          openImage: () async {
            final returned = await openCommunicationExchangeTool(
              context,
              steganography: true,
              outgoing: payload,
            );
            if (returned != null) await receiveExchangePayload(returned);
          },
          openText: () async {
            final returned = await openCommunicationTextSteganographyTool(
              context,
              identity: publicIdentity,
            );
            if (returned != null) await receiveExchangePayload(returned);
          },
          openRecovery: workflow.canExportIdentityRecovery
              ? exportPortableIdentityRecoveryToSteganography
              : null,
        ),
      ],
    );
  }

  Widget _destination(
    Set<SecureCommunicationDestination> destinations,
    List<Widget> children,
  ) => SecureCommunicationDestinationView(
    destinations: destinations,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: children,
    ),
  );

  Widget _outgoingControls(bool enabled) {
    final artifact = outgoing;
    if (artifact == null) return const SizedBox.shrink();
    return _destination(
      {
        SecureCommunicationDestination.conversation,
        SecureCommunicationDestination.pairing,
      },
      [
        const SizedBox(height: 8),
        SecureCommunicationSection(
          key: const ValueKey('communication_outgoing_section'),
          title: outgoingTransferred
              ? communicationText(
                  'durable_panel.transferred_ciphertext_delivery_unconfirmed',
                )
              : communicationText(
                  'durable_panel.current_communication_ciphertext',
                ),
          subtitle: communicationI18n.t(
            'toolbox.crypto.secure_communication.artifact_size_summary',
            params: {
              'kind': communicationArtifactLabel(
                artifact.kind,
                i18n: communicationI18n,
              ),
              'bytes': artifact.bytes.length,
            },
          ),
          reveal: true,
          child: Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              SecureCommunicationExportControls(
                artifact: artifact,
                enabled: enabled,
                run: (action) => _run(action),
                isCurrent: () => available,
                openSteganography: () async {
                  final returned = await openCommunicationExchangeTool(
                    context,
                    steganography: true,
                    outgoing: SecureCommunicationExchangePayload.artifact(
                      artifact,
                    ),
                  );
                  if (returned != null) await receiveExchangePayload(returned);
                },
                onCompleted: (value) {
                  completion = value;
                  if (value == CommunicationOperationCompletion.copied &&
                      identical(outgoing, artifact)) {
                    outgoingTransferred = true;
                  }
                },
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _attachmentControls(bool enabled, bool paired, bool recover) =>
      _destination(
        {SecureCommunicationDestination.conversation},
        [
          if (paired && storageRoot != null)
            SecureCommunicationSection(
              key: const ValueKey('communication_attachment_section'),
              title: communicationText('durable_panel.encrypted_attachments'),
              child: SecureCommunicationAttachmentPanel(
                enabled: enabled,
                managementOnly: recover,
                runExclusive: (action) => _run(action),
                storageRoot: storageRoot!,
                sessionKey: sessionKey!,
                coordinator: artifacts.coordinator,
                isCurrent: () =>
                    mounted &&
                    _active &&
                    !_receptionProcessingAbandoned &&
                    (_operationGeneration == null ||
                        _operationGeneration == _activityGeneration),
                revalidate: requireAvailable,
                sendManifest: sendAttachmentManifest,
              ),
            ),
        ],
      );

  Widget _connectionControls(bool enabled, bool paired, bool recover) =>
      _destination(
        {SecureCommunicationDestination.channels},
        [
          if (paired)
            SecureCommunicationSection(
              key: const ValueKey('communication_direct_section'),
              title: communicationText('durable_panel.internet_direct_quic'),
              reveal: widget.selectedTransport == SecureTransportKind.direct,
              child: SecureCommunicationDirectPanel(
                enabled: enabled && !recover,
                isCurrent: () => mounted && _active,
                admission: transportAdmission,
                generation: generation,
                run: (action) => _run(action),
                onConfigured: _bindDirectTransport,
                prepareReceive: receiver.prepare,
                onReceive: (artifact, beforeDispatch) =>
                    receiveArtifact(artifact, beforeDispatch: beforeDispatch),
                rendezvousPort: widget.rendezvousPort,
                onSelectRelay: widget.onSelectRelay == null
                    ? null
                    : () {
                        if (available &&
                            !_channels.busy &&
                            !_channels.requiresReopen &&
                            transportAdmission != null) {
                          widget.onSelectRelay!();
                        }
                      },
              ),
            ),
          if (Platform.isWindows)
            SecureCommunicationSection(
              key: const ValueKey('communication_lan_section'),
              title: communicationText('durable_panel.local_network_lan'),
              reveal: widget.selectedTransport == SecureTransportKind.lan,
              child: SecureCommunicationLanPanel(
                controller: _lan,
                enabled: enabled && identity != null,
                outgoing: outgoing,
                run: (action) => _run(action),
                onCompleted: (value) => completion = value,
                sendOutgoing: _dispatchOutgoing,
                onPeerChanged: (peer) => _channels.bindLan(_lan.endpoint, peer),
              ),
            ),
        ],
      );

  Widget _nextStep(bool paired, bool recover) {
    final navigation = SecureCommunicationNavigation.maybeOf(context);
    if (navigation == null || (paired && !recover)) {
      return const SizedBox.shrink();
    }
    final target = recover
        ? SecureCommunicationDestination.history
        : SecureCommunicationDestination.pairing;
    if (navigation.selected != SecureCommunicationDestination.conversation) {
      return const SizedBox.shrink();
    }
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              recover
                  ? communicationText(
                      'durable_panel.recover_the_unfinished_operation_before_messaging',
                    )
                  : communicationText(
                      'durable_panel.no_paired_conversation_selected_choose_one_in',
                    ),
            ),
            const SizedBox(height: 8),
            OutlinedButton.icon(
              key: const ValueKey('communication_next_step'),
              onPressed: () => navigation.onSelected(target),
              icon: Icon(target.icon),
              label: Text(target.label(context)),
            ),
          ],
        ),
      ),
    );
  }

  Widget _publicCardControls(bool enabled) =>
      SecureCommunicationPublicCardPanel(
        enabled: enabled,
        canStartPairing: generation == null && sessionKey == null,
        local: publicCard,
        imported: importedPublicCard,
        onRead: () => _run(readPublicCard),
        onPublish: () => _run(() => publishPublicCard()),
        onRotate: () => _run(() => publishPublicCard(rotate: true)),
        onExport: () => _run(exportPublicCard),
        onExportToSteganography: () => _run(() async {
          final card = await preparePublicCardExport();
          if (!mounted) throw CommunicationOperationIssue.cancelled;
          final returned = await openCommunicationExchangeTool(
            context,
            steganography: true,
            outgoing: SecureCommunicationExchangePayload.contactCard(
              card.signedBytes,
            ),
          );
          if (returned != null) await receiveExchangePayload(returned);
        }),
        onImport: () => _run(importPublicCard),
        onSelectLocal: (entry) => _run(() => selectLocalPublicEntry(entry)),
        onReceiveLocal: (entry) => _run(() => receiveLocalPublicEntry(entry)),
        onSelectPeer: (entry) => _run(() => selectPeerPublicEntry(entry)),
        onCopySensitive: _copySensitiveClipboard,
        onSendPeer: (entry) => _run(() => sendPeerPublicInvitation(entry)),
        onRecoverPeer: (entry) =>
            _run(() => recoverPeerPublicInvitation(entry)),
        pendingPeerEntryId: role == 1 && sessionKey == null ? generation : null,
        pendingLocalEntryId:
            role == 2 &&
                sessionKey == null &&
                pendingSetup?.publicCardRecipient == true &&
                !hasCurrentPeerInvitation &&
                !_channels.pending
            ? generation
            : null,
      );
}
