import 'dart:async';

import '../../../features/secure_communication/communication_artifacts.dart';

import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';

import '../../../features/secure_communication/application/durable_workflow_controller.dart';
import '../../../features/secure_communication/application/communication_rendezvous_ports.dart';
import '../../../features/secure_communication/application/identity_use_cases.dart';
import '../../../features/secure_communication/application/runtime_capability_admission.dart';
import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../features/secure_communication/domain/secure_communication_limits.dart';
import '../../../features/secure_communication/domain/secure_time_slot.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_workflow_factory.dart';
import '../../../features/secure_communication/infrastructure/secure_communication_input_codec.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_runtime_probe.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_diagnostics.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_admitted_transport_bindings.dart';
import '../../../i18n/app_i18n.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../shared/crypto_picker/crypto_picker_platform_policy.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart'
    show cryptoPickerHostLifecycle;
import '../../shared/sensitive_ui_operation_epoch.dart';
import 'secure_communication_workspace_panel.dart';
import 'secure_communication_durable_panel.dart';
import 'secure_communication_ephemeral_panel.dart';
import 'secure_communication_identity_state.dart';
import 'secure_communication_page_components.dart';
import 'secure_communication_profile_panel.dart';
import '../../../features/secure_communication/application/software_ephemeral_session.dart';
import '../../../features/secure_communication/application/software_ephemeral_peer.dart';
import '../../../features/secure_communication/infrastructure/native/software_ephemeral_native.dart';
import '../../../features/secure_communication/infrastructure/transport/software_ephemeral_tcp.dart';
import 'secure_communication_page_sections.dart';
import 'secure_communication_section.dart';
import 'secure_communication_destination.dart';
import 'secure_communication_shell.dart';
import 'secure_communication_context_bar.dart';

SoftwareEphemeralHostLifecycle _mapEphemeralLifecycle(
  AppLifecycleState state,
) => switch (state) {
  AppLifecycleState.resumed => SoftwareEphemeralHostLifecycle.resumed,
  AppLifecycleState.inactive => SoftwareEphemeralHostLifecycle.inactive,
  AppLifecycleState.paused => SoftwareEphemeralHostLifecycle.paused,
  AppLifecycleState.detached => SoftwareEphemeralHostLifecycle.detached,
  AppLifecycleState.hidden => SoftwareEphemeralHostLifecycle.hidden,
};

SecureCommunicationPage buildSecureCommunicationPage() =>
    const SecureCommunicationPage();

class SecureCommunicationPage extends StatefulWidget {
  const SecureCommunicationPage({
    this.runtimeProbe,
    this.initialExchangePayload,
    this.workflowFactory = createSecureCommunicationDurableWorkflow,
    this.supportDirectory = getApplicationSupportDirectory,
    this.nativePromptCoordinator,
    this.pickerCoordinator,
    this.admittedTransportFactory,
    this.rendezvousPort,
    super.key,
  });

  final SecureCommunicationExchangePayload? initialExchangePayload;
  final SecureCommunicationRuntimeProbePort? runtimeProbe;
  final SecureCommunicationDurableWorkflowFactory workflowFactory;
  final Future<Directory> Function() supportDirectory;
  final ToolboxNativePromptInteractionCoordinator? nativePromptCoordinator;
  final ToolboxPickerInteractionCoordinator? pickerCoordinator;
  final SecureCommunicationAdmittedTransportFactory? admittedTransportFactory;
  final CommunicationRendezvousPort? rendezvousPort;

  @override
  State<SecureCommunicationPage> createState() =>
      _SecureCommunicationPageState();
}

class _SecureCommunicationPageState extends State<SecureCommunicationPage>
    with WidgetsBindingObserver {
  final _durablePanelKey = GlobalKey();
  SecureCommunicationDestination _destination =
      SecureCommunicationDestination.conversation;
  late final ToolboxNativePromptInteractionCoordinator _nativePrompts;
  late final ToolboxPickerInteractionCoordinator _pickers;
  bool _hostActive = true;
  final _pickerBoundaryGuard = ToolboxPickerSoftBoundaryGuard();
  bool get _controlledBoundary =>
      isControlledNativePromptSoftBoundary(_nativePrompts.active) ||
      isControlledPickerSoftBoundary(_pickers.active);
  final SecureCommunicationNativeGateway _nativeGateway =
      const SecureCommunicationNativeGateway();
  final SecureCommunicationNativeGateway _softwareEphemeralGateway =
      const SecureCommunicationNativeGateway(softwareEphemeralMode: true);
  late SecureCommunicationRuntimeProbePort _runtimeProbe;
  SecureCommunicationRuntimeProbeResult? _runtimeProbeResult;
  SecureCommunicationProfile _profile = SecureCommunicationProfile.strictV1;
  SecureTransportKind _selectedTransport = SecureTransportKind.automatic;
  bool _transportChoiceConfirmed = false;
  final SoftwareEphemeralSessionController _softwareEphemeral =
      SoftwareEphemeralSessionController();
  late final SoftwareEphemeralSessionWorkflow _softwareEphemeralWorkflow =
      SoftwareEphemeralSessionWorkflow(
        identityGateway: _softwareEphemeralGateway,
        sessionGateway: _softwareEphemeralGateway,
        lifecycle: _softwareEphemeral,
      );
  late final SoftwareEphemeralPeer _ephemeralPeer = SoftwareEphemeralPeer(
    lifecycle: _softwareEphemeral,
    factory: const NativeEphemeralEndpointFactory(),
    transport: const EphemeralTcpTransport(),
  );
  List<SecureTransportCapability> _channelCapabilities = const [];
  bool _capabilitiesRefreshing = true;
  int _probeGeneration = 0;
  SecureCommunicationIdentityState _identityState =
      SecureCommunicationIdentityState.checking;

  bool get _awaitingIdentity {
    final admission = _runtimeProbeResult?.admission;
    if (admission == null || !admission.localIdentityPreparationAvailable) {
      return false;
    }
    const identityDependent = {
      SecureCommunicationAdmissionGate.durableIdentityRecovery,
      SecureCommunicationAdmissionGate.mlsProvider,
      SecureCommunicationAdmissionGate.protectedMessageIo,
    };
    final missing = admission.missingGatesFor(_profile);
    return (_identityState == SecureCommunicationIdentityState.checking ||
            _identityState == SecureCommunicationIdentityState.missing) &&
        missing.isNotEmpty &&
        missing.every(identityDependent.contains);
  }

  @override
  void initState() {
    super.initState();
    if (widget.initialExchangePayload?.kind != null &&
        widget.initialExchangePayload!.kind !=
            SecureCommunicationExchangeKind.artifact) {
      _destination = SecureCommunicationDestination.pairing;
    }
    _nativePrompts =
        widget.nativePromptCoordinator ??
        ToolboxNativePromptInteractionCoordinator(
          scope: 'secure-communication',
        );
    _pickers =
        widget.pickerCoordinator ??
        createCryptoPickerInteractionCoordinator(
          operationDomain: _nativePrompts.operationDomain,
        );
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _softwareEphemeral.onLifecycle(_mapEphemeralLifecycle(lifecycle));
      _hostActive = lifecycle == AppLifecycleState.resumed;
      _nativePrompts.updateLifecycle(nativePromptHostLifecycle(lifecycle));
      _pickers.updateLifecycle(cryptoPickerHostLifecycle(lifecycle));
    }
    WidgetsBinding.instance.addObserver(this);
    _softwareEphemeral.addListener(_ephemeralChanged);
    _runtimeProbe = widget.runtimeProbe ?? SecureCommunicationRuntimeProbe();
    _startCapabilityProbe(updateLoadingState: false);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _softwareEphemeral.onLifecycle(_mapEphemeralLifecycle(state));
    _nativePrompts.updateLifecycle(nativePromptHostLifecycle(state));
    _pickers.updateLifecycle(cryptoPickerHostLifecycle(state));
    _hostActive = state == AppLifecycleState.resumed;
    SecureCommunicationDiagnostics.record(
      CommunicationDiagnosticEvent.lifecycle,
      code: state.index,
      active: _hostActive,
      controlled: _controlledBoundary,
    );
    if (((state == AppLifecycleState.inactive || _hostActive) &&
            _controlledBoundary) ||
        _pickers.preservesPendingPickerAcross(
          cryptoPickerHostLifecycle(state),
        )) {
      if (!_hostActive) {
        _pickerBoundaryGuard.preserveActiveBoundaries(
          coordinators: [_pickers],
          shouldClear: () => mounted && !_hostActive,
          onAbandoned: () {
            _probeGeneration++;
            setState(() {
              _runtimeProbeResult = null;
              _capabilitiesRefreshing = true;
            });
          },
        );
      }
      setState(() {});
      return;
    }
    if (state == AppLifecycleState.resumed) {
      _startCapabilityProbe();
    } else {
      _probeGeneration++;
      setState(() {
        _runtimeProbeResult = null;
        _capabilitiesRefreshing = true;
      });
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (mounted && event.viewId == View.of(context).viewId) {
      _nativePrompts.updateViewFocused(
        event.state == ui.ViewFocusState.focused,
      );
      _softwareEphemeral.onViewFocusChanged(
        event.state == ui.ViewFocusState.focused,
      );
      _pickers.updateViewFocused(event.state == ui.ViewFocusState.focused);
      setState(() {});
      SecureCommunicationDiagnostics.record(
        CommunicationDiagnosticEvent.viewFocus,
        active: event.state == ui.ViewFocusState.focused,
        controlled: _controlledBoundary,
      );
    }
  }

  @override
  void dispose() {
    _softwareEphemeral.removeListener(_ephemeralChanged);
    _ephemeralPeer.dispose();
    _softwareEphemeral.dispose();
    _pickerBoundaryGuard.dispose();
    WidgetsBinding.instance.removeObserver(this);
    if (widget.pickerCoordinator == null) _pickers.dispose();
    if (widget.nativePromptCoordinator == null) _nativePrompts.dispose();
    super.dispose();
  }

  void _ephemeralChanged() {
    if (mounted) setState(() {});
  }

  void _focusDurablePanel() =>
      _selectDestination(SecureCommunicationDestination.pairing);

  void _selectDestination(SecureCommunicationDestination destination) {
    if (_destination == destination) return;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() => _destination = destination);
  }

  @override
  void didUpdateWidget(covariant SecureCommunicationPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.runtimeProbe, widget.runtimeProbe)) {
      _runtimeProbe = widget.runtimeProbe ?? SecureCommunicationRuntimeProbe();
      _runtimeProbeResult = null;
      _startCapabilityProbe();
    }
  }

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final runtimeState = SecureCommunicationRuntimeState.fromProbe(
      _runtimeProbeResult,
    );
    final profileAvailable =
        _hostActive &&
        !_capabilitiesRefreshing &&
        runtimeState.isProfileAvailable(_profile);
    return SecureCommunicationNavigation(
      selected: _destination,
      onSelected: _selectDestination,
      child: SecureCommunicationShell(
        title: i18n.t('toolbox.crypto.secure_communication.title'),
        selected: _destination,
        onSelected: _selectDestination,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SecureCommunicationReadinessBanner(
              runtimeState: runtimeState,
              profile: _profile,
              refreshing: _capabilitiesRefreshing,
              identityState: _awaitingIdentity ? _identityState : null,
            ),
            SecureCommunicationContextBar(
              profile: _profile,
              transport: _selectedTransport,
            ),
            if (!_profile.isSoftwareEphemeral)
              SecureCommunicationDestinationView(
                destinations: const {SecureCommunicationDestination.channels},
                child: _buildWorkspace(i18n, runtimeState, profileAvailable),
              ),
            if (_profile.isSoftwareEphemeral)
              SecureCommunicationDestinationView(
                destinations: const {
                  SecureCommunicationDestination.conversation,
                },
                child: SecureCommunicationEphemeralPanel(
                  peer: _ephemeralPeer,
                  workflow: _softwareEphemeralWorkflow,
                  runtimeAdmitted: profileAvailable,
                  riskAcknowledged: _softwareEphemeral.riskAcknowledged,
                  onAcknowledge: _acknowledgeSoftwareEphemeral,
                  onClosed: _closeSoftwareEphemeral,
                ),
              )
            else
              _buildDurablePanel(profileAvailable),
            if (_profile.isSoftwareEphemeral) _ephemeralNavigationHint(),
            SecureCommunicationDestinationView(
              destinations: const {SecureCommunicationDestination.security},
              child: _buildSecurity(runtimeState),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDurablePanel(bool profileAvailable) =>
      SecureCommunicationDurablePanel(
        key: _durablePanelKey,
        initialExchangePayload: widget.initialExchangePayload,
        runtimeAdmitted: profileAvailable,
        runtimeProbe: _runtimeProbe,
        nativePromptCoordinator: _nativePrompts,
        pickerCoordinator: _pickers,
        workflowFactory: widget.workflowFactory,
        supportDirectory: widget.supportDirectory,
        admittedTransportFactory: widget.admittedTransportFactory,
        rendezvousPort: widget.rendezvousPort,
        onIdentityChanged: (state) {
          if (mounted) setState(() => _identityState = state);
        },
        onRuntimeChanged: (result) {
          if (!mounted) return;
          _probeGeneration++;
          setState(() {
            _runtimeProbeResult = result;
            _capabilitiesRefreshing = false;
          });
        },
        localPreparationAdmitted:
            _hostActive &&
            !_capabilitiesRefreshing &&
            (_runtimeProbeResult?.admission.localIdentityPreparationAvailable ??
                false),
        selectedTransport: _selectedTransport,
        explicitTransportChoice: _transportChoiceConfirmed,
        onSelectRelay: () => _selectTransport(SecureTransportKind.relay),
        onChannelCapabilitiesChanged: (values) {
          if (mounted && !identical(values, _channelCapabilities)) {
            setState(() => _channelCapabilities = values);
          }
        },
      );

  Widget _ephemeralNavigationHint() => SecureCommunicationDestinationView(
    destinations: const {
      SecureCommunicationDestination.pairing,
      SecureCommunicationDestination.channels,
      SecureCommunicationDestination.history,
    },
    child: Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.page.temporary_connections_pairing_and_messaging_are_in',
              ),
            ),
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: () => _selectDestination(
                SecureCommunicationDestination.conversation,
              ),
              icon: const Icon(Icons.forum_outlined),
              label: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.page.open_conversation',
                ),
              ),
            ),
          ],
        ),
      ),
    ),
  );

  Widget _buildSecurity(SecureCommunicationRuntimeState runtimeState) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      SecureCommunicationProfilePanel(
        key: const ValueKey('communication_security_details'),
        profile: _profile,
        hostActive: _hostActive,
        refreshing: _capabilitiesRefreshing,
        awaitingIdentity: _awaitingIdentity,
        runtimeState: runtimeState,
        softwareEphemeralAcknowledged: _softwareEphemeral.riskAcknowledged,
        onProfileChanged: _handleProfileChanged,
        admissionGateLabel: _admissionGateLabel,
      ),
      const SizedBox(height: 14),
      SecureCommunicationSection(
        key: const ValueKey('communication_capability_details'),
        title: AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.page.capability_details_and_inspection_tools',
        ),
        child: SecureCommunicationPageSections(
          profile: _profile,
          runtimeState: runtimeState,
          channelCapabilities: _channelCapabilities,
          capabilitiesRefreshing: _capabilitiesRefreshing,
          onCreateIdentity: _showIdentity,
          onInspectCapsule: _showInspectCapsule,
          onFocusDurablePanel: _focusDurablePanel,
        ),
      ),
    ],
  );

  Widget _buildWorkspace(
    AppI18n i18n,
    SecureCommunicationRuntimeState runtimeState,
    bool profileAvailable,
  ) => SecureCommunicationWorkspacePanel(
    channelCapabilities: _channelCapabilities,
    showLegacyMetrics: false,
    i18n: i18n,
    profile: _profile,
    selectedTransport: _selectedTransport,
    explicitTransportChoice: _transportChoiceConfirmed,
    mlsProviderAvailable: runtimeState.mlsProviderAvailable,
    softwareEphemeralProviderAvailable: runtimeState.softwareEphemeralAvailable,
    persistenceCapabilities: runtimeState.persistenceCapabilities,
    protectedSurfaceAvailable: runtimeState.protectedSurfaceAvailable,
    runtimeAdmissionAvailable: profileAvailable,
    capabilitiesRefreshing: _capabilitiesRefreshing,
    onRefreshCapabilities: _refreshCapabilities,
    onTransportChanged: _selectTransport,
  );

  void _selectTransport(SecureTransportKind kind) {
    if (!mounted || !_hostActive) return;
    setState(() {
      _selectedTransport = kind;
      _transportChoiceConfirmed = kind != SecureTransportKind.automatic;
    });
  }

  void _handleProfileChanged(SecureCommunicationProfile value) {
    if (!value.isSoftwareEphemeral) {
      _softwareEphemeralWorkflow.close();
      setState(() => _profile = value);
      return;
    }
    unawaited(_confirmSoftwareEphemeralProfile());
  }

  void _acknowledgeSoftwareEphemeral() {
    unawaited(() async {
      final generation = _softwareEphemeral.generation;
      final confirmed = await _showSoftwareEphemeralRiskDialog();
      if (!mounted || confirmed != true) return;
      if (!_softwareEphemeral.acknowledgeRisk(expectedGeneration: generation)) {
        return;
      }
      setState(() {});
    }());
  }

  Future<void> _confirmSoftwareEphemeralProfile() async {
    final generation = _softwareEphemeral.generation;
    final confirmed = await _showSoftwareEphemeralRiskDialog();
    if (!mounted || confirmed != true) return;
    if (!_softwareEphemeral.acknowledgeRisk(expectedGeneration: generation)) {
      return;
    }
    setState(() => _profile = SecureCommunicationProfile.softwareEphemeralV1);
  }

  void _closeSoftwareEphemeral() {
    _softwareEphemeralWorkflow.close();
    if (mounted) setState(() {});
  }

  int _currentSlot() => SecureTimeSlot.now();

  void _refreshCapabilities() => _startCapabilityProbe();

  void _startCapabilityProbe({bool updateLoadingState = true}) {
    final generation = ++_probeGeneration;
    if (updateLoadingState) {
      setState(() => _capabilitiesRefreshing = true);
    }
    unawaited(_completeCapabilityProbe(generation));
  }

  Future<void> _completeCapabilityProbe(int generation) async {
    final clock = Stopwatch()..start();
    SecureCommunicationDiagnostics.record(
      CommunicationDiagnosticEvent.probeStarted,
    );
    try {
      final result = await _runtimeProbe.probe().timeout(
        const Duration(seconds: 5),
      );
      SecureCommunicationDiagnostics.record(
        CommunicationDiagnosticEvent.probeCompleted,
        bits: result.nativeCapabilities.bits,
        elapsedMs: clock.elapsedMilliseconds,
      );
      if (!mounted || generation != _probeGeneration) {
        return;
      }
      setState(() {
        _runtimeProbeResult = result;
        _capabilitiesRefreshing = false;
      });
    } on Object {
      SecureCommunicationDiagnostics.record(
        CommunicationDiagnosticEvent.probeFailed,
        elapsedMs: clock.elapsedMilliseconds,
      );
      if (!mounted || generation != _probeGeneration) {
        return;
      }
      setState(() {
        _runtimeProbeResult = null;
        _capabilitiesRefreshing = false;
      });
    }
  }
}

extension _CommunicationDialogPresentation on _SecureCommunicationPageState {
  Future<bool?> _showSoftwareEphemeralRiskDialog() {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          i18n.t(
            'toolbox.crypto.secure_communication.page.enable_software_ephemeral_communication',
          ),
        ),
        content: SingleChildScrollView(
          child: Text(
            i18n.t(
              'toolbox.crypto.secure_communication.page.keys_and_sessions_remain_in_this_process',
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(i18n.t('toolbox.crypto.common.cancel')),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(dialogContext).colorScheme.error,
              foregroundColor: Theme.of(dialogContext).colorScheme.onError,
            ),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              i18n.t(
                'toolbox.crypto.secure_communication.page.i_understand_the_risks_and_want_to',
              ),
            ),
          ),
        ],
      ),
    );
  }

  void _showUnavailable(BuildContext context, AppI18n i18n) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          i18n.t('toolbox.crypto.secure_communication.provider_unavailable'),
        ),
      ),
    );
  }

  Future<void> _showIdentity(BuildContext context, AppI18n i18n) async {
    CommunicationIdentityHandle? identity;
    try {
      final nowSlot = _currentSlot();
      identity = CreateIdentityUseCase(_nativeGateway)(
        notBeforeSlot: nowSlot,
        notAfterSlot: nowSlot + 24 * 60,
      );
      final certificate = identity.exportCertificate();
      final rootPublicKey = identity.exportRootPublicKey();
      if (!context.mounted) {
        return;
      }
      await showDialog<void>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: Text(
            i18n.t('toolbox.crypto.secure_communication.identity_self_test_ok'),
          ),
          content: SelectableText(
            '${i18n.t('toolbox.crypto.secure_communication.identity_self_test_detail')}\n\n'
            '${i18n.t('toolbox.crypto.secure_communication.certificate_bytes')}: '
            '${certificate.length}\n'
            '${i18n.t('toolbox.crypto.secure_communication.root_public_key')}: '
            '${SecureCommunicationEncodedInputCodec.groupedHex(rootPublicKey)}',
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(i18n.t('toolbox.crypto.common.close')),
            ),
          ],
        ),
      );
    } on Object {
      if (context.mounted) {
        _showUnavailable(context, i18n);
      }
    } finally {
      identity?.dispose();
    }
  }

  Future<void> _showInspectCapsule(BuildContext context, AppI18n i18n) async {
    final encoded = await _requestCapsuleBytes(context, i18n);
    if (!context.mounted || encoded == null) {
      return;
    }
    try {
      final facts = _nativeGateway.inspectCapsule(encoded);
      if (!context.mounted) {
        return;
      }
      await showDialog<void>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: Text(
            i18n.t('toolbox.crypto.secure_communication.capsule_inspected'),
          ),
          content: SelectableText(
            '${i18n.t('toolbox.crypto.secure_communication.bucket')}: '
            '${facts.bucketId}\n'
            '${i18n.t('toolbox.crypto.secure_communication.encoded_bytes')}: '
            '${facts.encodedBytes}',
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(i18n.t('toolbox.crypto.common.close')),
            ),
          ],
        ),
      );
    } on Object {
      if (context.mounted) {
        _showUnavailable(context, i18n);
      }
    }
  }

  Future<Uint8List?> _requestCapsuleBytes(
    BuildContext context,
    AppI18n i18n,
  ) async {
    final controller = TextEditingController();
    try {
      final value = await showDialog<String>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: Text(
            i18n.t('toolbox.crypto.secure_communication.inspect_capsule'),
          ),
          content: TextField(
            controller: controller,
            maxLines: 5,
            maxLength: SecureCommunicationLimits.maxCapsuleBytes * 2,
            autofocus: true,
            decoration: InputDecoration(
              hintText: i18n.t(
                'toolbox.crypto.secure_communication.encoded_input_hint',
              ),
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(i18n.t('toolbox.crypto.common.close')),
            ),
            FilledButton(
              onPressed: () => Navigator.of(dialogContext).pop(controller.text),
              child: Text(i18n.t('toolbox.crypto.common.continue')),
            ),
          ],
        ),
      );
      if (value == null) {
        return null;
      }
      return SecureCommunicationEncodedInputCodec.decode(
        value,
        maximumBytes: SecureCommunicationLimits.maxCapsuleBytes,
      );
    } on FormatException {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.page.invalid_or_oversized_ciphertext_check_the_pasted',
              ),
            ),
          ),
        );
      }
      return null;
    } finally {
      controller.dispose();
    }
  }

  String _admissionGateLabel(
    AppI18n i18n,
    SecureCommunicationAdmissionGate gate,
  ) {
    final suffix = switch (gate) {
      SecureCommunicationAdmissionGate.releasePlatform => 'release_platform',
      SecureCommunicationAdmissionGate.nativeAbi => 'native_abi',
      SecureCommunicationAdmissionGate.identity => 'identity',
      SecureCommunicationAdmissionGate.durableIdentityRecovery =>
        'durable_identity_recovery',
      SecureCommunicationAdmissionGate.nativeDeviceKeyBinding =>
        'native_device_key_binding',
      SecureCommunicationAdmissionGate.mlsProvider => 'mls_provider',
      SecureCommunicationAdmissionGate.protectedMessageIo =>
        'protected_message_io',
      SecureCommunicationAdmissionGate.nativeEncryptedStorage =>
        'native_encrypted_storage',
      SecureCommunicationAdmissionGate.nativeDurableTransactions =>
        'native_durable_transactions',
      SecureCommunicationAdmissionGate.nativeRollbackProtection =>
        'native_rollback_protection',
      SecureCommunicationAdmissionGate.protectedDisplay => 'protected_display',
      SecureCommunicationAdmissionGate.nativeSecretHandles =>
        'native_secret_handles',
      SecureCommunicationAdmissionGate.platformDeviceKeyWrapping =>
        'platform_device_key_wrapping',
      SecureCommunicationAdmissionGate.platformEncryptedRecordStore =>
        'platform_encrypted_record_store',
      SecureCommunicationAdmissionGate.platformExactRollbackCheckpoint =>
        'platform_exact_rollback_checkpoint',
      SecureCommunicationAdmissionGate.nativePairingConfirmation =>
        'native_pairing_confirmation',
      SecureCommunicationAdmissionGate.softwareEphemeralProvider =>
        'software_ephemeral_provider',
    };
    return i18n.t('toolbox.crypto.secure_communication.gate.$suffix');
  }
}
