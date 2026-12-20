import '../../../i18n/app_i18n.dart';

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/secure_communication/application/communication_direct_ports.dart';
import '../../../features/secure_communication/application/durable_job_ports.dart';
import '../../../features/secure_communication/application/durable_job_runner.dart';
import '../../../features/secure_communication/application/communication_rendezvous_configuration.dart';
import '../../../features/secure_communication/application/communication_rendezvous_controller.dart';
import '../../../features/secure_communication/application/communication_rendezvous_ports.dart';
import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../features/secure_communication/domain/communication_artifact.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_direct.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_communication_rendezvous.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_direct_quic_transport.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import 'pending_ciphertext_dialog.dart';
import 'secure_communication_status_banner.dart';

/// A foreground, explicitly configured Internet route for an established MLS
/// session. The owning page supplies strict admission and durable inbox actions.
final class SecureCommunicationDirectPanel extends StatefulWidget {
  const SecureCommunicationDirectPanel({
    required this.enabled,
    required this.isCurrent,
    required this.admission,
    required this.generation,
    required this.run,
    required this.onConfigured,
    required this.prepareReceive,
    required this.onReceive,
    this.factory = createCommunicationDirectEndpoint,
    this.rendezvousPort,
    this.onSelectRelay,
    super.key,
  });
  final bool enabled;

  /// Checks the parent session/activity token, independently of operation busy state.
  final bool Function() isCurrent;
  final SecureCommunicationDurableAdmissionHandle? admission;
  final Uint8List? generation;
  final Future<void> Function(Future<void> Function()) run;
  final Future<void> Function(SecureTransportAdapter?) onConfigured;

  /// Read-only admission. Only a failure before dispatch may be retried locally.
  final Future<void> Function(SecureCommunicationArtifact) prepareReceive;
  final Future<void> Function(
    SecureCommunicationArtifact,
    VoidCallback beforeDispatch,
  )
  onReceive;
  final CommunicationDirectFactory factory;

  /// Optional explicitly configured rendezvous service. The panel owns and
  /// closes this port when its session scope ends.
  final CommunicationRendezvousPort? rendezvousPort;

  /// Explicitly selects relay configuration; never dispatches a capsule.
  final VoidCallback? onSelectRelay;
  @override
  State<SecureCommunicationDirectPanel> createState() => _DirectPanelState();
}

class _DirectPanelState extends State<SecureCommunicationDirectPanel>
    with WidgetsBindingObserver {
  final _listen = TextEditingController();
  final _address = TextEditingController();
  final _stunServers = TextEditingController();
  final _peer = TextEditingController();
  final _rendezvousCredentials = TextEditingController();
  final _clipboard = SensitiveClipboardCoordinator();
  CommunicationDirectAddressMode _mode =
      CommunicationDirectAddressMode.configured;
  CommunicationDirectEndpoint? _endpoint;
  SecureCommunicationArtifact? _pending;
  SecureDirectQuicTransportAdapter? _adapter;
  String? _notice;
  bool _noticeError = false;
  bool _relaySuggested = false;
  bool _busy = false;
  int _ownership = 0;
  bool _foreground = true;
  int _remaining = 0;
  Timer? _timer;
  Future<bool>? _bindingClear;
  CommunicationRendezvousController? _rendezvous;
  bool _ownsRendezvous = false;
  bool get _ready =>
      widget.enabled &&
      _foreground &&
      widget.isCurrent() &&
      widget.admission != null &&
      widget.generation != null &&
      !_busy;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  void _showNotice(
    String notice, {
    bool suggestRelay = false,
    bool error = false,
  }) {
    setState(() {
      _notice = notice;
      _noticeError = error;
      _relaySuggested = suggestRelay;
    });
  }

  Future<void> _copySensitive(String text) async {
    final token = _ownership;
    await _clipboard.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.credential,
      isCurrent: () => _current(token),
    );
  }

  @override
  void initState() {
    super.initState();
    final state = WidgetsBinding.instance.lifecycleState;
    _foreground = state == null || state == AppLifecycleState.resumed;
    _rendezvous = _newRendezvousController(widget.rendezvousPort);
    _ownsRendezvous = widget.rendezvousPort != null;
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _foreground = state == AppLifecycleState.resumed;
    if (!_foreground) _reset();
  }

  bool _current(int token) =>
      mounted && _foreground && token == _ownership && widget.isCurrent();

  @override
  void didUpdateWidget(covariant SecureCommunicationDirectPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.admission, widget.admission) ||
        !listEquals(oldWidget.generation, widget.generation)) {
      _reset();
    }
    if (!identical(oldWidget.rendezvousPort, widget.rendezvousPort)) {
      unawaited(_rendezvous?.dispose());
      _rendezvous = _newRendezvousController(widget.rendezvousPort);
      _ownsRendezvous = widget.rendezvousPort != null;
    }
  }

  Future<void> _run(Future<void> Function() action) async {
    if (!_ready) return;
    final token = _ownership;
    setState(() {
      _busy = true;
      _notice = null;
      _noticeError = false;
      _relaySuggested = false;
    });
    try {
      await widget.run(() async {
        try {
          if (_current(token)) await action();
        } on Object catch (error) {
          _showOperationFailure(token, error);
          rethrow;
        }
      });
    } on Object catch (error) {
      _showOperationFailure(token, error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _open() => _run(() async {
    await _awaitBindingClear();
    if (_endpoint != null) {
      throw StateError('Close the existing direct endpoint first.');
    }
    final token = _ownership;
    final admission = widget.admission!;
    final generation = Uint8List.fromList(widget.generation!);
    final endpoint = await widget.factory(
      CommunicationDirectConfiguration(
        admission: admission,
        generation: generation,
        listen: _listen.text.trim(),
        address: _address.text.trim(),
        mode: _mode,
        stunServers: _mode == CommunicationDirectAddressMode.candidates
            ? const LineSplitter()
                  .convert(_stunServers.text)
                  .map((line) => line.trim())
                  .where((line) => line.isNotEmpty)
                  .toList()
            : const [],
      ),
    );
    if (!_current(token) ||
        !identical(widget.admission, admission) ||
        !listEquals(widget.generation, generation)) {
      endpoint.close();
      return;
    }
    _endpoint = endpoint;
    _remaining = 120;
    _timer?.cancel();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) return;
      if (_remaining <= 1) {
        _timer?.cancel();
        setState(() => _remaining = 0);
        _showNotice(
          _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.new_connections_are_closed_authenticated_transfers_may_finish',
          ),
        );
        _timer = Timer(const Duration(minutes: 30), _reset);
        return;
      }
      setState(() => _remaining--);
    });
    _showNotice(
      _i18n.t(
        'toolbox.crypto.secure_communication.direct_panel.endpoint_opened_exchange_the_short_lived_connection_offer',
      ),
    );
  });

  Future<void> _configure() => _run(() => _configurePeer(_peer.text.trim()));

  void _selectAddressMode(CommunicationDirectAddressMode? value) {
    if (value == null) return;
    setState(() {
      _mode = value;
      _address.clear();
      _stunServers.clear();
    });
  }

  Future<void> _configurePeer(String peer) async {
    final endpoint = _endpoint!;
    final token = _ownership;
    final configure = widget.onConfigured;
    SecureDirectQuicTransportAdapter? adapter;
    var peerVerified = false;
    try {
      adapter = await SecureDirectQuicTransportAdapter.verified(
        endpoint: endpoint,
        peerCode: peer,
      );
      peerVerified = true;
      await endpoint.probePeer(peer);
      if (!_current(token) || !identical(endpoint, _endpoint)) {
        await adapter.close();
        return;
      }
      await configure(adapter);
      if (!_current(token) || !identical(endpoint, _endpoint)) {
        // The callback may have installed this adapter before the activity
        // token changed. Revoke that binding before releasing the adapter so
        // the channel session cannot retain a closed direct route.
        await _clearBinding(configure);
        await adapter.close();
        return;
      }
      _adapter = adapter;
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.peer_signature_and_session_verified_quic_is_reachable',
        ),
      );
    } on Object {
      await adapter?.close();
      if (_current(token) && identical(endpoint, _endpoint)) {
        // Await the channel callback: replacing/closing a direct route must
        // complete before the operation reports failure.
        _reset(notify: false);
        final resetToken = _ownership;
        final cleared = await _trackBindingClear(configure);
        if (_current(resetToken) && cleared) {
          _showPeerFailure(peerVerified: peerVerified);
        }
      }
      rethrow;
    }
  }

  Future<void> _clearRendezvousConfiguration() async {
    if (_rendezvous == null || !_ownsRendezvous || _busy) return;
    final controller = _rendezvous;
    _rendezvous = null;
    _ownsRendezvous = false;
    _rendezvousCredentials.clear();
    await controller?.dispose();
    if (mounted) setState(() {});
  }

  Future<void> _discardPending() async {
    final current = _pending;
    final discard = await confirmDiscardPendingCiphertext(context);
    if (mounted && discard == true && identical(current, _pending) && !_busy) {
      setState(() => _pending = null);
    }
  }

  Future<void> _closeRoom() async {
    final controller = _rendezvous;
    if (controller == null) return;
    _rendezvousCredentials.clear();
    await controller.closeRoom();
    if (mounted && identical(_rendezvous, controller)) setState(() {});
  }

  Future<void> _closeRequested() async {
    final token = _ownership;
    if (_adapter?.sending == true) {
      final close = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.interrupt_the_active_transfer',
            ),
          ),
          content: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.closing_interrupts_the_transfer_and_its_outcome_may',
            ),
          ),
          actions: [
            TextButton(
              autofocus: true,
              onPressed: () => Navigator.pop(context, false),
              child: Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.direct_panel.keep_transferring',
                ),
              ),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: Theme.of(context).colorScheme.error,
                foregroundColor: Theme.of(context).colorScheme.onError,
              ),
              onPressed: () => Navigator.pop(context, true),
              child: Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.direct_panel.close_endpoint',
                ),
              ),
            ),
          ],
        ),
      );
      if (close != true || !mounted || token != _ownership) return;
    }
    _reset();
  }

  void _reset({bool notify = true}) {
    _ownership++;
    _timer?.cancel();
    _timer = null;
    _endpoint?.close();
    _endpoint = null;
    _pending = null;
    _adapter = null;
    _rendezvousCredentials.clear();
    _remaining = 0;
    _peer.clear();
    _notice = null;
    _noticeError = false;
    _relaySuggested = false;
    final rendezvous = _rendezvous;
    if (rendezvous != null) {
      unawaited(rendezvous.closeRoom().catchError((Object _) {}));
    }
    if (notify) _trackBindingClear(widget.onConfigured);
    if (mounted) setState(() {});
  }

  Future<void> _awaitBindingClear() async {
    final pending = _bindingClear;
    if (pending != null && !await pending) {
      throw StateError('Direct binding cleanup requires a channel refresh.');
    }
  }

  Future<bool> _trackBindingClear(
    Future<void> Function(SecureTransportAdapter?) configure,
  ) {
    final clear = _clearBinding(configure);
    _bindingClear = clear;
    return clear;
  }

  Future<bool> _clearBinding(
    Future<void> Function(SecureTransportAdapter?) configure,
  ) async {
    final token = _ownership;
    try {
      await configure(null);
      return true;
    } on Object {
      if (_current(token)) {
        _showNotice(
          _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.direct_closed_reopen_communication_before_configuring_a_route',
          ),
          error: true,
        );
      }
      return false;
    }
  }

  @override
  void dispose() {
    _ownership++;
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
    _endpoint?.close();
    _pending = null;
    _listen.dispose();
    _address.dispose();
    _stunServers.dispose();
    _peer.dispose();
    _rendezvousCredentials.dispose();
    _clipboard.dispose();
    unawaited(_rendezvous?.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => ExpansionTile(
    title: Text(
      _i18n.t(
        'toolbox.crypto.secure_communication.direct_panel.internet_direct_quic',
      ),
    ),
    subtitle: Text(
      _endpoint == null
          ? _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.requires_an_established_mls_session_and_an_explicit',
            )
          : _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.short_lived_endpoint_value1_seconds_left',
              params: {'value1': _remaining},
            ),
    ),
    childrenPadding: const EdgeInsets.all(12),
    children: [
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.establish_a_verified_session_and_exchange_signed_offers',
        ),
      ),
      const SizedBox(height: 12),
      _configurationFields(),
      const SizedBox(height: 12),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          FilledButton(
            onPressed: _ready && _endpoint == null ? _open : null,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.open_for_2_minutes',
              ),
            ),
          ),
          OutlinedButton(
            onPressed: _endpoint != null || _busy ? _closeRequested : null,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.close_endpoint_23',
              ),
            ),
          ),
        ],
      ),
      if (_endpoint != null) ..._connectionFields(),
      _rendezvousSection(),
      if (_busy) const LinearProgressIndicator(),
      SecureCommunicationStatusBanner(
        busy: _busy,
        message: _notice,
        kind: _noticeError
            ? SecureCommunicationOperationStatusKind.error
            : SecureCommunicationOperationStatusKind.success,
      ),
      if (_relaySuggested && widget.onSelectRelay != null)
        OutlinedButton.icon(
          key: const ValueKey('communication_direct_select_relay'),
          onPressed: _ready ? _selectRelay : null,
          icon: const Icon(Icons.settings_ethernet),
          label: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.select_https_relay',
            ),
          ),
        ),
    ],
  );
}

/// Exchanges signed offers through the configured rendezvous service.
extension _DirectReception on _DirectPanelState {
  Future<void> _receive() => _run(() async {
    final endpoint = _endpoint!;
    final token = _ownership;
    var artifact = _pending;
    if (artifact == null) {
      final bytes = await endpoint.take();
      if (!_current(token) || !identical(endpoint, _endpoint)) return;
      if (bytes == null) {
        _showNotice(
          _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.no_ciphertext_is_queued',
          ),
        );
        return;
      }
      artifact = SecureCommunicationArtifact.decode(bytes);
      if (!listEquals(artifact.generation, widget.generation)) {
        throw const FormatException('Session mismatch.');
      }
      _pending = artifact;
    }
    await widget.prepareReceive(artifact);
    if (!_current(token) || !identical(_pending, artifact)) return;
    try {
      await widget.onReceive(artifact, () {
        if (!_current(token) || !identical(_pending, artifact)) {
          throw StateError('Direct session changed.');
        }
        // An uncertain dispatch belongs to the durable recovery workflow.
        _pending = null;
      });
    } on SecureCommunicationDurableJobFailure catch (failure) {
      if (_current(token) &&
          !failure.requiresRecovery &&
          failure.commitOutcome ==
              SecureCommunicationCommitOutcome.notCommitted) {
        // The next click must still pass admission and the recovery barrier.
        _pending = artifact;
      }
      rethrow;
    }
    if (_current(token)) {
      _pending = null;
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.submitted_for_native_mls_verification_and_durable_receipt',
        ),
      );
    }
  });
}

extension _DirectRendezvousOperations on _DirectPanelState {
  Future<void> _createRendezvousRoom() => _run(() async {
    final token = _ownership;
    final controller = _rendezvous;
    final admission = widget.admission;
    final endpoint = _endpoint;
    if (controller == null || admission == null || endpoint == null) {
      throw StateError('Rendezvous is not configured for this session.');
    }
    final digest = await endpoint.rendezvousBinding();
    if (!_current(token) || !identical(endpoint, _endpoint)) return;
    await controller.createRoom(admission: admission, sessionBinding: digest);
    if (_current(token)) {
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.rendezvous_room_created_deliver_the_peer_only_credentials',
        ),
      );
    }
  });

  Future<void> _configureRendezvous() => _run(() async {
    if (_rendezvous != null) return;
    final configuration =
        await showDialog<CommunicationRendezvousConfiguration>(
          context: context,
          builder: (context) => const _RendezvousConfigurationDialog(),
        );
    if (!mounted || configuration == null) return;
    final client = SecureCommunicationRendezvousClient.pinned(
      endpoint: configuration.endpoint,
      trustAnchorsPem: [configuration.certificatePem],
    );
    _rendezvous = _newRendezvousController(client);
    _ownsRendezvous = true;
    if (mounted) {
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.rendezvous_configuration_is_active_for_this_page_session',
        ),
      );
    }
  });

  Future<void> _adoptRendezvousCredentials() => _run(() async {
    final token = _ownership;
    final controller = _rendezvous;
    final admission = widget.admission;
    final endpoint = _endpoint;
    if (controller == null || admission == null || endpoint == null) {
      throw StateError('Rendezvous is not configured for this session.');
    }
    final credentials = CommunicationRendezvousPeerCredentials.decode(
      _rendezvousCredentials.text.trim(),
    );
    final digest = await endpoint.rendezvousBinding();
    if (!_current(token) || !identical(endpoint, _endpoint)) return;
    await controller.adoptPeerCredentials(
      credentials,
      admission: admission,
      sessionBinding: digest,
    );
    if (_current(token)) {
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.peer_rendezvous_credentials_adopted_publish_this_signed_offer',
        ),
      );
    }
  });

  Future<void> _publishRendezvousOffer() => _run(() async {
    final token = _ownership;
    final controller = _rendezvous;
    final endpoint = _endpoint;
    if (controller == null || endpoint == null) {
      throw StateError('Open a direct endpoint before publishing an offer.');
    }
    await controller.publishOffer(
      Uint8List.fromList(utf8.encode(endpoint.connectionCode)),
    );
    if (_current(token)) {
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.this_signed_offer_is_published_wait_for_the',
        ),
      );
    }
  });

  Future<void> _waitForRendezvousOffer() => _run(() async {
    final token = _ownership;
    final endpoint = _endpoint;
    final controller = _rendezvous;
    if (controller == null) {
      throw StateError('Rendezvous is not configured for this session.');
    }
    final bytes = await controller.waitForPeerOffer();
    if (!_current(token) || !identical(endpoint, _endpoint)) return;
    final peer = utf8.decode(bytes).trim();
    if (peer.isEmpty || peer.length > 4096) {
      throw const FormatException('Invalid peer signed offer.');
    }
    _peer.text = peer;
    await _configurePeer(peer);
  });

  CommunicationRendezvousController? _newRendezvousController(
    CommunicationRendezvousPort? port,
  ) {
    if (port == null) return null;
    return CommunicationRendezvousController(
      port: port,
      revalidate: () async {
        final endpoint = _endpoint;
        if (endpoint == null) throw StateError('Direct endpoint is closed.');
        await endpoint.rendezvousBinding();
      },
      isCurrent: () => mounted && _foreground && widget.isCurrent(),
    );
  }
}

extension _DirectOperationFeedback on _DirectPanelState {
  void _showOperationFailure(int token, Object failure) {
    if (!_current(token)) return;
    _showNotice(
      _i18n.t(
        failure is SecureCommunicationRendezvousException &&
                failure.statusCode == 410
            ? 'toolbox.crypto.secure_communication.direct_panel.rendezvous_reopen'
            : 'toolbox.crypto.secure_communication.direct_panel.direct_operation_did_not_complete_check_the_session',
      ),
      error: true,
    );
  }

  void _showPeerFailure({required bool peerVerified}) {
    _showNotice(
      peerVerified
          ? _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.direct_connection_failed_and_the_endpoint_is_closed',
            )
          : _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.peer_offer_verification_failed_and_the_endpoint_is',
            ),
      suggestRelay: peerVerified,
      error: true,
    );
  }

  Future<void> _selectRelay() => _run(() async {
    final token = _ownership;
    await _awaitBindingClear();
    if (_current(token)) widget.onSelectRelay?.call();
  });
}

extension _DirectConfigurationPresentation on _DirectPanelState {
  Widget _configurationFields() => Column(
    children: [
      DropdownButtonFormField<CommunicationDirectAddressMode>(
        isExpanded: true,
        initialValue: _mode,
        decoration: InputDecoration(
          labelText: _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.address_source',
          ),
        ),
        items: [
          DropdownMenuItem(
            value: CommunicationDirectAddressMode.configured,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.public_address_manual_udp_forward',
              ),
            ),
          ),
          DropdownMenuItem(
            value: CommunicationDirectAddressMode.stun,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.explicit_stun_server',
              ),
            ),
          ),
          DropdownMenuItem(
            value: CommunicationDirectAddressMode.candidates,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.multiple_candidate_routes',
              ),
            ),
          ),
        ],
        onChanged: _ready && _endpoint == null ? _selectAddressMode : null,
      ),
      TextField(
        controller: _listen,
        enabled: _ready && _endpoint == null,
        decoration: InputDecoration(
          labelText: _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.local_listen_ip_port',
          ),
          helperText: _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.use_the_local_forwarded_port_bracket_ipv6_as',
          ),
        ),
      ),
      TextField(
        controller: _address,
        enabled: _ready && _endpoint == null,
        decoration: InputDecoration(
          labelText: _mode == CommunicationDirectAddressMode.stun
              ? _i18n.t(
                  'toolbox.crypto.secure_communication.direct_panel.stun_server_ip_port',
                )
              : _i18n.t(
                  'toolbox.crypto.secure_communication.direct_panel.advertised_public_ip_port',
                ),
          helperText: _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.literal_ip_only_no_automatic_third_party_service',
          ),
        ),
      ),
      if (_mode == CommunicationDirectAddressMode.candidates)
        TextField(
          key: const ValueKey('direct_stun_candidates'),
          controller: _stunServers,
          enabled: _ready && _endpoint == null,
          minLines: 2,
          maxLines: 2,
          maxLength: 260,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(
            labelText: _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.stun_sources_up_to_2_one_ip_port',
            ),
            helperText: _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.public_address_is_optional_all_addresses_must_match',
            ),
            helperMaxLines: 3,
          ),
        ),
    ],
  );
}

extension _DirectConnectionPresentation on _DirectPanelState {
  String _rendezvousPhaseLabel(
    CommunicationRendezvousPhase phase,
  ) => switch (phase) {
    CommunicationRendezvousPhase.idle => _i18n.t(
      'toolbox.crypto.secure_communication.direct_panel.not_opened',
    ),
    CommunicationRendezvousPhase.roomReady => _i18n.t(
      'toolbox.crypto.secure_communication.direct_panel.rendezvous_room_ready',
    ),
    CommunicationRendezvousPhase.offerPublished => _i18n.t(
      'toolbox.crypto.secure_communication.direct_panel.connection_offer_published',
    ),
    CommunicationRendezvousPhase.peerOfferReady => _i18n.t(
      'toolbox.crypto.secure_communication.direct_panel.peer_connection_offer_ready',
    ),
  };

  List<Widget> _connectionFields() => [
    ExpansionTile(
      title: Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.local_short_lived_offer',
        ),
      ),
      children: [
        SizedBox(
          height: 110,
          child: SingleChildScrollView(
            child: SelectableText(_endpoint!.connectionCode),
          ),
        ),
        TextButton.icon(
          onPressed: () => _copySensitive(_endpoint!.connectionCode),
          icon: const Icon(Icons.copy),
          label: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.copy_offer',
            ),
          ),
        ),
      ],
    ),
    TextField(
      controller: _peer,
      enabled: _ready && _adapter == null,
      minLines: 2,
      maxLines: 3,
      maxLength: 4096,
      decoration: InputDecoration(
        labelText: _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.paste_this_session_peer_s_offer',
        ),
      ),
    ),
    Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        FilledButton.tonal(
          onPressed: _ready && _adapter == null ? _configure : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.verify_peer_and_test_reachability',
            ),
          ),
        ),
        OutlinedButton(
          onPressed: _ready ? _receive : null,
          child: Text(
            _i18n.t(
              _pending == null
                  ? 'toolbox.crypto.secure_communication.direct_panel.receive_queued_ciphertext'
                  : 'toolbox.crypto.secure_communication.lan_panel.retry_reception',
            ),
          ),
        ),
        if (_pending != null)
          TextButton(
            onPressed: _ready ? _discardPending : null,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.discard_this_ciphertext',
              ),
            ),
          ),
      ],
    ),
  ];

  Widget _rendezvousFields() {
    final controller = _rendezvous!;
    final credentials = controller.peerCredentials?.encode();
    final canAdopt = _ready && _endpoint != null && !controller.open;
    return ExpansionTile(
      key: const ValueKey('rendezvous-workflow'),
      initiallyExpanded: true,
      title: Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.rendezvous_exchange',
        ),
      ),
      subtitle: Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.exchanges_short_lived_signed_offers_service_success_is',
        ),
      ),
      children: [
        if (!_ownsRendezvous)
          Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.the_host_explicitly_supplied_this_rendezvous_service_the',
            ),
          ),
        if (credentials != null) ...[
          SelectableText(credentials),
          TextButton.icon(
            onPressed: () => _copySensitive(credentials),
            icon: const Icon(Icons.copy),
            label: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.copy_peer_credentials',
              ),
            ),
          ),
        ],
        TextField(
          controller: _rendezvousCredentials,
          enabled: canAdopt,
          minLines: 2,
          maxLines: 4,
          maxLength: 4096,
          decoration: InputDecoration(
            labelText: _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.paste_peer_rendezvous_credentials',
            ),
          ),
        ),
        _rendezvousActions(controller),
        if (controller.open)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.status_value1',
                params: {'value1': _rendezvousPhaseLabel(controller.phase)},
              ),
            ),
          ),
      ],
    );
  }

  Widget _rendezvousActions(CommunicationRendezvousController controller) {
    final canCreate = _ready && _endpoint != null && !controller.open;
    final canPublish = _ready && _endpoint != null && controller.canPublish;
    final canWait = _ready && controller.canWait && _endpoint != null;
    final canAdopt = _ready && _endpoint != null && !controller.open;
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        FilledButton(
          onPressed: canCreate ? _createRendezvousRoom : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.create_rendezvous_room',
            ),
          ),
        ),
        OutlinedButton(
          onPressed: canAdopt ? _adoptRendezvousCredentials : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.adopt_peer_credentials',
            ),
          ),
        ),
        FilledButton.tonal(
          onPressed: canPublish ? _publishRendezvousOffer : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.publish_local_offer',
            ),
          ),
        ),
        OutlinedButton(
          onPressed: canWait ? _waitForRendezvousOffer : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.wait_and_verify_peer_offer',
            ),
          ),
        ),
        OutlinedButton(
          onPressed: controller.open || controller.busy ? _closeRoom : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.close_rendezvous_room',
            ),
          ),
        ),
        if (_ownsRendezvous)
          OutlinedButton(
            onPressed: controller.open || _busy
                ? null
                : _clearRendezvousConfiguration,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.clear_service_configuration',
              ),
            ),
          ),
      ],
    );
  }

  Widget _rendezvousSection() => _rendezvous == null
      ? ExpansionTile(
          key: const ValueKey('rendezvous-configuration'),
          title: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.rendezvous_exchange',
            ),
          ),
          subtitle: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.direct_panel.configure_the_https_endpoint_and_certificate_pin_before',
            ),
          ),
          children: [
            Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.direct_panel.only_a_v1_https_endpoint_and_one_pem',
              ),
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: FilledButton(
                onPressed: _ready ? _configureRendezvous : null,
                child: Text(
                  _i18n.t(
                    'toolbox.crypto.secure_communication.direct_panel.configure_rendezvous_service',
                  ),
                ),
              ),
            ),
          ],
        )
      : _rendezvousFields();
}

final class _RendezvousConfigurationDialog extends StatefulWidget {
  const _RendezvousConfigurationDialog();

  @override
  State<_RendezvousConfigurationDialog> createState() =>
      _RendezvousConfigurationDialogState();
}

final class _RendezvousConfigurationDialogState
    extends State<_RendezvousConfigurationDialog> {
  final _endpoint = TextEditingController();
  final _certificate = TextEditingController();
  String? _error;

  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  void _submit() {
    try {
      final value = CommunicationRendezvousConfiguration.parse(
        endpoint: _endpoint.text,
        certificatePem: _certificate.text,
      );
      Navigator.of(context).pop(value);
    } on FormatException {
      setState(
        () => _error = _i18n.t(
          'toolbox.crypto.secure_communication.direct_panel.enter_a_valid_https_v1_endpoint_and_exactly',
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      _i18n.t(
        'toolbox.crypto.secure_communication.direct_panel.configure_rendezvous_service_60',
      ),
    ),
    content: SizedBox(
      width: 480,
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              key: const ValueKey('rendezvous_endpoint'),
              controller: _endpoint,
              autocorrect: false,
              enableSuggestions: false,
              inputFormatters: [LengthLimitingTextInputFormatter(512)],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.direct_panel.https_endpoint',
                ),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const ValueKey('rendezvous_certificate'),
              controller: _certificate,
              minLines: 5,
              maxLines: 9,
              autocorrect: false,
              enableSuggestions: false,
              inputFormatters: [
                LengthLimitingTextInputFormatter(
                  CommunicationRendezvousConfiguration.maxCertificatePemBytes,
                ),
              ],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.direct_panel.trust_certificate_pem',
                ),
              ),
            ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(
                  _error!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.of(context).pop(),
        child: Text(
          _i18n.t('toolbox.crypto.secure_communication.direct_panel.cancel'),
        ),
      ),
      FilledButton.icon(
        key: const ValueKey('rendezvous_configure_confirm'),
        onPressed: _submit,
        icon: const Icon(Icons.verified_user_outlined),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.direct_panel.enable_pinning',
          ),
        ),
      ),
    ],
  );

  @override
  void dispose() {
    _endpoint.dispose();
    _certificate.dispose();
    super.dispose();
  }
}
