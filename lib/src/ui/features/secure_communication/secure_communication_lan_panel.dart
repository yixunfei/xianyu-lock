import '../../../i18n/app_i18n.dart';

import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/communication_artifacts.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import 'secure_communication_status_banner.dart';

/// Explicit, foreground LAN operations share the durable panel's operation owner.
final class SecureCommunicationLanPanel extends StatefulWidget {
  const SecureCommunicationLanPanel({
    required this.controller,
    required this.enabled,
    required this.outgoing,
    required this.run,
    required this.onCompleted,
    this.sendOutgoing,
    this.onPeerChanged,
    super.key,
  });
  final CommunicationLanController controller;
  final bool enabled;
  final SecureCommunicationArtifact? outgoing;
  final Future<void> Function(Future<void> Function()) run;
  final ValueChanged<CommunicationOperationCompletion> onCompleted;
  final ValueChanged<String>? onPeerChanged;
  final Future<void> Function(
    SecureCommunicationArtifact artifact,
    String peerCode,
  )?
  sendOutgoing;
  @override
  State<SecureCommunicationLanPanel> createState() => _LanPanelState();
}

class _LanPanelState extends State<SecureCommunicationLanPanel> {
  final _peer = TextEditingController();
  final _clipboard = SensitiveClipboardCoordinator();
  List<String> _addresses = [];
  String? _address;
  String? _expectedPeer;
  CommunicationLanStatus? _status;
  String? _notice;
  bool _noticeError = false;
  Timer? _timer;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  void _showNotice(String message, {bool error = false}) {
    if (!mounted) return;
    setState(() {
      _notice = message;
      _noticeError = error;
    });
  }

  Future<void> _copySensitive(String text) async {
    final copied = await _clipboard.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.credential,
      isCurrent: () => mounted && widget.controller.open,
    );
    if (copied && mounted) {
      _showNotice(
        _i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.connection_code_copied_share_it_only_with_the',
        ),
      );
    }
  }

  Future<void> _loadAddresses() async {
    try {
      final interfaces = await NetworkInterface.list(
        includeLoopback: true,
        includeLinkLocal: true,
      ).timeout(const Duration(seconds: 5));
      final values = <String>[];
      for (final interface in interfaces) {
        for (final address in interface.addresses) {
          if (!_localAddress(address)) continue;
          final scoped =
              address.isLinkLocal &&
                  address.type == InternetAddressType.IPv6 &&
                  !address.address.contains('%')
              ? '${address.address}%${interface.index}'
              : address.address;
          values.add(
            address.type == InternetAddressType.IPv6
                ? '[$scoped]:0'
                : '$scoped:0',
          );
        }
      }
      values.sort(
        (a, b) => _loopback(a) == _loopback(b)
            ? a.compareTo(b)
            : _loopback(a)
            ? 1
            : -1,
      );
      if (mounted) {
        setState(() {
          _addresses = values.toSet().toList();
          _address = _addresses.firstOrNull;
        });
      }
    } on Object {
      if (mounted) {
        _showNotice(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.local_network_addresses_unavailable',
          ),
          error: true,
        );
      }
    }
  }

  bool _loopback(String value) =>
      value.startsWith('127.') || value.startsWith('[::1]');

  bool _localAddress(InternetAddress address) {
    if (address.isLoopback || address.isLinkLocal) return true;
    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv6) {
      return bytes[0] & 0xfe == 0xfc;
    }
    return bytes[0] == 10 ||
        (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
        (bytes[0] == 192 && bytes[1] == 168);
  }

  void _poll() {
    if (!mounted || !widget.controller.open) {
      if (mounted && _status != null) setState(() => _status = null);
      return;
    }
    try {
      final status = widget.controller.status(peerCode: _expectedPeer);
      if (mounted) setState(() => _status = status);
    } on Object {
      if (mounted) {
        setState(() {
          _status = null;
          _expectedPeer = null;
        });
        _showNotice(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.lan_window_closed_or_connection_information_expired_open',
          ),
          error: true,
        );
      }
    }
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() {
      _notice = null;
      _noticeError = false;
    });
    await widget.run(action);
    if (widget.controller.open) {
      _timer ??= Timer.periodic(const Duration(seconds: 1), (_) => _poll());
    } else {
      _timer?.cancel();
      _timer = null;
    }
    _poll();
    widget.onPeerChanged?.call(_peer.text.trim());
  }

  @override
  Widget build(BuildContext context) {
    if (!Platform.isWindows) return const SizedBox.shrink();
    final controller = widget.controller;
    final enabled = widget.enabled && !controller.busy;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.lan_panel.lan_communication',
            ),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.lan_panel.receive_ciphertext_during_an_explicit_window_direct_connections',
            ),
          ),
          const SizedBox(height: 8),
          if (!controller.open) _startControls(enabled),
          if (controller.open) ...[
            _connectionControls(enabled),
            const SizedBox(height: 8),
            _transferControls(enabled),
          ],
          if (controller.pending) _pendingControls(enabled),
          SecureCommunicationStatusBanner(
            busy: false,
            message: _notice,
            kind: _noticeError
                ? SecureCommunicationOperationStatusKind.error
                : SecureCommunicationOperationStatusKind.success,
          ),
        ],
      ),
    );
  }

  Widget _startControls(bool enabled) => _addresses.isEmpty
      ? OutlinedButton(
          onPressed: enabled ? () => _run(_loadAddresses) : null,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.lan_panel.choose_lan_network',
            ),
          ),
        )
      : Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            DropdownButtonFormField<String>(
              initialValue: _address,
              key: ValueKey(_address),
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.lan_panel.local_network_address',
                ),
              ),
              items: [
                for (final address in _addresses)
                  DropdownMenuItem(value: address, child: Text(address)),
              ],
              onChanged: enabled
                  ? (value) => setState(() => _address = value)
                  : null,
            ),
            const SizedBox(height: 8),
            OutlinedButton.icon(
              key: const ValueKey('communication_lan_start'),
              onPressed: enabled && _address != null
                  ? () => _run(() async {
                      _expectedPeer = null;
                      await widget.controller.start(_address!);
                    })
                  : null,
              icon: const Icon(Icons.wifi),
              label: Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.lan_panel.open_lan_reception_120_seconds',
                ),
              ),
            ),
          ],
        );

  Widget _connectionControls(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.value1_seconds_remaining_value2_queued',
          params: {
            'value1': _status?.remaining.inSeconds ?? 120,
            'value2': _status?.queued ?? 0,
          },
        ),
      ),
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.the_connection_code_includes_a_temporary_receive_capability',
        ),
      ),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          OutlinedButton(
            onPressed: enabled
                ? () => _run(() async {
                    final code = widget.controller.connectionCode;
                    if (code == null) throw const CommunicationLanException(12);
                    await _copySensitive(code);
                  })
                : null,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.copy_local_connection_information',
              ),
            ),
          ),
          OutlinedButton(
            onPressed: enabled && !(_status?.discovering ?? false)
                ? () => _run(() async {
                    await widget.controller.discover();
                  })
                : null,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.enable_nearby_discovery',
              ),
            ),
          ),
          OutlinedButton(
            key: const ValueKey('communication_lan_stop'),
            onPressed: () {
              widget.controller.stop();
              widget.onPeerChanged?.call(_peer.text.trim());
              setState(() {
                _status = null;
                _expectedPeer = null;
              });
            },
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.close_lan',
              ),
            ),
          ),
        ],
      ),
      if (_status?.discovering ?? false)
        Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.nearby_discovery_enabled_value1',
            params: {
              'value1': (_status?.matchingPeers ?? 0) > 0
                  ? _i18n.t(
                      'toolbox.crypto.secure_communication.lan_panel.matching_advertisement',
                    )
                  : _i18n.t(
                      'toolbox.crypto.secure_communication.lan_panel.waiting_advertisement',
                    ),
            },
          ),
        ),
    ],
  );

  Widget _transferControls(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      TextField(
        controller: _peer,
        onChanged: (value) {
          widget.onPeerChanged?.call(value.trim());
          setState(() {});
        },
        enabled: enabled,
        maxLength: 4096,
        minLines: 1,
        maxLines: 3,
        decoration: InputDecoration(
          labelText: _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.peer_short_lived_connection_information',
          ),
          helperText: _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.paste_the_complete_peer_information_manual_connection_works',
          ),
        ),
      ),
      if (_peer.text.trim().isEmpty ||
          widget.outgoing == null ||
          widget.outgoing!.kind == 'snapshot' ||
          widget.sendOutgoing == null)
        Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.enter_peer_connection_information_and_generate_outgoing_ciphertext',
          ),
        ),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          OutlinedButton(
            onPressed: enabled
                ? () => _run(() async {
                    final code = _peer.text.trim();
                    widget.controller.status(peerCode: code);
                    _expectedPeer = code;
                  })
                : null,
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.check_connection_information',
              ),
            ),
          ),
          OutlinedButton.icon(
            key: const ValueKey('communication_lan_send'),
            onPressed:
                enabled &&
                    _peer.text.trim().isNotEmpty &&
                    widget.outgoing != null &&
                    widget.outgoing!.kind != 'snapshot' &&
                    widget.sendOutgoing != null
                ? () => _run(() async {
                    await widget.sendOutgoing!(
                      widget.outgoing!,
                      _peer.text.trim(),
                    );
                  })
                : null,
            icon: const Icon(Icons.send_outlined),
            label: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.send_current_ciphertext_to_peer',
              ),
            ),
          ),
          OutlinedButton.icon(
            key: const ValueKey('communication_lan_receive'),
            onPressed:
                enabled &&
                    ((_status?.queued ?? 0) > 0 || widget.controller.pending)
                ? () => _run(widget.controller.receiveNext)
                : null,
            icon: const Icon(Icons.move_to_inbox_outlined),
            label: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.lan_panel.receive_and_verify_next',
              ),
            ),
          ),
        ],
      ),
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.the_peer_queue_is_temporary_retry_the_original',
        ),
      ),
    ],
  );

  Widget _pendingControls(bool enabled) => Wrap(
    spacing: 8,
    children: [
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.lan_panel.one_ciphertext_awaits_completed_verification',
        ),
      ),
      TextButton(
        onPressed: enabled ? () => _run(widget.controller.receiveNext) : null,
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.retry_reception',
          ),
        ),
      ),
      TextButton(
        onPressed: enabled ? _confirmDiscardPending : null,
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.discard_this_ciphertext',
          ),
        ),
      ),
    ],
  );

  Future<void> _confirmDiscardPending() async {
    final discard = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.discard_pending_ciphertext',
          ),
        ),
        content: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.lan_panel.this_permanently_deletes_the_only_local_copy_and',
          ),
        ),
        actions: [
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(context, false),
            child: Text(
              _i18n.t('toolbox.crypto.secure_communication.lan_panel.keep'),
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
                'toolbox.crypto.secure_communication.lan_panel.discard_permanently',
              ),
            ),
          ),
        ],
      ),
    );
    if (discard == true && mounted) {
      setState(widget.controller.discardPending);
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    _peer.dispose();
    _clipboard.dispose();
    super.dispose();
  }
}
