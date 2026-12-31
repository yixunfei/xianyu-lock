import '../../../i18n/app_i18n.dart';

import 'dart:io';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:flutter/foundation.dart';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/secure_communication/domain/communication_artifact.dart';
import '../../../features/secure_communication/application/transport_ports.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../services/secure_communication_channel_session.dart';
import 'secure_communication_mailbox_dialog.dart';
import 'secure_communication_relay_dialog.dart';
import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import 'secure_communication_section.dart';
import 'secure_communication_destination.dart';
import '../../../services/secure_communication_channel_controls.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_ciphertext_relay.dart';

/// Controls use the same operation owner as pairing and native reception.
final class SecureCommunicationChannelPanel extends StatefulWidget {
  const SecureCommunicationChannelPanel({
    required this.session,
    required this.enabled,
    required this.outgoing,
    required this.selectedTransport,
    required this.run,
    required this.send,
    required this.save,
    required this.importFile,
    required this.cancel,
    this.exportPending,
    this.relayAllowed = false,
    this.relayAdmission,
    this.relayGeneration,
    this.relayScopeCurrent,
    this.revalidateRelay,
    super.key,
  });
  final SecureCommunicationChannelSession session;
  final bool enabled;
  final SecureCommunicationArtifact? outgoing;
  final SecureTransportKind selectedTransport;
  final Future<void> Function(Future<void> Function()) run;
  final Future<void> Function() send;
  final Future<void> Function() save;
  final Future<void> Function() importFile;
  final Future<void> Function() cancel;
  final Future<void> Function()? exportPending;
  final Future<void> Function()? revalidateRelay;
  final bool relayAllowed;
  final SecureCommunicationDurableAdmissionHandle? relayAdmission;
  final Uint8List? relayGeneration;
  final bool Function(SecureCommunicationDurableAdmissionHandle, Uint8List)?
  relayScopeCurrent;
  @override
  State<SecureCommunicationChannelPanel> createState() => _ChannelPanelState();
}

final class _ChannelPanelState extends State<SecureCommunicationChannelPanel> {
  final _peer = TextEditingController();
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  bool get _canSend {
    final artifact = widget.outgoing;
    if (artifact == null) return false;
    if (widget.selectedTransport == SecureTransportKind.airGap) return true;
    if (artifact.kind == 'snapshot') return false;
    return widget.session.capabilities.any(
      (value) =>
          value.usable &&
          (widget.selectedTransport == SecureTransportKind.automatic
              ? secureAutomaticTransportPriority.contains(value.kind)
              : value.kind == widget.selectedTransport),
    );
  }

  Future<void> _configureMailbox({required bool sending}) =>
      widget.run(() async {
        final bytes = sending ? widget.outgoing?.encode() : null;
        final size = bytes?.length;
        wipeSensitiveListBestEffort(bytes);
        final settings = await showCommunicationMailboxDialog(
          context,
          objectBytes: size,
        );
        if (settings == null) throw const SecureTransportCancelledException();
        await widget.session.configureMailbox(settings);
      });

  Future<void> _configureRelay() => widget.run(() async {
    final admission = widget.relayAdmission;
    final generation = widget.relayGeneration;
    if (admission == null || generation == null || !widget.relayAllowed) {
      throw StateError('No admitted peer session.');
    }
    bool current() =>
        mounted &&
        widget.relayAllowed &&
        identical(widget.relayAdmission, admission) &&
        listEquals(widget.relayGeneration, generation) &&
        (widget.relayScopeCurrent?.call(admission, generation) ?? false);
    final settings = await showCommunicationRelayDialog(
      context,
      admission: admission,
      generation: generation,
    );
    if (settings == null) throw const SecureTransportCancelledException();
    await widget.revalidateRelay?.call();
    if (!current()) throw StateError('Relay session changed.');
    await widget.session.configureAuthorizedRelay(
      settings,
      isScopeCurrent: current,
    );
  });

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.session,
    builder: (context, _) {
      final session = widget.session;
      final enabled =
          widget.enabled && !session.busy && !session.requiresReopen;
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _view(
              {
                SecureCommunicationDestination.conversation,
                SecureCommunicationDestination.pairing,
                SecureCommunicationDestination.channels,
                SecureCommunicationDestination.history,
              },
              [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        _i18n.t(
                          'toolbox.crypto.secure_communication.channel_panel.channel_operations',
                        ),
                        style: Theme.of(context).textTheme.titleMedium,
                      ),
                    ),
                    IconButton(
                      key: const ValueKey('communication_channel_refresh'),
                      tooltip: _i18n.t(
                        'toolbox.crypto.secure_communication.channel_panel.refresh_channel_status',
                      ),
                      onPressed: enabled
                          ? () => widget.run(widget.session.refreshChannels)
                          : null,
                      icon: const Icon(Icons.refresh),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
              ],
            ),
            _view(
              {
                SecureCommunicationDestination.conversation,
                SecureCommunicationDestination.pairing,
              },
              [_sendControls(enabled)],
            ),
            _transportSections(enabled),
            _pendingNotice(),
            if (session.phase != SecureCommunicationChannelPhase.idle) ...[
              const SizedBox(height: 12),
              _progress(),
            ],
          ],
        ),
      );
    },
  );

  Widget _transportSections(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      _view(
        {
          SecureCommunicationDestination.channels,
          SecureCommunicationDestination.history,
        },
        [
          SecureCommunicationSection(
            key: const ValueKey('communication_mailbox_section'),
            title: _i18n.t(
              'toolbox.crypto.secure_communication.channel_panel.mailbox_and_pending_inbox',
            ),
            reveal:
                widget.selectedTransport == SecureTransportKind.mailbox ||
                widget.session.pending,
            child: _mailboxControls(enabled),
          ),
        ],
      ),
      _view(
        {SecureCommunicationDestination.channels},
        [
          SecureCommunicationSection(
            key: const ValueKey('communication_relay_section'),
            title: _i18n.t(
              'toolbox.crypto.secure_communication.channel_panel.https_relay',
            ),
            reveal: widget.selectedTransport == SecureTransportKind.relay,
            child: _relayControls(enabled),
          ),
          SecureCommunicationSection(
            key: const ValueKey('communication_ble_section'),
            title: _i18n.t(
              'toolbox.crypto.secure_communication.channel_panel.bluetooth_le',
            ),
            reveal: widget.selectedTransport == SecureTransportKind.ble,
            child: _bleControls(enabled),
          ),
        ],
      ),
    ],
  );

  Widget _pendingNotice() {
    final navigation = SecureCommunicationNavigation.maybeOf(context);
    final session = widget.session;
    if (navigation == null ||
        navigation.selected == SecureCommunicationDestination.history ||
        (!session.pending && !session.pendingPublic)) {
      return const SizedBox.shrink();
    }
    final uncertain =
        session.pendingMailboxUncertain || session.pendingPublicUncertain;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 8,
        children: [
          const Icon(Icons.inbox_outlined, size: 20),
          Text(
            uncertain
                ? _i18n.t(
                    'toolbox.crypto.secure_communication.channel_panel.an_inbox_outcome_needs_confirmation',
                  )
                : _i18n.t(
                    'toolbox.crypto.secure_communication.channel_panel.local_ciphertext_awaits_verification',
                  ),
          ),
          TextButton(
            key: const ValueKey('communication_pending_shortcut'),
            onPressed: () =>
                navigation.onSelected(SecureCommunicationDestination.history),
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.channel_panel.open_history_recovery',
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _view(
    Set<SecureCommunicationDestination> destinations,
    List<Widget> children,
  ) => SecureCommunicationDestinationView(
    destinations: destinations,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: children,
    ),
  );

  Widget _sendControls(bool enabled) => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      OutlinedButton.icon(
        key: const ValueKey('communication_channel_send'),
        onPressed: enabled && _canSend ? () => widget.run(widget.send) : null,
        icon: Icon(
          widget.selectedTransport == SecureTransportKind.airGap
              ? Icons.save_alt
              : Icons.send_outlined,
        ),
        label: Text(
          _i18n.t(
            widget.selectedTransport == SecureTransportKind.airGap
                ? 'toolbox.crypto.secure_communication.channel_panel.export_communication_file'
                : 'toolbox.crypto.secure_communication.channel_panel.send_via_selected_channel',
          ),
        ),
      ),
      if (widget.selectedTransport != SecureTransportKind.airGap)
        OutlinedButton.icon(
          key: const ValueKey('communication_channel_file'),
          onPressed: enabled && widget.outgoing != null
              ? () => widget.run(widget.save)
              : null,
          icon: const Icon(Icons.save_alt),
          label: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.channel_panel.export_communication_file',
            ),
          ),
        ),
      OutlinedButton.icon(
        key: const ValueKey('communication_channel_import'),
        onPressed: enabled ? () => widget.run(widget.importFile) : null,
        icon: const Icon(Icons.file_open_outlined),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.import_and_verify',
          ),
        ),
      ),
    ],
  );

  Widget _progress() {
    final session = widget.session;
    final progress = session.progress;
    final text = switch (session.phase) {
      SecureCommunicationChannelPhase.idle => '',
      SecureCommunicationChannelPhase.checking => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.checking_channel',
      ),
      SecureCommunicationChannelPhase.sending => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.transferring_ciphertext',
      ),
      SecureCommunicationChannelPhase.receiving => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.receiving_ciphertext',
      ),
      SecureCommunicationChannelPhase.verifying => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.verifying_and_processing_ciphertext',
      ),
      SecureCommunicationChannelPhase.accepted => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.channel_operation_completed',
      ),
      SecureCommunicationChannelPhase.cancelled => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.channel_operation_cancelled',
      ),
      SecureCommunicationChannelPhase.failed => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.channel_operation_incomplete',
      ),
      SecureCommunicationChannelPhase.indeterminate => _i18n.t(
        'toolbox.crypto.secure_communication.channel_panel.outcome_unconfirmed_retain_original_ciphertext',
      ),
    };
    return Row(
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(text),
              if (session.busy) ...[
                const SizedBox(height: 6),
                LinearProgressIndicator(
                  value:
                      progress == null ||
                          progress.bytesTotal == 0 ||
                          progress.bytesTransferred == 0
                      ? null
                      : progress.bytesTransferred / progress.bytesTotal,
                ),
              ],
              if (progress != null)
                Text(
                  _i18n.t(
                    'toolbox.crypto.secure_communication.channel_panel.transfer_bytes',
                    params: {
                      'sent': progress.bytesTransferred,
                      'total': progress.bytesTotal,
                    },
                  ),
                ),
            ],
          ),
        ),
        if (session.canCancel)
          IconButton(
            key: const ValueKey('communication_channel_cancel'),
            tooltip: _i18n.t(
              'toolbox.crypto.secure_communication.channel_panel.cancel_current_transfer',
            ),
            onPressed: widget.cancel,
            icon: const Icon(Icons.stop_circle_outlined),
          ),
      ],
    );
  }

  @override
  void dispose() {
    _peer.dispose();
    super.dispose();
  }
}

/// Mailbox presentation includes explicit recovery and destructive confirmation.
extension _ChannelMailboxPresentation on _ChannelPanelState {
  Widget _mailboxControls(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.channel_panel.mailbox_title',
        ),
        style: Theme.of(context).textTheme.titleSmall,
      ),
      if (widget.session.pending)
        Text(
          widget.session.pendingMailboxUncertain
              ? _i18n.t(
                  'toolbox.crypto.secure_communication.channel_panel.processing_outcome_unconfirmed',
                )
              : _i18n.t(
                  'toolbox.crypto.secure_communication.channel_panel.local_ciphertext_awaiting_verification',
                ),
        ),
      if (widget.session.mailboxObjectBytes != null)
        Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.object_length_value1_bytes',
            params: {'value1': widget.session.mailboxObjectBytes},
          ),
        ),
      Wrap(spacing: 8, runSpacing: 8, children: _mailboxActions(enabled)),
    ],
  );

  List<Widget> _mailboxActions(bool enabled) => [
    OutlinedButton.icon(
      key: const ValueKey('communication_mailbox_restore'),
      label: Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.channel_panel.restore_local_inbox',
        ),
      ),
      onPressed: enabled
          ? () => widget.run(widget.session.restorePendingMailbox)
          : null,
      icon: const Icon(Icons.restore),
    ),
    _view(
      {SecureCommunicationDestination.history},
      [
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: _inboxRecoveryControls(enabled),
        ),
      ],
    ),
    OutlinedButton.icon(
      key: const ValueKey('communication_mailbox_configure'),
      onPressed: enabled && !widget.session.pending
          ? () => _configureMailbox(sending: false)
          : null,
      icon: const Icon(Icons.settings_outlined),
      label: Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.channel_panel.configure_receive',
        ),
      ),
    ),
    if (widget.outgoing != null)
      OutlinedButton.icon(
        key: const ValueKey('communication_mailbox_configure_send'),
        onPressed: enabled && !widget.session.pending
            ? () => _configureMailbox(sending: true)
            : null,
        icon: const Icon(Icons.outbox_outlined),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.configure_send',
          ),
        ),
      ),
    OutlinedButton.icon(
      key: const ValueKey('communication_mailbox_receive'),
      onPressed:
          enabled &&
              !widget.session.pendingMailboxUncertain &&
              (widget.session.mailboxConfigured || widget.session.pending)
          ? () => widget.run(widget.session.receiveMailbox)
          : null,
      icon: const Icon(Icons.move_to_inbox_outlined),
      label: Text(
        widget.session.pending
            ? _i18n.t(
                'toolbox.crypto.secure_communication.channel_panel.continue_verification',
              )
            : _i18n.t(
                'toolbox.crypto.secure_communication.channel_panel.receive_and_verify',
              ),
      ),
    ),
    if (widget.session.mailboxConfigured)
      OutlinedButton.icon(
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.disconnect_mailbox',
          ),
        ),
        onPressed: enabled
            ? () => widget.run(widget.session.disconnectMailbox)
            : null,
        icon: const Icon(Icons.link_off),
      ),
    if (widget.session.pending)
      OutlinedButton.icon(
        key: const ValueKey('communication_mailbox_export'),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.export_original_ciphertext',
          ),
        ),
        onPressed: enabled && widget.exportPending != null
            ? () => widget.run(widget.exportPending!)
            : null,
        icon: const Icon(Icons.save_alt),
      ),
    if (widget.session.pending)
      OutlinedButton.icon(
        key: const ValueKey('communication_mailbox_discard'),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.discard_pending_local_ciphertext',
          ),
        ),
        onPressed: enabled ? _confirmDiscardMailbox : null,
        icon: const Icon(Icons.delete_outline),
      ),
  ];

  Future<void> _confirmDiscardMailbox() async {
    final discard = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.discard_pending_ciphertext',
          ),
        ),
        content: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.this_permanently_deletes_the_only_local_copy_and',
          ),
        ),
        actions: [
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(context, false),
            child: Text(
              _i18n.t('toolbox.crypto.secure_communication.channel_panel.keep'),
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
                'toolbox.crypto.secure_communication.channel_panel.discard_permanently',
              ),
            ),
          ),
        ],
      ),
    );
    if (discard == true && mounted) {
      await widget.run(widget.session.discardPending);
    }
  }

  List<Widget> _inboxRecoveryControls(bool enabled) => [
    if (widget.session.pendingMailboxUncertain &&
        widget.session.pendingMailboxRecord?.command != null)
      OutlinedButton.icon(
        key: const ValueKey('communication_mailbox_recover_command'),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.recover_original_command',
          ),
        ),
        onPressed: enabled && widget.session.inboxCommands != null
            ? () => widget.run(widget.session.recoverPendingMailbox)
            : null,
        icon: const Icon(Icons.history),
      ),
    OutlinedButton.icon(
      key: const ValueKey('communication_mailbox_archive'),
      label: Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.channel_panel.archive_settled_inbox_records',
        ),
      ),
      onPressed: enabled && widget.session.inboxStore != null
          ? () => widget.run(widget.session.compactMailbox)
          : null,
      icon: const Icon(Icons.archive_outlined),
    ),
  ];
}

extension _ChannelTransportPresentation on _ChannelPanelState {
  Widget _relayControls(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.channel_panel.https_relay',
        ),
        style: Theme.of(context).textTheme.titleSmall,
      ),
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.channel_panel.configure_a_one_use_route_for_the_admitted',
        ),
      ),
      if (widget.session.relayRevocation case final receipt?)
        Text(
          receipt.confirmed
              ? _i18n.t(
                  'toolbox.crypto.secure_communication.channel_panel.relay_revoked',
                )
              : _i18n.t(
                  'toolbox.crypto.secure_communication.channel_panel.relay_revoke_uncertain',
                  params: {
                    'expiry': receipt.expiresAt.toLocal().toIso8601String(),
                  },
                ),
        ),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          OutlinedButton.icon(
            key: const ValueKey('communication_relay_configure'),
            onPressed: enabled && widget.relayAllowed ? _configureRelay : null,
            icon: const Icon(Icons.settings_ethernet),
            label: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.channel_panel.configure_and_verify_relay',
              ),
            ),
          ),
          OutlinedButton.icon(
            key: const ValueKey('communication_relay_receive'),
            onPressed:
                enabled &&
                    widget.relayAllowed &&
                    (widget.session.pending ||
                        (widget.session.relay is SecureCiphertextRelayAdapter &&
                            (widget.session.relay
                                    as SecureCiphertextRelayAdapter)
                                .canReceive))
                ? () => widget.run(widget.session.receiveCiphertextRelay)
                : null,
            icon: const Icon(Icons.download_outlined),
            label: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.channel_panel.receive_and_verify',
              ),
            ),
          ),
          if (widget.session.relay is SecureCiphertextRelayAdapter &&
              (widget.session.relay as SecureCiphertextRelayAdapter).authorized)
            OutlinedButton.icon(
              key: const ValueKey('communication_relay_revoke'),
              onPressed: enabled
                  ? () => widget.run(widget.session.revokeRelayAuthorization)
                  : null,
              icon: const Icon(Icons.link_off),
              label: Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.channel_panel.revoke_this_grant',
                ),
              ),
            ),
        ],
      ),
    ],
  );

  Widget _bleControls(bool enabled) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text('BLE', style: Theme.of(context).textTheme.titleSmall),
      TextField(
        key: const ValueKey('communication_ble_peer'),
        controller: _peer,
        enabled: enabled && Platform.isAndroid,
        autocorrect: false,
        enableSuggestions: false,
        inputFormatters: [LengthLimitingTextInputFormatter(128)],
        decoration: InputDecoration(
          labelText: _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.peer_bluetooth_address',
          ),
        ),
      ),
      const SizedBox(height: 8),
      OutlinedButton.icon(
        key: const ValueKey('communication_ble_configure'),
        onPressed: enabled && Platform.isAndroid
            ? () => widget.run(
                () => widget.session.configureBle(_peer.text.trim()),
              )
            : null,
        icon: const Icon(Icons.bluetooth_searching),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.channel_panel.configure_and_probe_ble',
          ),
        ),
      ),
    ],
  );
}
