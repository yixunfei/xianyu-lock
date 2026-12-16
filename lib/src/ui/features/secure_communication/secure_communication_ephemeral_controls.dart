import 'dart:async';

import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';
import 'secure_communication_status_banner.dart';
import '../../../features/secure_communication/application/software_ephemeral_peer.dart';

final class SecureCommunicationEphemeralControls extends StatefulWidget {
  const SecureCommunicationEphemeralControls({
    required this.peer,
    required this.admitted,
    super.key,
  });
  final SoftwareEphemeralPeer peer;
  final bool admitted;
  @override
  State<SecureCommunicationEphemeralControls> createState() => _ControlsState();
}

final class _ControlsState extends State<SecureCommunicationEphemeralControls> {
  final _host = TextEditingController();
  final _token = TextEditingController();
  final _port = TextEditingController(text: '43131');
  final _code = TextEditingController();
  final _message = TextEditingController();
  late int _generation;
  bool _busy = false;
  String? _notice;

  String _text(String key) =>
      AppI18n(Localizations.localeOf(context).languageCode)
          .t('toolbox.crypto.secure_communication.ephemeral.$key');

  String _failureText(SoftwareEphemeralFailure failure) => switch (failure) {
    SoftwareEphemeralFailure.invalidEndpoint => _text('usage.invalidEndpoint'),
    SoftwareEphemeralFailure.invalidConnectionToken => _text(
      'usage.invalidConnectionToken',
    ),
    SoftwareEphemeralFailure.confirmationRequired => _text(
      'usage.confirmationRequired',
    ),
    SoftwareEphemeralFailure.invalidSafetyCode => _text(
      'usage.invalidSafetyCode',
    ),
    SoftwareEphemeralFailure.messageSize => _text('usage.messageSize'),
    SoftwareEphemeralFailure.sessionInactive => _text('usage.sessionInactive'),
    SoftwareEphemeralFailure.coordinatorRequired => _text(
      'usage.coordinatorRequired',
    ),
  };

  String _stageText(SoftwareEphemeralStage stage) => switch (stage) {
    SoftwareEphemeralStage.idle => _text('stage.idle'),
    SoftwareEphemeralStage.waitingForPeer => _text('stage.waitingForPeer'),
    SoftwareEphemeralStage.connecting => _text('stage.connecting'),
    SoftwareEphemeralStage.exchangingInvitation => _text(
      'stage.exchangingInvitation',
    ),
    SoftwareEphemeralStage.awaitingSafetyCode => _text(
      'stage.awaitingSafetyCode',
    ),
    SoftwareEphemeralStage.waitingForWelcome => _text(
      'stage.waitingForWelcome',
    ),
    SoftwareEphemeralStage.verified => _text('stage.verified'),
    SoftwareEphemeralStage.ready => _text('stage.ready'),
    SoftwareEphemeralStage.sent => _text('stage.sent'),
    SoftwareEphemeralStage.expired => _text('stage.expired'),
    SoftwareEphemeralStage.destroyed => _text('stage.destroyed'),
    SoftwareEphemeralStage.updating => _text('stage.updating'),
    SoftwareEphemeralStage.waitingForEpochAck => _text(
      'stage.waitingForEpochAck',
    ),
    SoftwareEphemeralStage.failed => _text('stage.failed'),
  };

  String _sessionFailureText(SoftwareEphemeralSessionFailure failure) =>
      switch (failure) {
        SoftwareEphemeralSessionFailure.expired => _text('failure.expired'),
        SoftwareEphemeralSessionFailure.initialization => _text(
          'failure.initialization',
        ),
        SoftwareEphemeralSessionFailure.disconnected => _text(
          'failure.disconnected',
        ),
        SoftwareEphemeralSessionFailure.invalidChannel => _text(
          'failure.invalidChannel',
        ),
        SoftwareEphemeralSessionFailure.timeout => _text('failure.timeout'),
        SoftwareEphemeralSessionFailure.operation => _text('failure.operation'),
      };
  @override
  void initState() {
    super.initState();
    _generation = widget.peer.lifecycle.generation;
    widget.peer.addListener(_changed);
  }

  void _changed() {
    if (_generation != widget.peer.lifecycle.generation) {
      _generation = widget.peer.lifecycle.generation;
      _code.clear();
      _message.clear();
      _host.clear();
      _token.clear();
      _busy = false;
      _notice = null;
    }
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    widget.peer.removeListener(_changed);
    _host.dispose();
    _token.dispose();
    _port.dispose();
    _code.dispose();
    _message.dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy) return;
    final generation = _generation;
    setState(() {
      _busy = true;
      _notice = null;
    });
    try {
      await action();
    } on SoftwareEphemeralUsageException catch (error) {
      if (mounted) {
        setState(() => _notice = _failureText(error.failure));
      }
    } on Object {
      widget.peer.close();
      if (mounted) {
        setState(
          () => _notice = AppI18n(Localizations.localeOf(context).languageCode)
              .t(
                'toolbox.crypto.secure_communication.ephemeral_controls.closed_on_error',
              ),
        );
      }
    } finally {
      if (mounted && generation == _generation) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final peer = widget.peer;
    final enabled =
        widget.admitted && peer.lifecycle.riskAcknowledged && peer.supported;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Divider(height: 24),
        SecureCommunicationStatusBanner(
          busy: _busy,
          message: _notice,
          kind: SecureCommunicationOperationStatusKind.error,
        ),
        Text(
          AppI18n(
            Localizations.localeOf(context).languageCode,
          ).t('toolbox.crypto.secure_communication.ephemeral_controls.heading'),
        ),
        Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.ephemeral_controls.instructions',
          ),
        ),
        const SizedBox(height: 8),
        Text(
          peer.failure == null
              ? _stageText(peer.stage)
              : _sessionFailureText(peer.failure!),
          key: const ValueKey('ephemeral_stage'),
        ),
        if (!peer.started) _connectionControls(enabled),
        if (peer.listeningPort != null)
          Text(
            "${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.ephemeral_controls.listening_port')}: ${peer.listeningPort}",
          ),
        if (peer.connectionToken.isNotEmpty)
          SelectableText(
            '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.ephemeral_controls.token')}: ${peer.connectionToken}',
          ),
        if (peer.safetyCode.isNotEmpty)
          SelectableText(
            '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.ephemeral_controls.local_code')}: ${peer.safetyCode}',
            key: const ValueKey('ephemeral_local_code'),
          ),
        if (peer.awaitingConfirmation) ...[
          TextField(
            controller: _code,
            autocorrect: false,
            enableSuggestions: false,
            key: const ValueKey('ephemeral_peer_code'),
            maxLength: 40,
            decoration: InputDecoration(
              labelText: AppI18n(Localizations.localeOf(context).languageCode)
                  .t(
                    'toolbox.crypto.secure_communication.ephemeral_controls.peer_code',
                  ),
            ),
          ),
          FilledButton(
            key: const ValueKey('ephemeral_confirm'),
            onPressed: enabled && !_busy
                ? () {
                    final code = _code.text;
                    unawaited(
                      _run(() async {
                        await peer.confirm(code);
                        if (mounted && _code.text == code) _code.clear();
                      }),
                    );
                  }
                : null,
            child: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.ephemeral_controls.verify',
              ),
            ),
          ),
        ],
        if (peer.epoch > 0)
          Text(
            '${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.pairing_progress.generation', params: {'value1': peer.epoch})} · ${peer.active ? AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.ephemeral_controls.ready') : AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.ephemeral_controls.awaiting_confirmation')}',
          ),
        if (peer.active) _messageControls(enabled),
        if (peer.active)
          Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_controls.message_retention',
            ),
          ),
        if (peer.messages.isNotEmpty)
          ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 180),
            child: SingleChildScrollView(
              child: Column(
                children: [
                  for (final message in peer.messages)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 6),
                      child: SelectableText(
                        "${AppI18n(Localizations.localeOf(context).languageCode).t('toolbox.crypto.secure_communication.ephemeral_controls.peer_message')}: $message",
                      ),
                    ),
                ],
              ),
            ),
          ),
      ],
    );
  }

  Widget _connectionControls(bool enabled) {
    return Column(
      children: [
        TextField(
          controller: _host,
          enabled: enabled,
          key: const ValueKey('ephemeral_host'),
          decoration: InputDecoration(
            labelText: AppI18n(
              Localizations.localeOf(context).languageCode,
            ).t('toolbox.crypto.secure_communication.ephemeral_controls.host'),
          ),
        ),
        TextField(
          controller: _port,
          enabled: enabled,
          keyboardType: TextInputType.number,
          key: const ValueKey('ephemeral_port'),
          decoration: InputDecoration(
            labelText: AppI18n(
              Localizations.localeOf(context).languageCode,
            ).t('toolbox.crypto.secure_communication.ephemeral_controls.port'),
          ),
        ),
        TextField(
          controller: _token,
          enabled: enabled,
          autocorrect: false,
          enableSuggestions: false,
          key: const ValueKey('ephemeral_connection_token'),
          maxLength: 32,
          decoration: InputDecoration(
            labelText: AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_controls.token_hint',
            ),
          ),
        ),
        Wrap(
          spacing: 8,
          children: [
            OutlinedButton(
              key: const ValueKey('ephemeral_listen'),
              onPressed: enabled && !_busy
                  ? () => unawaited(_startListening())
                  : null,
              child: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.ephemeral_controls.listen',
                ),
              ),
            ),
            FilledButton(
              key: const ValueKey('ephemeral_connect'),
              onPressed: enabled && !_busy
                  ? () => unawaited(_startConnecting())
                  : null,
              child: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.ephemeral_controls.connect',
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _messageControls(bool enabled) {
    final peer = widget.peer;
    return Column(
      children: [
        TextField(
          controller: _message,
          minLines: 1,
          maxLines: 3,
          maxLength: 4000,
          autocorrect: false,
          enableSuggestions: false,
          key: const ValueKey('ephemeral_message'),
          decoration: InputDecoration(
            labelText: AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_controls.message',
            ),
          ),
        ),
        Wrap(
          spacing: 8,
          children: [
            FilledButton(
              key: const ValueKey('ephemeral_send'),
              onPressed: enabled && !_busy
                  ? () {
                      final text = _message.text;
                      unawaited(
                        _run(() async {
                          await peer.send(text);
                          if (mounted && _message.text == text) {
                            _message.clear();
                          }
                        }),
                      );
                    }
                  : null,
              child: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.ephemeral_controls.send',
                ),
              ),
            ),
            OutlinedButton(
              key: const ValueKey('ephemeral_update'),
              onPressed: enabled && !_busy && peer.coordinator
                  ? () => unawaited(_run(peer.updateEpoch))
                  : null,
              child: Text(
                AppI18n(Localizations.localeOf(context).languageCode).t(
                  'toolbox.crypto.secure_communication.ephemeral_controls.rotate',
                ),
              ),
            ),
          ],
        ),
        if (!peer.coordinator)
          Text(
            AppI18n(Localizations.localeOf(context).languageCode).t(
              'toolbox.crypto.secure_communication.ephemeral_controls.peer_rotates',
            ),
          ),
      ],
    );
  }

  int _readPort() {
    final port = int.tryParse(_port.text);
    if (port == null || port < 1 || port > 65535) {
      throw SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.invalidEndpoint,
      );
    }
    return port;
  }

  Future<void> _startListening() async {
    try {
      final port = _readPort();
      await _run(() => widget.peer.listen(port));
    } on SoftwareEphemeralUsageException catch (error) {
      if (mounted) {
        setState(() => _notice = _failureText(error.failure));
      }
    }
  }

  Future<void> _startConnecting() async {
    try {
      final port = _readPort();
      final host = _host.text.trim();
      if (host.isEmpty) {
        throw SoftwareEphemeralUsageException(
          SoftwareEphemeralFailure.invalidEndpoint,
        );
      }
      await _run(
        () => widget.peer.connect(host, port, token: _token.text.trim()),
      );
    } on SoftwareEphemeralUsageException catch (error) {
      if (mounted) {
        setState(() => _notice = _failureText(error.failure));
      }
    }
  }
}
