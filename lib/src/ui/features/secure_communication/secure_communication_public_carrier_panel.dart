import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/public_space/public_space.dart';
import '../../../features/secure_communication/domain/communication_artifact.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../services/secure_communication_channel_session.dart';
import '../../../services/secure_communication_public_carrier_composition.dart';

final class SecureCommunicationPublicCarrierPanel extends StatefulWidget {
  const SecureCommunicationPublicCarrierPanel({
    required this.session,
    required this.enabled,
    required this.outgoing,
    required this.run,
    required this.publish,
    required this.receive,
    this.exportPending,
    super.key,
  });

  final SecureCommunicationChannelSession session;
  final bool enabled;
  final SecureCommunicationArtifact? outgoing;
  final Future<void> Function(Future<void> Function()) run;
  final Future<void> Function(ToolboxPublicShareProviderId) publish;
  final Future<void> Function(Uri, String?) receive;
  final Future<void> Function()? exportPending;

  @override
  State<SecureCommunicationPublicCarrierPanel> createState() =>
      _PublicCarrierState();
}

final class _PublicCarrierState
    extends State<SecureCommunicationPublicCarrierPanel> {
  final _url = TextEditingController();
  final _fingerprint = TextEditingController();
  final _form = GlobalKey<FormState>();
  ToolboxPublicShareProviderId _provider = ToolboxPublicShareProviderId.filebin;
  bool _confirmed = false;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  @override
  void didUpdateWidget(
    covariant SecureCommunicationPublicCarrierPanel oldWidget,
  ) {
    super.didUpdateWidget(oldWidget);
    if (!identical(widget.outgoing, oldWidget.outgoing) || !widget.enabled) {
      _confirmed = false;
    }
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.session,
    builder: (context, _) {
      final enabled =
          widget.enabled &&
          !widget.session.busy &&
          !widget.session.requiresReopen;
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.public_carrier_panel.public_carrier',
              ),
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 8),
            _publication(enabled),
            const Divider(height: 24),
            _reception(enabled),
          ],
        ),
      );
    },
  );

  Widget _publication(bool enabled) {
    final capability =
        SecureCommunicationPublicCarrierComposition.publicationCapability;
    final providers = ToolboxPublicShareService.registry.uploadConnectors.where(
      (c) => c.info.visibility == ToolboxPublicSpaceVisibility.publicAnonymous,
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        DropdownButtonFormField<ToolboxPublicShareProviderId>(
          key: const ValueKey('communication_public_provider'),
          initialValue: _provider,
          isExpanded: true,
          decoration: InputDecoration(
            labelText: _i18n.t(
              'toolbox.crypto.secure_communication.public_carrier_panel.publication_service',
            ),
          ),
          items: [
            for (final provider in providers)
              DropdownMenuItem(
                value: provider.info.id,
                child: Text(provider.info.host),
              ),
          ],
          onChanged: enabled
              ? (value) => setState(() {
                  if (value != null) _provider = value;
                  _confirmed = false;
                })
              : null,
        ),
        if (capability.state == SecureCapabilityState.unverified)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.public_carrier_panel.publication_pending_external_service_verification',
              ),
            ),
          ),
        CheckboxListTile(
          key: const ValueKey('communication_public_confirm'),
          contentPadding: EdgeInsets.zero,
          controlAffinity: ListTileControlAffinity.leading,
          value: _confirmed,
          title: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.public_carrier_panel.allow_replacement_of_embedded_content_and_publish_this',
            ),
          ),
          onChanged: enabled && capability.usable
              ? (value) => setState(() => _confirmed = value ?? false)
              : null,
        ),
        OutlinedButton.icon(
          key: const ValueKey('communication_public_publish'),
          icon: const Icon(Icons.add_photo_alternate_outlined),
          label: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.public_carrier_panel.choose_png_and_publish',
            ),
          ),
          onPressed:
              enabled &&
                  capability.usable &&
                  _confirmed &&
                  widget.outgoing != null &&
                  widget.outgoing!.kind != 'snapshot'
              ? () {
                  setState(() => _confirmed = false);
                  widget.run(() => widget.publish(_provider));
                }
              : null,
        ),
      ],
    );
  }

  Widget _reception(bool enabled) => Form(
    key: _form,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        TextFormField(
          key: const ValueKey('communication_public_url'),
          controller: _url,
          enabled: enabled && !widget.session.pendingPublic,
          autocorrect: false,
          enableSuggestions: false,
          keyboardType: TextInputType.url,
          inputFormatters: [LengthLimitingTextInputFormatter(4096)],
          decoration: InputDecoration(
            labelText: _i18n.t(
              'toolbox.crypto.secure_communication.public_carrier_panel.public_carrier_url',
            ),
          ),
          validator: _validateUrl,
        ),
        const SizedBox(height: 8),
        TextFormField(
          key: const ValueKey('communication_public_fingerprint'),
          controller: _fingerprint,
          enabled: enabled && !widget.session.pendingPublic,
          autocorrect: false,
          enableSuggestions: false,
          inputFormatters: [LengthLimitingTextInputFormatter(64)],
          decoration: InputDecoration(
            labelText: _i18n.t(
              'toolbox.crypto.secure_communication.public_carrier_panel.carrier_sha_256_optional',
            ),
          ),
          validator: (text) =>
              text == null ||
                  text.trim().isEmpty ||
                  RegExp(r'^[a-fA-F0-9]{64}$').hasMatch(text.trim())
              ? null
              : _i18n.t(
                  'toolbox.crypto.secure_communication.public_carrier_panel.enter_a_64_digit_hexadecimal_digest',
                ),
        ),
        const SizedBox(height: 8),
        _recoveryActions(enabled),
      ],
    ),
  );

  Widget _recoveryActions(bool enabled) {
    final session = widget.session;
    final uncertain = session.pendingPublicUncertain;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (uncertain)
          Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.public_carrier_panel.processing_is_uncertain_recover_the_original_command_export',
            ),
          ),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            OutlinedButton.icon(
              key: const ValueKey('communication_public_restore'),
              icon: const Icon(Icons.restore),
              label: Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.public_carrier_panel.restore_local_reception',
                ),
              ),
              onPressed: enabled
                  ? () => widget.run(session.restorePublicReception)
                  : null,
            ),
            OutlinedButton.icon(
              key: const ValueKey('communication_public_receive'),
              icon: const Icon(Icons.download_outlined),
              label: Text(
                session.pendingPublic
                    ? _i18n.t(
                        'toolbox.crypto.secure_communication.public_carrier_panel.continue_verification',
                      )
                    : _i18n.t(
                        'toolbox.crypto.secure_communication.public_carrier_panel.download_and_verify',
                      ),
              ),
              onPressed: enabled && !uncertain ? _receive : null,
            ),
            if (uncertain && session.pendingPublicRecord?.command != null)
              OutlinedButton.icon(
                key: const ValueKey('communication_public_recover_command'),
                icon: const Icon(Icons.history),
                label: Text(
                  _i18n.t(
                    'toolbox.crypto.secure_communication.public_carrier_panel.recover_original_command',
                  ),
                ),
                onPressed: enabled
                    ? () => widget.run(session.recoverPublicReception)
                    : null,
              ),
            if (session.pendingPublic && widget.exportPending != null)
              OutlinedButton.icon(
                key: const ValueKey('communication_public_export_pending'),
                icon: const Icon(Icons.save_alt),
                label: Text(
                  _i18n.t(
                    'toolbox.crypto.secure_communication.public_carrier_panel.export_original_ciphertext',
                  ),
                ),
                onPressed: enabled
                    ? () => widget.run(widget.exportPending!)
                    : null,
              ),
            if (session.pendingPublic)
              IconButton(
                key: const ValueKey('communication_public_discard'),
                tooltip: _i18n.t(
                  'toolbox.crypto.secure_communication.public_carrier_panel.discard_pending_ciphertext',
                ),
                icon: const Icon(Icons.delete_outline),
                onPressed: enabled ? _confirmDiscard : null,
              ),
          ],
        ),
      ],
    );
  }

  Future<void> _confirmDiscard() async {
    final discard = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.public_carrier_panel.discard_pending_ciphertext_15',
          ),
        ),
        content: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.public_carrier_panel.this_permanently_deletes_the_only_local_copy_and',
          ),
        ),
        actions: [
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(context, false),
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.public_carrier_panel.keep',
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
                'toolbox.crypto.secure_communication.public_carrier_panel.discard_permanently',
              ),
            ),
          ),
        ],
      ),
    );
    if (discard == true && mounted) {
      await widget.run(widget.session.discardPublicReception);
    }
  }

  String? _validateUrl(String? text) {
    try {
      final service = ToolboxPublicSpaceDownloadService(
        registry: ToolboxPublicShareService.registry,
        gateway: createToolboxPublicSpaceDownloadGateway(),
      );
      final info = service.resolveProviderInfo(text ?? '');
      if (info.visibility == ToolboxPublicSpaceVisibility.publicAnonymous) {
        return null;
      }
    } on Object {
      /* Validation must not expose connector parser details. */
    }
    return _i18n.t(
      'toolbox.crypto.secure_communication.public_carrier_panel.enter_an_https_url_from_a_configured_public',
    );
  }

  void _receive() {
    if (widget.session.pendingPublic) {
      widget.run(widget.session.continuePublicReception);
    } else if (_form.currentState!.validate()) {
      final fingerprint = _fingerprint.text.trim().toLowerCase();
      widget.run(
        () => widget.receive(
          Uri.parse(_url.text.trim()),
          fingerprint.isEmpty ? null : fingerprint,
        ),
      );
    }
  }

  @override
  void dispose() {
    _url.dispose();
    _fingerprint.dispose();
    super.dispose();
  }
}
