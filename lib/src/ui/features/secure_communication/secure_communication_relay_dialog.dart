import '../../../i18n/app_i18n.dart';

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../services/secure_communication_relay_settings.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';

Future<SecureCommunicationRelaySettings?> showCommunicationRelayDialog(
  BuildContext context, {
  required SecureCommunicationDurableAdmissionHandle admission,
  required Uint8List generation,
}) => showDialog<SecureCommunicationRelaySettings>(
  context: context,
  builder: (_) => _RelayDialog(admission: admission, generation: generation),
);

final class _RelayDialog extends StatefulWidget {
  const _RelayDialog({required this.admission, required this.generation});
  final SecureCommunicationDurableAdmissionHandle admission;
  final Uint8List generation;
  @override
  State<_RelayDialog> createState() => _RelayDialogState();
}

final class _RelayDialogState extends State<_RelayDialog> {
  final _endpoint = TextEditingController();
  final _credentials = TextEditingController();
  final _certificate = TextEditingController();
  final _clipboard = SensitiveClipboardCoordinator();
  String? _error;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  void _submit() {
    try {
      Navigator.of(context).pop(
        SecureCommunicationRelaySettings.parse(
          endpoint: _endpoint.text,
          certificatePem: _certificate.text,
          credentials: _credentials.text,
          admission: widget.admission,
          generation: widget.generation,
        ),
      );
    } on Object {
      setState(
        () => _error = _i18n.t(
          'toolbox.crypto.secure_communication.relay_dialog.invalid_grant_expiry_session_binding_endpoint_or_certificate',
        ),
      );
    }
  }

  Future<void> _copyScope() async {
    final text = jsonEncode({
      'bindingDigest': base64Url
          .encode(widget.admission.facts.bindingDigest)
          .replaceAll('=', ''),
      'generation': base64Url.encode(widget.generation).replaceAll('=', ''),
    });
    await _clipboard.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.credential,
      isCurrent: () => mounted,
    );
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      _i18n.t(
        'toolbox.crypto.secure_communication.relay_dialog.configure_authorized_relay',
      ),
    ),
    content: SizedBox(
      width: 480,
      child: SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.relay_dialog.obtain_this_endpoint_s_send_or_receive_grant',
              ),
            ),
            TextButton.icon(
              onPressed: _copyScope,
              icon: const Icon(Icons.copy),
              label: Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.relay_dialog.copy_local_session_binding_for_provisioning',
                ),
              ),
            ),
            _field('relay_endpoint', _endpoint, 'HTTPS /relay/v1/objects', 512),
            _field(
              'relay_authorization',
              _credentials,
              _i18n.t(
                'toolbox.crypto.secure_communication.relay_dialog.local_grant_json_share_privately',
              ),
              4096,
              lines: 4,
            ),
            _field(
              'relay_certificate',
              _certificate,
              _i18n.t(
                'toolbox.crypto.secure_communication.relay_dialog.trust_certificate_pem',
              ),
              16384,
              lines: 4,
            ),
            if (_error != null)
              Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
          ],
        ),
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context),
        child: Text(
          _i18n.t('toolbox.crypto.secure_communication.relay_dialog.cancel'),
        ),
      ),
      FilledButton(
        key: const ValueKey('relay_configure_confirm'),
        onPressed: _submit,
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.relay_dialog.connect_and_verify_grant',
          ),
        ),
      ),
    ],
  );

  Widget _field(
    String key,
    TextEditingController controller,
    String label,
    int maximum, {
    int lines = 1,
  }) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      key: ValueKey(key),
      controller: controller,
      minLines: lines,
      maxLines: lines,
      autocorrect: false,
      enableSuggestions: false,
      inputFormatters: [LengthLimitingTextInputFormatter(maximum)],
      decoration: InputDecoration(labelText: label),
    ),
  );

  @override
  void dispose() {
    _endpoint.dispose();
    _credentials.clear();
    _credentials.dispose();
    _certificate.dispose();
    _clipboard.dispose();
    super.dispose();
  }
}
