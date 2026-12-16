import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../services/secure_communication_mailbox_settings.dart';

Future<SecureCommunicationMailboxSettings?> showCommunicationMailboxDialog(
  BuildContext context, {
  int? objectBytes,
  bool relay = false,
  String? boundPublicRoute,
}) => showDialog<SecureCommunicationMailboxSettings>(
  context: context,
  builder: (_) => _MailboxDialog(
    objectBytes: objectBytes,
    relay: relay,
    boundPublicRoute: boundPublicRoute,
  ),
);

final class _MailboxDialog extends StatefulWidget {
  const _MailboxDialog({
    this.objectBytes,
    required this.relay,
    this.boundPublicRoute,
  });
  final int? objectBytes;
  final String? boundPublicRoute;
  final bool relay;
  @override
  State<_MailboxDialog> createState() => _MailboxDialogState();
}

final class _MailboxDialogState extends State<_MailboxDialog> {
  final _endpoint = TextEditingController();
  late final _route = TextEditingController(text: widget.boundPublicRoute);
  final _certificate = TextEditingController();
  late final _size = TextEditingController(
    text: widget.objectBytes?.toString(),
  );
  String? _error;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);

  void _submit() {
    try {
      final settings = SecureCommunicationMailboxSettings.parse(
        endpoint: _endpoint.text,
        routeTag: _route.text,
        objectBytes: _size.text,
        certificatePem: _certificate.text,
      );
      Navigator.of(context).pop(settings);
    } on FormatException {
      setState(
        () => _error = _i18n.t(
          'toolbox.crypto.secure_communication.mailbox_dialog.invalid_endpoint_route_tag_object_length_or_certificate',
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      widget.boundPublicRoute != null
          ? _i18n.t(
              'toolbox.crypto.secure_communication.mailbox_dialog.receive_encrypted_return_invitation',
            )
          : widget.relay
          ? _i18n.t(
              'toolbox.crypto.secure_communication.mailbox_dialog.configure_https_relay',
            )
          : _i18n.t(
              'toolbox.crypto.secure_communication.mailbox_dialog.configure_mailbox',
            ),
    ),
    content: SizedBox(
      width: 480,
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _field(
              'mailbox_endpoint',
              _endpoint,
              _i18n.t(
                'toolbox.crypto.secure_communication.mailbox_dialog.https_endpoint',
              ),
              512,
            ),
            _field(
              'mailbox_route',
              _route,
              _i18n.t(
                'toolbox.crypto.secure_communication.mailbox_dialog.route_tag_base64url',
              ),
              24,
            ),
            TextField(
              key: const ValueKey('mailbox_object_bytes'),
              controller: _size,
              readOnly: widget.objectBytes != null,
              keyboardType: TextInputType.number,
              inputFormatters: [
                FilteringTextInputFormatter.digitsOnly,
                LengthLimitingTextInputFormatter(7),
              ],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.mailbox_dialog.exact_object_length_bytes',
                ),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              key: const ValueKey('mailbox_certificate'),
              controller: _certificate,
              minLines: 3,
              maxLines: 6,
              autocorrect: false,
              enableSuggestions: false,
              inputFormatters: [LengthLimitingTextInputFormatter(16384)],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.mailbox_dialog.trust_certificate_pem',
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
          _i18n.t('toolbox.crypto.secure_communication.mailbox_dialog.cancel'),
        ),
      ),
      FilledButton.icon(
        key: const ValueKey('mailbox_configure_confirm'),
        onPressed: _submit,
        icon: const Icon(Icons.verified_user_outlined),
        label: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.mailbox_dialog.connect_and_verify',
          ),
        ),
      ),
    ],
  );

  Widget _field(
    String key,
    TextEditingController controller,
    String label,
    int maximum,
  ) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      key: ValueKey(key),
      controller: controller,
      readOnly:
          identical(controller, _route) && widget.boundPublicRoute != null,
      autocorrect: false,
      enableSuggestions: false,
      inputFormatters: [LengthLimitingTextInputFormatter(maximum)],
      decoration: InputDecoration(labelText: label),
    ),
  );

  @override
  void dispose() {
    _endpoint.dispose();
    _route.dispose();
    _size.dispose();
    _certificate.dispose();
    super.dispose();
  }
}
