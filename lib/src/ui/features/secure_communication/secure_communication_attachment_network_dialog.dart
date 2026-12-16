import '../../../i18n/app_i18n.dart';

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/secure_communication/infrastructure/transport/secure_mailbox_models.dart';

typedef AttachmentNetworkSettings = ({Uri endpoint, Uint8List certificate});

Future<AttachmentNetworkSettings?> showAttachmentNetworkDialog(
  BuildContext context,
) => showDialog<AttachmentNetworkSettings>(
  context: context,
  builder: (_) => const _Dialog(),
);

class _Dialog extends StatefulWidget {
  const _Dialog();
  @override
  State<_Dialog> createState() => _DialogState();
}

class _DialogState extends State<_Dialog> {
  final _endpoint = TextEditingController();
  final _certificate = TextEditingController();
  String? _error;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);
  @override
  void dispose() {
    _endpoint.dispose();
    _certificate.dispose();
    super.dispose();
  }

  void _submit() {
    try {
      final endpoint = Uri.parse(_endpoint.text.trim());
      BlindMailboxCapability(
        endpoint: endpoint,
        routeTag: Uint8List.fromList(List.filled(16, 1)),
        bucketBytes: 1,
      );
      final pem = '${_certificate.text.trim().replaceAll('\r\n', '\n')}\n';
      if (!pem.startsWith('-----BEGIN CERTIFICATE-----\n') ||
          !pem.endsWith('-----END CERTIFICATE-----\n') ||
          pem.indexOf('-----BEGIN CERTIFICATE-----', 1) >= 0 ||
          pem.length > 16384) {
        throw const FormatException('Invalid certificate.');
      }
      Navigator.of(context).pop((
        endpoint: endpoint,
        certificate: Uint8List.fromList(utf8.encode(pem)),
      ));
    } on Object {
      setState(
        () => _error = _i18n.t(
          'toolbox.crypto.secure_communication.attachment_network_dialog.invalid_endpoint_or_certificate',
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      _i18n.t(
        'toolbox.crypto.secure_communication.attachment_network_dialog.attachment_https_configuration',
      ),
    ),
    content: SizedBox(
      width: 460,
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: _endpoint,
              autocorrect: false,
              enableSuggestions: false,
              inputFormatters: [LengthLimitingTextInputFormatter(512)],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.attachment_network_dialog.https_endpoint',
                ),
              ),
            ),
            TextField(
              controller: _certificate,
              autocorrect: false,
              enableSuggestions: false,
              minLines: 3,
              maxLines: 6,
              inputFormatters: [LengthLimitingTextInputFormatter(16384)],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.attachment_network_dialog.pinned_trust_certificate_pem',
                ),
              ),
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
        onPressed: () => Navigator.of(context).pop(),
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_network_dialog.cancel',
          ),
        ),
      ),
      FilledButton(
        onPressed: _submit,
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_network_dialog.next_import_allocated_routes',
          ),
        ),
      ),
    ],
  );
}
