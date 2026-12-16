import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../features/secure_communication/domain/online_card_service.dart';

Future<OnlineCardService?> showOnlineCardServiceDialog(
  BuildContext context, {
  OnlineCardService? initial,
}) => showDialog<OnlineCardService>(
  context: context,
  builder: (_) => _Dialog(initial),
);

class _Dialog extends StatefulWidget {
  const _Dialog(this.initial);
  final OnlineCardService? initial;
  @override
  State<_Dialog> createState() => _DialogState();
}

class _DialogState extends State<_Dialog> {
  late final _endpoint = TextEditingController(
    text: widget.initial?.endpoint.toString(),
  );
  late final _certificate = TextEditingController(
    text: widget.initial?.certificate,
  );
  bool _invalid = false;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);
  @override
  Widget build(BuildContext context) => AlertDialog(
    title: Text(
      _i18n.t(
        'toolbox.crypto.secure_communication.online_service_dialog.public_card_inbox_service',
      ),
    ),
    content: SizedBox(
      width: 520,
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.online_service_dialog.the_service_address_and_certificate_will_be_shared',
              ),
            ),
            TextField(
              key: const ValueKey('online_card_endpoint'),
              controller: _endpoint,
              autocorrect: false,
              inputFormatters: [LengthLimitingTextInputFormatter(512)],
              decoration: const InputDecoration(
                labelText: 'https://host/public-card/v1',
              ),
            ),
            TextField(
              key: const ValueKey('online_card_certificate'),
              controller: _certificate,
              autocorrect: false,
              minLines: 3,
              maxLines: 6,
              inputFormatters: [LengthLimitingTextInputFormatter(16384)],
              decoration: InputDecoration(
                labelText: _i18n.t(
                  'toolbox.crypto.secure_communication.online_service_dialog.trust_certificate_pem',
                ),
              ),
            ),
            if (_invalid)
              Text(
                _i18n.t(
                  'toolbox.crypto.secure_communication.online_service_dialog.invalid_address_or_certificate',
                ),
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
          _i18n.t(
            'toolbox.crypto.secure_communication.online_service_dialog.cancel',
          ),
        ),
      ),
      FilledButton(
        onPressed: _submit,
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.online_service_dialog.create_and_provision_entries',
          ),
        ),
      ),
    ],
  );
  void _submit() {
    try {
      final value = OnlineCardService(
        endpoint: _endpoint.text.trim(),
        certificate: _certificate.text,
      );
      Navigator.pop(context, value);
    } on FormatException {
      setState(() => _invalid = true);
    }
  }

  @override
  void dispose() {
    _endpoint.dispose();
    _certificate.dispose();
    super.dispose();
  }
}

Future<bool> confirmOnlineReturn(
  BuildContext context,
  OnlineCardService service,
) async =>
    await showDialog<bool>(
      context: context,
      builder: (dialog) {
        final i18n = AppI18n(Localizations.localeOf(dialog).languageCode);
        return AlertDialog(
          title: Text(
            i18n.t(
              'toolbox.crypto.secure_communication.online_service_dialog.send_encrypted_return_invitation',
            ),
          ),
          content: Text(
            i18n.t(
              'toolbox.crypto.secure_communication.online_service_dialog.connect_to_value1_specified_by_this_card_no',
              params: {'value1': service.endpoint.authority},
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: Text(
                i18n.t(
                  'toolbox.crypto.secure_communication.online_service_dialog.cancel',
                ),
              ),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialog, true),
              child: Text(
                i18n.t(
                  'toolbox.crypto.secure_communication.online_service_dialog.send',
                ),
              ),
            ),
          ],
        );
      },
    ) ??
    false;
