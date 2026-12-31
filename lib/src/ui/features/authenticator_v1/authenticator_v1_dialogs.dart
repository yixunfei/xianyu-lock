import 'package:flutter/material.dart';

import 'authenticator_v1_display_policy.dart';

import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../shared/crypto_tool_widgets.dart';

final class AuthenticatorV1AccountFormDraft {
  const AuthenticatorV1AccountFormDraft({
    required this.type,
    required this.algorithm,
    required this.digits,
    required this.periodSeconds,
    required this.counter,
    required this.replaceIdentity,
    required this.replaceSeed,
  });

  final AuthenticatorV1Type type;
  final CryptoNativeHmacAlgorithm algorithm;
  final int digits;
  final int? periodSeconds;
  final int? counter;
  final bool replaceIdentity;
  final bool replaceSeed;
}

Future<AuthenticatorV1AccountFormDraft?> showAuthenticatorV1AccountDialog(
  BuildContext context, {
  AuthenticatorV1Account? existing,
}) => showDialog<AuthenticatorV1AccountFormDraft>(
  context: context,
  barrierDismissible: false,
  builder: (_) => _AuthenticatorV1AccountDialog(existing: existing),
);

class _AuthenticatorV1AccountDialog extends StatefulWidget {
  const _AuthenticatorV1AccountDialog({required this.existing});

  final AuthenticatorV1Account? existing;

  @override
  State<_AuthenticatorV1AccountDialog> createState() =>
      _AuthenticatorV1AccountDialogState();
}

class _AuthenticatorV1AccountDialogState
    extends State<_AuthenticatorV1AccountDialog> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _movingFactorController;
  late AuthenticatorV1Type _type;
  late CryptoNativeHmacAlgorithm _algorithm;
  late int _digits;
  bool _replaceIdentity = false;
  bool _replaceSeed = false;

  bool get _editing => widget.existing != null;

  @override
  void initState() {
    super.initState();
    final existing = widget.existing;
    _type = existing?.type ?? AuthenticatorV1Type.totp;
    _algorithm = existing?.algorithm ?? CryptoNativeHmacAlgorithm.sha1;
    _digits = existing?.digits ?? 6;
    _movingFactorController = TextEditingController(
      text: _type == AuthenticatorV1Type.totp
          ? '${existing?.periodSeconds ?? 30}'
          : '${existing?.counter ?? 0}',
    );
  }

  @override
  void dispose() {
    _movingFactorController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const ValueKey<String>('authenticator_v1_account_dialog'),
      title: Text(
        cryptoToolText(
          context,
          _editing
              ? 'toolbox.crypto.otp.auth_edit_dialog_title'
              : 'toolbox.crypto.otp.auth_add_dialog_title',
        ),
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560),
        child: SingleChildScrollView(
          child: Form(
            key: _formKey,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                if (_editing)
                  SwitchListTile(
                    key: const ValueKey<String>(
                      'authenticator_v1_replace_identity',
                    ),
                    contentPadding: EdgeInsets.zero,
                    value: _replaceIdentity,
                    onChanged: (value) =>
                        setState(() => _replaceIdentity = value),
                    title: Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.otp.auth_edit_action',
                      ),
                    ),
                  ),
                DropdownButtonFormField<AuthenticatorV1Type>(
                  key: const ValueKey<String>('authenticator_v1_type'),
                  initialValue: _type,
                  decoration: InputDecoration(
                    labelText: cryptoToolText(
                      context,
                      'toolbox.crypto.otp.auth_more_actions',
                    ),
                  ),
                  items: AuthenticatorV1Type.values
                      .map(
                        (type) => DropdownMenuItem<AuthenticatorV1Type>(
                          value: type,
                          child: Text(
                            type == AuthenticatorV1Type.totp ? 'TOTP' : 'HOTP',
                          ),
                        ),
                      )
                      .toList(growable: false),
                  onChanged: _editing ? null : _changeType,
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<CryptoNativeHmacAlgorithm>(
                  key: const ValueKey<String>('authenticator_v1_algorithm'),
                  initialValue: _algorithm,
                  decoration: InputDecoration(
                    labelText: cryptoToolText(
                      context,
                      'toolbox.crypto.otp.algorithm_section',
                    ),
                  ),
                  items: _supportedAlgorithms
                      .map(
                        (algorithm) => DropdownMenuItem(
                          value: algorithm,
                          child: Text(_algorithmName(algorithm)),
                        ),
                      )
                      .toList(growable: false),
                  onChanged: (value) => setState(
                    () => _algorithm = value ?? CryptoNativeHmacAlgorithm.sha1,
                  ),
                ),
                const SizedBox(height: 12),
                DropdownButtonFormField<int>(
                  key: const ValueKey<String>('authenticator_v1_digits'),
                  initialValue: _digits,
                  decoration: InputDecoration(
                    labelText: cryptoToolText(
                      context,
                      'toolbox.crypto.otp.digits_label',
                    ),
                  ),
                  items: const <int>[6, 7, 8]
                      .map(
                        (digits) => DropdownMenuItem(
                          value: digits,
                          child: Text('$digits'),
                        ),
                      )
                      .toList(growable: false),
                  onChanged: (value) => setState(() => _digits = value ?? 6),
                ),
                const SizedBox(height: 12),
                _movingFactorField(),
                if (_editing)
                  SwitchListTile(
                    key: const ValueKey<String>(
                      'authenticator_v1_replace_seed',
                    ),
                    contentPadding: EdgeInsets.zero,
                    value: _replaceSeed,
                    onChanged: (value) => setState(() => _replaceSeed = value),
                    title: Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.otp.auth_review_replaces_seed',
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
        ),
        FilledButton(
          key: const ValueKey<String>('authenticator_v1_account_continue'),
          onPressed: _submit,
          child: Text(
            cryptoToolText(
              context,
              _editing
                  ? 'toolbox.crypto.otp.auth_review_save_action'
                  : 'toolbox.crypto.otp.manual_continue',
            ),
          ),
        ),
      ],
    );
  }

  Widget _movingFactorField() => TextFormField(
    key: const ValueKey<String>('authenticator_v1_moving_factor'),
    controller: _movingFactorController,
    keyboardType: TextInputType.number,
    decoration: InputDecoration(
      errorMaxLines: 5,
      labelText: cryptoToolText(
        context,
        _type == AuthenticatorV1Type.totp
            ? 'toolbox.crypto.otp.period_label'
            : 'toolbox.crypto.otp.counter_label',
      ),
    ),
    validator: (value) {
      final parsed = int.tryParse(value ?? '');
      if (_type == AuthenticatorV1Type.totp &&
          (parsed == null ||
              parsed < authenticatorMinimumDisplayPeriod ||
              parsed > 300)) {
        return cryptoToolText(context, 'toolbox.crypto.otp.display_period');
      }
      if (_type == AuthenticatorV1Type.hotp &&
          parsed == authenticatorV1ExhaustedCounter) {
        return cryptoToolText(
          context,
          'toolbox.crypto.otp.auth_hotp_exhausted',
        );
      }
      final valid = _type == AuthenticatorV1Type.totp
          ? true
          : parsed != null &&
                parsed >= 0 &&
                parsed < authenticatorV1ExhaustedCounter;
      return valid
          ? null
          : cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    },
  );

  void _changeType(AuthenticatorV1Type? value) {
    final resolved = value ?? AuthenticatorV1Type.totp;
    setState(() {
      _type = resolved;
      _movingFactorController.text = resolved == AuthenticatorV1Type.totp
          ? '30'
          : '0';
    });
  }

  void _submit() {
    if (_formKey.currentState?.validate() != true) {
      return;
    }
    final movingFactor = int.parse(_movingFactorController.text);
    Navigator.of(context).pop(
      AuthenticatorV1AccountFormDraft(
        type: _type,
        algorithm: _algorithm,
        digits: _digits,
        periodSeconds: _type == AuthenticatorV1Type.totp ? movingFactor : null,
        counter: _type == AuthenticatorV1Type.hotp ? movingFactor : null,
        replaceIdentity: !_editing || _replaceIdentity,
        replaceSeed: !_editing || _replaceSeed,
      ),
    );
  }
}

const _supportedAlgorithms = <CryptoNativeHmacAlgorithm>[
  CryptoNativeHmacAlgorithm.sha1,
  CryptoNativeHmacAlgorithm.sha256,
  CryptoNativeHmacAlgorithm.sha512,
];

String _algorithmName(CryptoNativeHmacAlgorithm algorithm) =>
    switch (algorithm) {
      CryptoNativeHmacAlgorithm.sha1 => 'HMAC-SHA-1',
      CryptoNativeHmacAlgorithm.sha256 => 'HMAC-SHA-256',
      CryptoNativeHmacAlgorithm.sha512 => 'HMAC-SHA-512',
      _ => throw ArgumentError.value(algorithm, 'algorithm'),
    };

Future<bool> confirmAuthenticatorHotp(
  BuildContext context,
  AuthenticatorV1Account account,
) async {
  if (!context.mounted) {
    return false;
  }
  return await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (dialogContext) => AlertDialog(
          title: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.otp.auth_hotp_confirm_title',
            ),
          ),
          content: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.otp.auth_hotp_confirm_body',
              params: <String, Object?>{'counter': account.counter!},
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
            ),
            FilledButton(
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.otp.auth_hotp_generate_action',
                ),
              ),
            ),
          ],
        ),
      ) ??
      false;
}
