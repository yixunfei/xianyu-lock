import 'package:flutter/material.dart';

import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'authenticator_v1_display_policy.dart';

class AuthenticatorV1AccountCard extends StatelessWidget {
  const AuthenticatorV1AccountCard({
    required this.account,
    required this.busy,
    required this.readOnly,
    required this.onRevealIdentity,
    this.onRevealIssuer,
    required this.onReveal,
    required this.onCopy,
    required this.onEdit,
    required this.onDelete,
    super.key,
  });

  final AuthenticatorV1Account account;
  final bool busy;
  final bool readOnly;
  final VoidCallback onRevealIdentity;
  final VoidCallback? onRevealIssuer;
  final VoidCallback onReveal;
  final VoidCallback onCopy;
  final VoidCallback onEdit;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    return Card(
      key: ValueKey<String>('authenticator_v1_${_idKey(account.id)}'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Icon(Icons.verified_user_outlined),
                const SizedBox(width: 12),
                Expanded(child: _identity(context)),
                PopupMenuButton<String>(
                  enabled: !busy,
                  onSelected: (action) {
                    if (action == 'edit') {
                      onEdit();
                    } else if (action == 'delete') {
                      onDelete();
                    }
                  },
                  itemBuilder: (context) => <PopupMenuEntry<String>>[
                    PopupMenuItem<String>(
                      value: 'edit',
                      enabled: !readOnly,
                      child: Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.otp.auth_edit_action',
                        ),
                      ),
                    ),
                    PopupMenuItem<String>(
                      value: 'delete',
                      enabled: !readOnly,
                      child: Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.otp.auth_delete_action',
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                Chip(label: Text(account.type.name.toUpperCase())),
                Chip(label: Text(_algorithmName(account))),
                Chip(
                  label: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.otp.auth_digits_value',
                      params: <String, Object?>{'digits': account.digits},
                    ),
                  ),
                ),
                if (account.type == AuthenticatorV1Type.hotp)
                  Chip(
                    label: Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.otp.auth_hotp_counter',
                        params: <String, Object?>{'counter': account.counter!},
                      ),
                    ),
                  )
                else
                  Chip(
                    label: Text(
                      '${cryptoToolText(context, 'toolbox.crypto.otp.period_label')}: '
                      '${account.periodSeconds}',
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              cryptoToolText(
                context,
                account.hotpExhausted
                    ? 'toolbox.crypto.otp.auth_hotp_exhausted'
                    : account.type == AuthenticatorV1Type.hotp
                    ? 'toolbox.crypto.otp.auth_hotp_not_generated'
                    : (account.periodSeconds ?? 0) <
                          authenticatorMinimumDisplayPeriod
                    ? 'toolbox.crypto.otp.display_period'
                    : 'toolbox.crypto.otp.auth_totp_on_demand',
              ),
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                if (account.hasIssuer && onRevealIssuer != null)
                  OutlinedButton.icon(
                    key: const ValueKey('authenticator_v1_reveal_issuer'),
                    onPressed: busy ? null : onRevealIssuer,
                    icon: const Icon(Icons.business_outlined),
                    label: Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.otp.manual_issuer',
                      ),
                    ),
                  ),
                OutlinedButton.icon(
                  key: const ValueKey<String>(
                    'authenticator_v1_reveal_identity',
                  ),
                  onPressed: busy ? null : onRevealIdentity,
                  icon: const Icon(Icons.badge_outlined),
                  label: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_reveal_native',
                    ),
                  ),
                ),
                FilledButton.tonalIcon(
                  onPressed:
                      busy ||
                          account.hotpExhausted ||
                          (readOnly && account.type == AuthenticatorV1Type.hotp)
                      ? null
                      : onReveal,
                  icon: const Icon(Icons.visibility_outlined),
                  label: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.otp.result_section',
                    ),
                  ),
                ),
                OutlinedButton.icon(
                  onPressed:
                      busy ||
                          account.hotpExhausted ||
                          (readOnly && account.type == AuthenticatorV1Type.hotp)
                      ? null
                      : onCopy,
                  icon: const Icon(Icons.copy_rounded),
                  label: Text(
                    cryptoToolText(context, 'toolbox.crypto.otp.copy'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _identity(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: <Widget>[
      Text(
        account.hasIssuer
            ? cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_record_username',
              )
            : cryptoToolText(context, 'toolbox.crypto.otp.auth_no_issuer'),
        style: Theme.of(context).textTheme.titleMedium,
      ),
      const SizedBox(height: 2),
      Text(account.displayLabel),
    ],
  );

  String _algorithmName(AuthenticatorV1Account account) =>
      'HMAC-${account.algorithm.name.toUpperCase()}';
}

String _idKey(List<int> id) =>
    id.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
