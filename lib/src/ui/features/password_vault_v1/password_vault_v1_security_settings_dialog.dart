import 'package:flutter/material.dart';

import '../../../services/password_vault_v1/password_vault_v1_security_settings.dart';
import '../../shared/crypto_tool_widgets.dart';

Future<PasswordVaultV1SecuritySettings?>
showPasswordVaultV1SecuritySettingsDialog(
  BuildContext context, {
  required PasswordVaultV1SecuritySettings initialSettings,
  required bool biometricOnlyAvailable,
}) {
  return showDialog<PasswordVaultV1SecuritySettings>(
    context: context,
    builder: (_) => _PasswordVaultV1SecuritySettingsDialog(
      initialSettings: initialSettings,
      biometricOnlyAvailable: biometricOnlyAvailable,
    ),
  );
}

final class _PasswordVaultV1SecuritySettingsDialog extends StatefulWidget {
  const _PasswordVaultV1SecuritySettingsDialog({
    required this.initialSettings,
    required this.biometricOnlyAvailable,
  });

  final PasswordVaultV1SecuritySettings initialSettings;
  final bool biometricOnlyAvailable;

  @override
  State<_PasswordVaultV1SecuritySettingsDialog> createState() =>
      _PasswordVaultV1SecuritySettingsDialogState();
}

final class _PasswordVaultV1SecuritySettingsDialogState
    extends State<_PasswordVaultV1SecuritySettingsDialog> {
  late bool _verifyEveryTime = widget.initialSettings.verifyEveryTime;
  late int _idleSeconds = widget.initialSettings.idleLockSeconds;
  late int _clipboardSeconds = widget.initialSettings.clipboardTtlSeconds;
  late PasswordVaultV1SecretAccessMode _secretAccessMode =
      widget.initialSettings.secretAccessMode;

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_security_settings',
        ),
      ),
      scrollable: true,
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          _durationDropdown(
            keyName: 'idle_lock',
            labelKey: 'toolbox.crypto.password_vault.v1_idle_lock',
            value: _idleSeconds,
            values: PasswordVaultV1SecuritySettings.allowedIdleLockSeconds,
            onChanged: (value) => setState(() => _idleSeconds = value),
          ),
          const SizedBox(height: 12),
          DropdownButtonFormField<PasswordVaultV1SecretAccessMode>(
            key: const ValueKey<String>('password_vault_v1_secret_access_mode'),
            initialValue: _secretAccessMode,
            isExpanded: true,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_secret_access_mode',
              ),
            ),
            items: PasswordVaultV1SecretAccessMode.values
                .map(
                  (mode) => DropdownMenuItem<PasswordVaultV1SecretAccessMode>(
                    value: mode,
                    enabled:
                        mode != PasswordVaultV1SecretAccessMode.biometricOnly ||
                        widget.biometricOnlyAvailable,
                    child: Text(
                      _secretAccessModeLabel(mode),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                )
                .toList(growable: false),
            onChanged: (value) {
              if (value != null) {
                setState(() => _secretAccessMode = value);
              }
            },
          ),
          if (_secretAccessMode !=
              PasswordVaultV1SecretAccessMode.noVerification)
            SwitchListTile(
              key: const ValueKey('password_vault_verify_every_time'),
              contentPadding: EdgeInsets.zero,
              title: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.verify_every_time',
                ),
              ),
              subtitle: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password_vault.verify_every_time_help',
                ),
              ),
              value: _verifyEveryTime,
              onChanged: (value) => setState(() => _verifyEveryTime = value),
            ),
          const SizedBox(height: 12),
          _durationDropdown(
            keyName: 'clipboard_ttl',
            labelKey: 'toolbox.crypto.password_vault.v1_clipboard_ttl',
            value: _clipboardSeconds,
            values: PasswordVaultV1SecuritySettings.allowedClipboardTtlSeconds,
            onChanged: (value) => setState(() => _clipboardSeconds = value),
          ),
        ],
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(
            cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
          ),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(
            PasswordVaultV1SecuritySettings(
              idleLockSeconds: _idleSeconds,
              clipboardTtlSeconds: _clipboardSeconds,
              secretAccessMode: _secretAccessMode,
              verifyEveryTime:
                  _verifyEveryTime &&
                  _secretAccessMode !=
                      PasswordVaultV1SecretAccessMode.noVerification,
            ),
          ),
          child: Text(
            cryptoToolText(context, 'toolbox.crypto.password_vault.save'),
          ),
        ),
      ],
    );
  }

  Widget _durationDropdown({
    required String keyName,
    required String labelKey,
    required int value,
    required List<int> values,
    required ValueChanged<int> onChanged,
  }) {
    return DropdownButtonFormField<int>(
      key: ValueKey<String>('password_vault_v1_$keyName'),
      initialValue: value,
      decoration: InputDecoration(labelText: cryptoToolText(context, labelKey)),
      items: values
          .map(
            (seconds) => DropdownMenuItem<int>(
              value: seconds,
              child: Text(_durationLabel(seconds)),
            ),
          )
          .toList(growable: false),
      onChanged: (selected) {
        if (selected != null) {
          onChanged(selected);
        }
      },
    );
  }

  String _secretAccessModeLabel(PasswordVaultV1SecretAccessMode mode) =>
      cryptoToolText(context, switch (mode) {
        PasswordVaultV1SecretAccessMode.noVerification =>
          'toolbox.crypto.password_vault.v1_secret_access_none',
        PasswordVaultV1SecretAccessMode.vaultPassword =>
          'toolbox.crypto.password_vault.v1_secret_access_password',
        PasswordVaultV1SecretAccessMode.biometricPreferred =>
          'toolbox.crypto.password_vault.v1_secret_access_biometric_fallback',
        PasswordVaultV1SecretAccessMode.biometricOnly =>
          'toolbox.crypto.password_vault.v1_secret_access_biometric_only',
      });

  String _durationLabel(int seconds) {
    if (seconds < 60) {
      return cryptoToolText(
        context,
        'toolbox.crypto.password_vault.v1_duration_seconds',
        params: <String, Object?>{'count': seconds},
      );
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.password_vault.v1_duration_minutes',
      params: <String, Object?>{'count': seconds ~/ 60},
    );
  }
}
