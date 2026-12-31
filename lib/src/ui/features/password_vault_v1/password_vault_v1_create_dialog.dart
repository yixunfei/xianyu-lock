import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../../services/toolbox_password_vault_models.dart';
import '../../../app/cipher_vault_settings_controller.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/managed_asymmetric_key_selector.dart';
import 'password_vault_v1_crypto_controls.dart';
import 'password_vault_v1_dialog_models.dart';
import 'password_vault_v1_metadata_validation.dart';

Future<PasswordVaultV1CreateDraft?> showPasswordVaultV1CreateDialog(
  BuildContext context, {
  required bool biometricAvailable,
  ToolboxAsymmetricKeyRepository? managedKeyRepository,
  VoidCallback? onManageKeys,
}) {
  final strength = CipherVaultSettingsScope.maybeOf(context)
      ?.defaultPasswordVaultStrength;
  return showDialog<PasswordVaultV1CreateDraft>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _PasswordVaultV1CreateDialog(
      initialPreset: switch (strength) {
        ToolboxPasswordVaultStrength.enhanced =>
          PasswordVaultV1KdfPreset.strong,
        ToolboxPasswordVaultStrength.extreme =>
          PasswordVaultV1KdfPreset.extreme,
        _ => PasswordVaultV1KdfPreset.standard,
      },
      biometricAvailable: biometricAvailable,
      managedKeyRepository: managedKeyRepository,
      onManageKeys: onManageKeys,
    ),
  );
}

class _PasswordVaultV1CreateDialog extends StatefulWidget {
  const _PasswordVaultV1CreateDialog({
    required this.biometricAvailable,
    required this.initialPreset,
    required this.managedKeyRepository,
    required this.onManageKeys,
  });

  final PasswordVaultV1KdfPreset initialPreset;
  final bool biometricAvailable;
  final ToolboxAsymmetricKeyRepository? managedKeyRepository;
  final VoidCallback? onManageKeys;

  @override
  State<_PasswordVaultV1CreateDialog> createState() =>
      _PasswordVaultV1CreateDialogState();
}

class _PasswordVaultV1CreateDialogState
    extends State<_PasswordVaultV1CreateDialog> {
  final _formKey = GlobalKey<FormState>();
  final _nameController = TextEditingController();
  final _hintController = TextEditingController();
  final _memoryController = TextEditingController(text: '64');
  final _iterationsController = TextEditingController(text: '3');
  final _parallelismController = TextEditingController(text: '1');
  bool _createDecoyView = false;
  bool _enableBiometricUnlock = false;
  bool _createInitialShare = false;
  ToolboxManagedAsymmetricKeySelection? _initialShareRecipient;
  bool _recipientRequired = false;
  PasswordVaultV1KdfPreset _kdfPreset = PasswordVaultV1KdfPreset.standard;
  ToolboxCryptoAlgorithm _algorithm = ToolboxCryptoAlgorithm.xchacha20Poly1305;
  List<ToolboxCryptoCascadeCipher> _customCascade =
      const <ToolboxCryptoCascadeCipher>[
        ToolboxCryptoCascadeCipher.aes,
        ToolboxCryptoCascadeCipher.twofish,
        ToolboxCryptoCascadeCipher.serpent,
      ];

  @override
  void initState() {
    super.initState();
    _kdfPreset = widget.initialPreset;
    _applyPreset(_kdfPreset);
  }

  @override
  void dispose() {
    _nameController.dispose();
    _hintController.dispose();
    _memoryController.dispose();
    _iterationsController.dispose();
    _parallelismController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      key: const ValueKey<String>('password_vault_v1_create_dialog'),
      title: Text(
        cryptoToolText(context, 'toolbox.crypto.password_vault.create_section'),
      ),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560),
        child: SingleChildScrollView(
          child: Form(
            key: _formKey,
            autovalidateMode: AutovalidateMode.onUserInteraction,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                TextFormField(
                  key: const ValueKey<String>('password_vault_v1_name'),
                  controller: _nameController,
                  autofocus: true,
                  maxLength: passwordVaultV1DisplayNameMaxLength,
                  decoration: InputDecoration(
                    labelText: cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.vault_name_label',
                    ),
                  ),
                  validator: (value) =>
                      validatePasswordVaultV1DisplayName(context, value),
                ),
                const SizedBox(height: 8),
                TextFormField(
                  key: const ValueKey<String>('password_vault_v1_hint'),
                  controller: _hintController,
                  maxLength: 512,
                  minLines: 1,
                  maxLines: 3,
                  decoration: InputDecoration(
                    labelText: cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.password_hint_label',
                    ),
                    helperText: cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.password_hint_helper',
                    ),
                  ),
                ),
                const SizedBox(height: 8),
                PasswordVaultV1CryptoControls(
                  algorithm: _algorithm,
                  customCascade: _customCascade,
                  onAlgorithmChanged: (value) =>
                      setState(() => _algorithm = value),
                  onCustomCascadeChanged: (value) =>
                      setState(() => _customCascade = value),
                ),
                const SizedBox(height: 12),
                ..._buildKdfFields(context),
                const SizedBox(height: 8),
                CheckboxListTile(
                  key: const ValueKey<String>('password_vault_v1_decoy'),
                  contentPadding: EdgeInsets.zero,
                  value: _createDecoyView,
                  onChanged: (value) =>
                      setState(() => _createDecoyView = value ?? false),
                  title: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_decoy_label',
                    ),
                  ),
                  subtitle: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_decoy_helper',
                    ),
                  ),
                ),
                CheckboxListTile(
                  key: const ValueKey<String>(
                    'password_vault_v1_create_biometric',
                  ),
                  contentPadding: EdgeInsets.zero,
                  value: _enableBiometricUnlock,
                  onChanged: widget.biometricAvailable
                      ? (value) => setState(
                          () => _enableBiometricUnlock = value ?? false,
                        )
                      : null,
                  title: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.biometric_gate_label',
                    ),
                  ),
                  subtitle: Text(
                    cryptoToolText(
                      context,
                      widget.biometricAvailable
                          ? defaultTargetPlatform == TargetPlatform.android
                                ? 'toolbox.crypto.password_vault.biometric_android_help'
                                : 'toolbox.crypto.password_vault.biometric_gate_helper'
                          : 'toolbox.crypto.password_vault.biometric_unavailable',
                    ),
                  ),
                ),
                CheckboxListTile(
                  key: const ValueKey<String>(
                    'password_vault_v1_create_initial_share',
                  ),
                  contentPadding: EdgeInsets.zero,
                  value: _createInitialShare,
                  onChanged: (value) => setState(() {
                    _createInitialShare = value ?? false;
                    _recipientRequired = false;
                    if (!_createInitialShare) {
                      _initialShareRecipient = null;
                    }
                  }),
                  title: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_initial_share_label',
                    ),
                  ),
                  subtitle: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_initial_share_helper',
                    ),
                  ),
                ),
                if (_createInitialShare) ...<Widget>[
                  const SizedBox(height: 8),
                  ToolboxManagedAsymmetricKeySelector(
                    purpose: ToolboxManagedKeyPurpose.recipientPublic,
                    repository: widget.managedKeyRepository,
                    showAlgorithmFilter: true,
                    compactAlgorithmFilter: true,
                    onManageKeys: widget.onManageKeys,
                    onChanged: (selection) => setState(() {
                      _initialShareRecipient = selection;
                      _recipientRequired = false;
                    }),
                  ),
                  if (_recipientRequired) ...<Widget>[
                    const SizedBox(height: 8),
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.managed_key.error_required',
                      ),
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                  ],
                ],
              ],
            ),
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(
            cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
          ),
        ),
        FilledButton(
          key: const ValueKey<String>('password_vault_v1_create_continue'),
          onPressed: _submit,
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_continue_secure_input',
            ),
          ),
        ),
      ],
    );
  }

  List<Widget> _buildKdfFields(BuildContext context) => <Widget>[
    DropdownButtonFormField<PasswordVaultV1KdfPreset>(
      key: const ValueKey<String>('password_vault_v1_kdf_preset'),
      initialValue: _kdfPreset,
      decoration: InputDecoration(
        labelText: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_kdf_preset_label',
        ),
      ),
      items: PasswordVaultV1KdfPreset.values
          .map(
            (preset) => DropdownMenuItem<PasswordVaultV1KdfPreset>(
              value: preset,
              child: Text(_kdfPresetLabel(context, preset)),
            ),
          )
          .toList(growable: false),
      onChanged: (value) {
        if (value == null) {
          return;
        }
        setState(() {
          _kdfPreset = value;
          _applyPreset(value);
        });
      },
    ),
    if (_kdfPreset == PasswordVaultV1KdfPreset.custom) ...<Widget>[
      const SizedBox(height: 12),
      _kdfNumberField(
        key: 'password_vault_v1_kdf_memory',
        controller: _memoryController,
        labelKey: 'toolbox.crypto.password_vault.kdf_cost_label',
        minimum: 19,
        maximum: 256,
        suffixText: 'MiB',
      ),
      const SizedBox(height: 8),
      _kdfNumberField(
        key: 'password_vault_v1_kdf_iterations',
        controller: _iterationsController,
        labelKey: 'toolbox.crypto.password_vault.kdf_iterations_label',
        minimum: 2,
        maximum: 5,
      ),
      const SizedBox(height: 8),
      _kdfNumberField(
        key: 'password_vault_v1_kdf_parallelism',
        controller: _parallelismController,
        labelKey: 'toolbox.crypto.password_vault.kdf_parallelism_label',
        minimum: 1,
        maximum: 2,
      ),
    ],
  ];

  Widget _kdfNumberField({
    required String key,
    required TextEditingController controller,
    required String labelKey,
    required int minimum,
    required int maximum,
    String? suffixText,
  }) => TextFormField(
    key: ValueKey<String>(key),
    controller: controller,
    keyboardType: TextInputType.number,
    decoration: InputDecoration(
      labelText: cryptoToolText(context, labelKey),
      suffixText: suffixText,
    ),
    validator: (value) {
      final parsed = int.tryParse(value?.trim() ?? '');
      return parsed == null || parsed < minimum || parsed > maximum
          ? cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_kdf_parameters_invalid',
            )
          : null;
    },
  );

  String _kdfPresetLabel(
    BuildContext context,
    PasswordVaultV1KdfPreset preset,
  ) => cryptoToolText(context, switch (preset) {
    PasswordVaultV1KdfPreset.standard => 'toolbox.crypto.strength.standard',
    PasswordVaultV1KdfPreset.strong => 'toolbox.crypto.strength.strong',
    PasswordVaultV1KdfPreset.extreme => 'toolbox.crypto.strength.extreme',
    PasswordVaultV1KdfPreset.custom =>
      'toolbox.crypto.password_vault.v1_kdf_custom',
  });

  void _applyPreset(PasswordVaultV1KdfPreset preset) {
    final parameters = preset.parameters;
    if (parameters == null) {
      return;
    }
    _memoryController.text = '${parameters.memoryKib ~/ 1024}';
    _iterationsController.text = '${parameters.iterations}';
    _parallelismController.text = '${parameters.parallelism}';
  }

  PasswordVaultV1KdfParameters _selectedKdf() {
    final preset = _kdfPreset.parameters;
    if (preset != null) {
      return preset;
    }
    return PasswordVaultV1KdfParameters(
      memoryKib: int.parse(_memoryController.text.trim()) * 1024,
      iterations: int.parse(_iterationsController.text.trim()),
      parallelism: int.parse(_parallelismController.text.trim()),
    );
  }

  void _submit() {
    if (_formKey.currentState?.validate() != true) {
      return;
    }
    if (_createInitialShare && _initialShareRecipient == null) {
      setState(() => _recipientRequired = true);
      return;
    }
    Navigator.of(context).pop(
      PasswordVaultV1CreateDraft(
        displayName: _nameController.text.trim(),
        hint: _hintController.text.trim(),
        createDecoyView: _createDecoyView,
        kdf: _selectedKdf(),
        cryptoSuite: passwordVaultV1CryptoSuiteFor(_algorithm, _customCascade),
        enableBiometricUnlock: _enableBiometricUnlock,
        initialShareRecipient: _createInitialShare
            ? _initialShareRecipient
            : null,
      ),
    );
  }
}
