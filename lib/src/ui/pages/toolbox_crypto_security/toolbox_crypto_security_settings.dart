import '../../../i18n/app_i18n.dart';
import '../../../app/secure_mode_restart_coordinator.dart';
import '../../../services/secure_input/secure_input_models.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_password_vault_models.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../features/crypto_security_hub/hub_dependencies.dart';
import '../../shared/secure_input/flutter_secure_input_dialog.dart'
    show verifySecureInputSetting;
import '../../shared/crypto_picker/crypto_picker_formatters.dart';
import 'secure_keyboard_settings_section.dart';

Widget buildCipherVaultSettingsPage() => const _CipherVaultSettingsPage();

class _CipherVaultSettingsPage extends StatelessWidget {
  const _CipherVaultSettingsPage();

  static const Color _accent = Color(0xFF286F7D);

  @override
  Widget build(BuildContext context) {
    final controller = CipherVaultSettingsScope.of(context);
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return CipherVaultToolPage(
      title: i18n.t('cipher_vault.settings.title'),
      subtitle: i18n.t('cipher_vault.settings.subtitle'),
      child: AnimatedBuilder(
        animation: controller,
        builder: (context, _) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              ToolboxSurfaceCard(
                radius: ToolboxUiTokens.cardRadius,
                color: colorScheme.primaryContainer.withValues(alpha: 0.34),
                borderColor: colorScheme.primary.withValues(alpha: 0.18),
                shadowColor: colorScheme.primary,
                shadowOpacity: 0.04,
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Icon(Icons.verified_user_rounded, color: _accent),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        i18n.t('cipher_vault.settings.storage_note'),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: colorScheme.onSurfaceVariant,
                          height: 1.35,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.language.title'),
                subtitle: i18n.t('cipher_vault.settings.language.subtitle'),
                icon: Icons.translate_rounded,
                accent: _accent,
                child: _SettingsChoiceWrap<CipherVaultLanguage>(
                  value: controller.language,
                  accent: _accent,
                  onChanged: (value) => _saveDisplayPreference(
                    context,
                    controller.setLanguage(value),
                  ),
                  options: <_SettingsChoice<CipherVaultLanguage>>[
                    _SettingsChoice<CipherVaultLanguage>(
                      value: CipherVaultLanguage.system,
                      icon: Icons.auto_mode_rounded,
                      label: i18n.t('cipher_vault.settings.language.system'),
                    ),
                    for (final language in CipherVaultLanguage.values)
                      if (language.code != null)
                        _SettingsChoice<CipherVaultLanguage>(
                          value: language,
                          icon: Icons.language_rounded,
                          label: i18n.languageName(language.code!),
                        ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.theme.title'),
                subtitle: i18n.t('cipher_vault.settings.theme.subtitle'),
                icon: Icons.contrast_rounded,
                accent: const Color(0xFF6D5E9C),
                child: _SettingsChoiceWrap<CipherVaultThemePreference>(
                  value: controller.theme,
                  accent: const Color(0xFF6D5E9C),
                  onChanged: (value) => _saveDisplayPreference(
                    context,
                    controller.setTheme(value),
                  ),
                  options: <_SettingsChoice<CipherVaultThemePreference>>[
                    _SettingsChoice<CipherVaultThemePreference>(
                      value: CipherVaultThemePreference.system,
                      icon: Icons.auto_mode_rounded,
                      label: i18n.t('cipher_vault.settings.theme.system'),
                    ),
                    _SettingsChoice<CipherVaultThemePreference>(
                      value: CipherVaultThemePreference.light,
                      icon: Icons.light_mode_rounded,
                      label: i18n.t('cipher_vault.settings.theme.light'),
                    ),
                    _SettingsChoice<CipherVaultThemePreference>(
                      value: CipherVaultThemePreference.dark,
                      icon: Icons.dark_mode_rounded,
                      label: i18n.t('cipher_vault.settings.theme.dark'),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.accent.title'),
                subtitle: i18n.t('cipher_vault.settings.accent.subtitle'),
                icon: Icons.palette_rounded,
                accent: controller.accentTheme.seedColor,
                child: _SettingsChoiceWrap<CipherVaultAccentTheme>(
                  value: controller.accentTheme,
                  accent: controller.accentTheme.seedColor,
                  onChanged: (value) => _saveDisplayPreference(
                    context,
                    controller.setAccentTheme(value),
                  ),
                  options: <_SettingsChoice<CipherVaultAccentTheme>>[
                    for (final accentTheme in CipherVaultAccentTheme.values)
                      _SettingsChoice<CipherVaultAccentTheme>(
                        value: accentTheme,
                        icon: _accentThemeIcon(accentTheme),
                        label: i18n.t(_accentThemeKey(accentTheme)),
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.density.title'),
                subtitle: i18n.t('cipher_vault.settings.density.subtitle'),
                icon: Icons.view_comfy_alt_rounded,
                accent: const Color(0xFF5E6B2D),
                child: _SettingsChoiceWrap<CipherVaultDensity>(
                  value: controller.density,
                  accent: const Color(0xFF5E6B2D),
                  onChanged: (value) => _saveDisplayPreference(
                    context,
                    controller.setDensity(value),
                  ),
                  options: <_SettingsChoice<CipherVaultDensity>>[
                    _SettingsChoice<CipherVaultDensity>(
                      value: CipherVaultDensity.comfortable,
                      icon: Icons.view_agenda_rounded,
                      label: i18n.t(
                        'cipher_vault.settings.density.comfortable',
                      ),
                    ),
                    _SettingsChoice<CipherVaultDensity>(
                      value: CipherVaultDensity.compact,
                      icon: Icons.density_small_rounded,
                      label: i18n.t('cipher_vault.settings.density.compact'),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.display.title'),
                subtitle: i18n.t('cipher_vault.settings.display.subtitle'),
                icon: Icons.visibility_rounded,
                accent: const Color(0xFF356A78),
                child: Column(
                  children: <Widget>[
                    SwitchListTile.adaptive(
                      contentPadding: EdgeInsets.zero,
                      value: controller.usePlatformSecureAttemptStorage,
                      title: Text(
                        i18n.t(
                          'cipher_vault.settings.display.secure_attempt_storage',
                        ),
                      ),
                      subtitle: Text(
                        i18n.t(
                          'cipher_vault.settings.display.secure_attempt_storage_notice',
                        ),
                      ),
                      onChanged: (enabled) async {
                        try {
                          await controller.setUsePlatformSecureAttemptStorage(
                            enabled,
                          );
                        } on Object {
                          if (!context.mounted) {
                            return;
                          }
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              content: Text(
                                i18n.t(
                                  'cipher_vault.settings.display.secure_attempt_storage_failed',
                                ),
                              ),
                            ),
                          );
                        }
                      },
                    ),
                    const Divider(height: 20),
                    SwitchListTile.adaptive(
                      contentPadding: EdgeInsets.zero,
                      value: !controller.suppressComplexCascadeNotice,
                      title: Text(
                        i18n.t('cipher_vault.settings.display.cascade_notice'),
                      ),
                      subtitle: Text(
                        i18n.t(
                          'cipher_vault.settings.display.cascade_notice_notice',
                        ),
                      ),
                      onChanged: (show) =>
                          controller.setSuppressComplexCascadeNotice(!show),
                    ),
                    const Divider(height: 20),
                    SwitchListTile.adaptive(
                      key: const ValueKey<String>(
                        'settings_retain_non_sensitive_state',
                      ),
                      contentPadding: EdgeInsets.zero,
                      value: controller.retainNonSensitiveStateOnBlur,
                      title: Text(
                        i18n.t('cipher_vault.settings.display.retain_on_blur'),
                      ),
                      subtitle: Text(
                        i18n.t(
                          'cipher_vault.settings.display.retain_on_blur_notice',
                        ),
                      ),
                      onChanged: (value) => _saveDisplayPreference(
                        context,
                        controller.setRetainNonSensitiveStateOnBlur(value),
                      ),
                    ),
                    const Divider(height: 20),
                    SwitchListTile.adaptive(
                      key: const ValueKey<String>(
                        'settings_allow_content_paste',
                      ),
                      contentPadding: EdgeInsets.zero,
                      value: controller.allowContentPaste,
                      title: Text(
                        i18n.t('cipher_vault.settings.display.content_paste'),
                      ),
                      subtitle: Text(
                        i18n.t(
                          'cipher_vault.settings.display.content_paste_notice',
                        ),
                      ),
                      onChanged: (value) => _saveDisplayPreference(
                        context,
                        controller.setAllowContentPaste(value),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.credentials.title'),
                subtitle: i18n.t('cipher_vault.settings.credentials.subtitle'),
                icon: Icons.password_rounded,
                accent: const Color(0xFF7A3F4D),
                child: SwitchListTile.adaptive(
                  key: const ValueKey<String>(
                    'settings_confirm_new_encryption_credentials',
                  ),
                  contentPadding: EdgeInsets.zero,
                  value: controller.confirmNewEncryptionCredentials,
                  title: Text(
                    i18n.t('cipher_vault.settings.credentials.confirm_new'),
                  ),
                  subtitle: Text(
                    i18n.t(
                      'cipher_vault.settings.credentials.confirm_new_notice',
                    ),
                  ),
                  onChanged: (enabled) => _saveDisplayPreference(
                    context,
                    controller.setConfirmNewEncryptionCredentials(enabled),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.secure_input_mode.title'),
                subtitle: i18n.t(
                  'cipher_vault.settings.secure_input_mode.subtitle',
                ),
                icon: Icons.keyboard_alt_outlined,
                accent: const Color(0xFF365D78),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    _SettingsChoiceWrap<SecureInputMode>(
                      value:
                          controller.pendingSecureInputMode ??
                          controller.secureInputMode,
                      accent: const Color(0xFF365D78),
                      onChanged: (mode) => _requestSecureInputModeChange(
                        context,
                        controller,
                        i18n,
                        mode,
                      ),
                      options: <_SettingsChoice<SecureInputMode>>[
                        _SettingsChoice<SecureInputMode>(
                          value: SecureInputMode.flutterSecure,
                          icon: Icons.shield_outlined,
                          label: i18n.t(
                            'cipher_vault.settings.secure_input_mode.flutter',
                          ),
                        ),
                        _SettingsChoice<SecureInputMode>(
                          value: SecureInputMode.platformNative,
                          icon: Icons.security_rounded,
                          label: i18n.t(
                            'cipher_vault.settings.secure_input_mode.native',
                          ),
                        ),
                      ],
                    ),
                    if (controller.secureInputRestartRequired) ...<Widget>[
                      const SizedBox(height: 10),
                      Text(
                        i18n.t(
                          'cipher_vault.settings.secure_input_mode.pending',
                        ),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: colorScheme.error,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ],
                    if ((controller.pendingSecureInputMode ??
                            controller.secureInputMode) ==
                        SecureInputMode.flutterSecure)
                      SecureKeyboardSettingsSection(
                        controller: controller,
                        i18n: i18n,
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
              _SettingsSection(
                title: i18n.t('cipher_vault.settings.advanced.title'),
                subtitle: i18n.t('cipher_vault.settings.advanced.subtitle'),
                icon: Icons.tune_rounded,
                accent: const Color(0xFF8A5A2B),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    _SettingsFieldGroup(
                      label: i18n.t(
                        'cipher_vault.settings.advanced.crypto_strength',
                      ),
                      child: _SettingsChoiceWrap<ToolboxCryptoStrength>(
                        value: controller.defaultCryptoStrength,
                        accent: const Color(0xFF8A5A2B),
                        onChanged: (value) => _saveDisplayPreference(
                          context,
                          controller.setDefaultCryptoStrength(value),
                        ),
                        options: <_SettingsChoice<ToolboxCryptoStrength>>[
                          for (final strength in ToolboxCryptoStrength.values)
                            _SettingsChoice<ToolboxCryptoStrength>(
                              value: strength,
                              icon: Icons.speed_rounded,
                              label: i18n.t(cryptoStrengthKey(strength)),
                            ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                    _SettingsFieldGroup(
                      label: i18n.t('cipher_vault.settings.advanced.key_bits'),
                      child: _SettingsChoiceWrap<ToolboxCryptoKeyBits>(
                        value: controller.defaultCryptoKeyBits,
                        accent: const Color(0xFF315F92),
                        onChanged: (value) => _saveDisplayPreference(
                          context,
                          controller.setDefaultCryptoKeyBits(value),
                        ),
                        options: <_SettingsChoice<ToolboxCryptoKeyBits>>[
                          _SettingsChoice<ToolboxCryptoKeyBits>(
                            value: ToolboxCryptoKeyBits.bits256,
                            icon: Icons.key_rounded,
                            label: i18n.t(
                              cryptoKeyBitsKey(ToolboxCryptoKeyBits.bits256),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                    _SettingsFieldGroup(
                      label: i18n.t(
                        'cipher_vault.settings.advanced.stego_locator_strength',
                      ),
                      child:
                          _SettingsChoiceWrap<
                            ToolboxSteganographyLocatorStrength
                          >(
                            value:
                                controller.defaultSteganographyLocatorStrength,
                            accent: const Color(0xFF2F6F5E),
                            onChanged: (value) => _saveDisplayPreference(
                              context,
                              controller.setDefaultSteganographyLocatorStrength(
                                value,
                              ),
                            ),
                            options:
                                <
                                  _SettingsChoice<
                                    ToolboxSteganographyLocatorStrength
                                  >
                                >[
                                  for (final strength
                                      in ToolboxSteganographyLocatorStrength
                                          .values)
                                    _SettingsChoice<
                                      ToolboxSteganographyLocatorStrength
                                    >(
                                      value: strength,
                                      icon: Icons.travel_explore_rounded,
                                      label: i18n.t(
                                        _stegoLocatorStrengthKey(strength),
                                      ),
                                    ),
                                ],
                          ),
                    ),
                    const SizedBox(height: 12),
                    _SettingsFieldGroup(
                      label: i18n.t(
                        'cipher_vault.settings.advanced.vault_strength',
                      ),
                      child: _SettingsChoiceWrap<ToolboxPasswordVaultStrength>(
                        value: controller.defaultPasswordVaultStrength,
                        accent: const Color(0xFF7A3F4D),
                        onChanged: (value) => _saveDisplayPreference(
                          context,
                          controller.setDefaultPasswordVaultStrength(value),
                        ),
                        options:
                            <_SettingsChoice<ToolboxPasswordVaultStrength>>[
                              for (final strength
                                  in ToolboxPasswordVaultStrength.values)
                                _SettingsChoice<ToolboxPasswordVaultStrength>(
                                  value: strength,
                                  icon: Icons.admin_panel_settings_rounded,
                                  label: i18n.t(
                                    _passwordVaultStrengthKey(strength),
                                  ),
                                ),
                            ],
                      ),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      i18n.t('cipher_vault.settings.advanced.notice'),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colorScheme.onSurfaceVariant,
                        height: 1.35,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 14),
              Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Text(
                    i18n.t('cipher_vault.settings.saved_automatically'),
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: colorScheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 8),
                  OutlinedButton.icon(
                    icon: const Icon(Icons.restart_alt_rounded),
                    label: Text(i18n.t('cipher_vault.settings.reset')),
                    onPressed: () =>
                        _requestAppearanceReset(context, controller, i18n),
                  ),
                ],
              ),
            ],
          );
        },
      ),
    );
  }
}

Future<void> _requestAppearanceReset(
  BuildContext context,
  CipherVaultSettingsController controller,
  AppI18n i18n,
) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(i18n.t('cipher_vault.settings.reset')),
      content: Text(i18n.t('cipher_vault.settings.reset_scope')),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(ctx, false),
          child: Text(MaterialLocalizations.of(ctx).cancelButtonLabel),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(ctx, true),
          child: Text(i18n.t('cipher_vault.settings.reset')),
        ),
      ],
    ),
  );
  if (!context.mounted || confirmed != true) return;
  final saved = await controller.resetAppearance();
  if (!context.mounted) {
    return;
  }
  ScaffoldMessenger.of(context).showSnackBar(
    SnackBar(
      content: Text(
        i18n.t(
          saved
              ? 'cipher_vault.settings.reset_done'
              : 'cipher_vault.settings.display.save_failed',
        ),
      ),
    ),
  );
}

Future<void> _requestSecureInputModeChange(
  BuildContext context,
  CipherVaultSettingsController controller,
  AppI18n i18n,
  SecureInputMode mode,
) async {
  if (mode == controller.secureInputMode &&
      !controller.secureInputRestartRequired) {
    return;
  }
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => AlertDialog(
      title: Text(
        i18n.t('cipher_vault.settings.secure_input_mode.confirm_title'),
      ),
      content: Text(
        i18n.t('cipher_vault.settings.secure_input_mode.confirm_body'),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(i18n.t('cipher_vault.settings.secure_input_mode.cancel')),
        ),
        FilledButton(
          key: const ValueKey<String>('secure_input_mode_restart_confirm'),
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(
            i18n.t('cipher_vault.settings.secure_input_mode.restart'),
          ),
        ),
      ],
    ),
  );
  if (confirmed != true || !context.mounted) {
    return;
  }
  final result = await const SecureModeRestartCoordinator().stageAndRequestExit(
    settings: controller,
    mode: mode,
    verify: () => verifySecureInputSetting(
      context,
      i18n.t('cipher_vault.settings.secure_keyboard.verify_change'),
    ),
  );
  if (!result.saved) {
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(i18n.t('cipher_vault.settings.display.save_failed')),
        ),
      );
    }
    return;
  }
  if (context.mounted) {
    Navigator.of(context).popUntil((route) => route.isFirst);
  }
  if (!context.mounted) {
    return;
  }
  ScaffoldMessenger.of(context).showSnackBar(
    SnackBar(
      content: Text(
        i18n.t(
          result.exitRequestAccepted
              ? 'cipher_vault.settings.secure_input_mode.manual_restart'
              : 'cipher_vault.settings.secure_input_mode.exit_failed',
        ),
      ),
    ),
  );
}

Future<void> _saveDisplayPreference(
  BuildContext context,
  Future<bool> save,
) async {
  if (await save || !context.mounted) return;
  ScaffoldMessenger.of(context).showSnackBar(
    SnackBar(
      content: Text(
        AppI18n(Localizations.localeOf(context).languageCode)
            .t('cipher_vault.settings.display.save_failed'),
      ),
    ),
  );
}

class _SettingsSection extends StatelessWidget {
  const _SettingsSection({
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.accent,
    required this.child,
  });

  final String title;
  final String subtitle;
  final IconData icon;
  final Color accent;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.cardRadius,
      color: theme.colorScheme.surfaceContainerLowest,
      borderColor: accent.withValues(alpha: 0.2),
      shadowColor: accent,
      shadowOpacity: 0.04,
      child: Material(
        type: MaterialType.transparency,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                CircleAvatar(
                  radius: 20,
                  backgroundColor: accent.withValues(alpha: 0.13),
                  foregroundColor: accent,
                  child: Icon(icon, size: 20),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        title,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w800,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        subtitle,
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                          height: 1.35,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            child,
          ],
        ),
      ),
    );
  }
}

class _SettingsFieldGroup extends StatelessWidget {
  const _SettingsFieldGroup({required this.label, required this.child});

  final String label;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          label,
          style: theme.textTheme.labelLarge?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
            fontWeight: FontWeight.w800,
          ),
        ),
        const SizedBox(height: 8),
        child,
      ],
    );
  }
}

class _SettingsChoice<T> {
  const _SettingsChoice({
    required this.value,
    required this.label,
    required this.icon,
    this.avatar,
  });

  final T value;
  final String label;
  final IconData icon;
  final Widget? avatar;
}

class _SettingsChoiceWrap<T> extends StatelessWidget {
  const _SettingsChoiceWrap({
    required this.options,
    required this.value,
    required this.onChanged,
    required this.accent,
  });

  final List<_SettingsChoice<T>> options;
  final T value;
  final ValueChanged<T> onChanged;
  final Color accent;

  @override
  Widget build(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        for (final option in options)
          FilterChip(
            selected: option.value == value,
            showCheckmark: false,
            avatar: option.avatar ?? Icon(option.icon, size: 18),
            label: Text(option.label),
            selectedColor: accent.withValues(alpha: 0.16),
            side: BorderSide(
              color: option.value == value
                  ? accent.withValues(alpha: 0.72)
                  : Theme.of(context).colorScheme.outlineVariant,
            ),
            onSelected: (_) => onChanged(option.value),
          ),
      ],
    );
  }
}

String _accentThemeKey(CipherVaultAccentTheme accentTheme) {
  return switch (accentTheme) {
    CipherVaultAccentTheme.aegis => 'cipher_vault.settings.accent.aegis',
    CipherVaultAccentTheme.graphite => 'cipher_vault.settings.accent.graphite',
    CipherVaultAccentTheme.forest => 'cipher_vault.settings.accent.forest',
    CipherVaultAccentTheme.ember => 'cipher_vault.settings.accent.ember',
    CipherVaultAccentTheme.violet => 'cipher_vault.settings.accent.violet',
    CipherVaultAccentTheme.rose => 'cipher_vault.settings.accent.rose',
  };
}

IconData _accentThemeIcon(CipherVaultAccentTheme accentTheme) {
  return switch (accentTheme) {
    CipherVaultAccentTheme.aegis => Icons.shield_rounded,
    CipherVaultAccentTheme.graphite => Icons.contrast_rounded,
    CipherVaultAccentTheme.forest => Icons.eco_rounded,
    CipherVaultAccentTheme.ember => Icons.local_fire_department_rounded,
    CipherVaultAccentTheme.violet => Icons.auto_awesome_rounded,
    CipherVaultAccentTheme.rose => Icons.blur_on_rounded,
  };
}

String _stegoLocatorStrengthKey(ToolboxSteganographyLocatorStrength strength) {
  return switch (strength) {
    ToolboxSteganographyLocatorStrength.standard =>
      'toolbox.crypto.strength.standard',
    ToolboxSteganographyLocatorStrength.strong =>
      'toolbox.crypto.strength.strong',
    ToolboxSteganographyLocatorStrength.extreme =>
      'toolbox.crypto.strength.extreme',
  };
}

String _passwordVaultStrengthKey(ToolboxPasswordVaultStrength strength) {
  return switch (strength) {
    ToolboxPasswordVaultStrength.standard => 'toolbox.crypto.strength.standard',
    ToolboxPasswordVaultStrength.enhanced => 'toolbox.crypto.strength.strong',
    ToolboxPasswordVaultStrength.extreme => 'toolbox.crypto.strength.extreme',
  };
}
