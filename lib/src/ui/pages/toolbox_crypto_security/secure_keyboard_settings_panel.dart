import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';
import 'secure_keyboard_rule_help_dialog.dart';

typedef SecureKeyboardRandomizationChanged = void Function(
  SecureKeyboardPageFamily family,
  SecureKeyboardRandomizationMode mode,
);

final class SecureKeyboardSettingsPanel extends StatelessWidget {
  const SecureKeyboardSettingsPanel({
    required this.policy,
    required this.i18n,
    required this.busy,
    required this.mobileHaptics,
    required this.privateAudioSupported,
    required this.onRandomizationChanged,
    required this.onSideChannelChanged,
    required this.onSideChannelEnabledChanged,
    required this.onPrivateAudioRouteCheckRequested,
    required this.onCalibrationRequested,
    super.key,
  });

  final SecureKeyboardPolicy policy;
  final AppI18n i18n;
  final bool busy;
  final bool mobileHaptics;
  final bool privateAudioSupported;
  final SecureKeyboardRandomizationChanged onRandomizationChanged;
  final ValueChanged<SecureKeyboardSideChannelConfig> onSideChannelChanged;
  final ValueChanged<bool> onSideChannelEnabledChanged;
  final VoidCallback onPrivateAudioRouteCheckRequested;
  final VoidCallback onCalibrationRequested;

  @override
  Widget build(BuildContext context) {
    final config = policy.sideChannel;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _RandomizationSettings(
          policy: policy,
          i18n: i18n,
          busy: busy,
          onChanged: onRandomizationChanged,
        ),
        const _SettingsSectionDivider(),
        _SideChannelSettings(
          config: config,
          i18n: i18n,
          busy: busy,
          mobileHaptics: mobileHaptics,
          privateAudioSupported: privateAudioSupported,
          onChanged: onSideChannelChanged,
          onEnabledChanged: onSideChannelEnabledChanged,
          onPrivateAudioRouteCheckRequested: onPrivateAudioRouteCheckRequested,
          onCalibrationRequested: onCalibrationRequested,
        ),
        const _SettingsSectionDivider(),
        _RuleSettings(
          config: config,
          i18n: i18n,
          busy: busy,
          onChanged: onSideChannelChanged,
        ),
        const _SettingsSectionDivider(),
        _SystemAuthSettings(
          config: config,
          i18n: i18n,
          busy: busy,
          onChanged: onSideChannelChanged,
        ),
        const SizedBox(height: 14),
        _SecurityNotice(i18n: i18n),
      ],
    );
  }
}

final class _RandomizationSettings extends StatelessWidget {
  const _RandomizationSettings({
    required this.policy,
    required this.i18n,
    required this.busy,
    required this.onChanged,
  });

  final SecureKeyboardPolicy policy;
  final AppI18n i18n;
  final bool busy;
  final SecureKeyboardRandomizationChanged onChanged;

  @override
  Widget build(BuildContext context) {
    return _SettingsSubsection(
      sectionId: 'randomization',
      initiallyExpanded: true,
      expandTooltip: i18n.t('cipher_vault.settings.secure_keyboard.expand'),
      collapseTooltip: i18n.t('cipher_vault.settings.secure_keyboard.collapse'),
      icon: Icons.shuffle_rounded,
      title: i18n.t(
        'cipher_vault.settings.secure_keyboard.randomization.title',
      ),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.randomization.subtitle',
      ),
      child: Column(
        children: <Widget>[
          for (final family in SecureKeyboardPageFamily.values) ...<Widget>[
            _row(family),
            if (family != SecureKeyboardPageFamily.values.last)
              const SizedBox(height: 12),
          ],
        ],
      ),
    );
  }

  Widget _row(SecureKeyboardPageFamily family) {
    final options = SecureKeyboardRandomizationMode.values
        .where(
          (mode) =>
              mode != SecureKeyboardRandomizationMode.off ||
              !policy.sideChannel.enabled ||
              !policy.sideChannel.layerScope.includes(family),
        )
        .toList(growable: false);
    return _ControlRow(
      title: i18n.t(_familyTitleKey(family)),
      subtitle: i18n.t('${_familyTitleKey(family)}.subtitle'),
      control: _SettingsDropdown<SecureKeyboardRandomizationMode>(
        key: ValueKey<String>('secure_keyboard_${family.name}_mode'),
        value: policy.modeFor(family),
        enabled: !busy,
        options: <DropdownMenuItem<SecureKeyboardRandomizationMode>>[
          for (final mode in options)
            DropdownMenuItem<SecureKeyboardRandomizationMode>(
              value: mode,
              child: Text(i18n.t(_randomizationModeKey(mode))),
            ),
        ],
        onChanged: (mode) => onChanged(family, mode),
      ),
    );
  }
}

final class _SideChannelSettings extends StatelessWidget {
  const _SideChannelSettings({
    required this.config,
    required this.i18n,
    required this.busy,
    required this.mobileHaptics,
    required this.privateAudioSupported,
    required this.onChanged,
    required this.onEnabledChanged,
    required this.onPrivateAudioRouteCheckRequested,
    required this.onCalibrationRequested,
  });

  final SecureKeyboardSideChannelConfig config;
  final AppI18n i18n;
  final bool busy;
  final bool mobileHaptics;
  final bool privateAudioSupported;
  final ValueChanged<SecureKeyboardSideChannelConfig> onChanged;
  final ValueChanged<bool> onEnabledChanged;
  final VoidCallback onPrivateAudioRouteCheckRequested;
  final VoidCallback onCalibrationRequested;

  @override
  Widget build(BuildContext context) {
    return _SettingsSubsection(
      sectionId: 'layered_signal',
      initiallyExpanded: true,
      expandTooltip: i18n.t('cipher_vault.settings.secure_keyboard.expand'),
      collapseTooltip: i18n.t('cipher_vault.settings.secure_keyboard.collapse'),
      icon:
          secureKeyboardUsesHaptics(
            config.signalMode,
            mobileHaptics: mobileHaptics,
          )
          ? Icons.vibration_rounded
          : Icons.headphones_rounded,
      title: i18n.t('cipher_vault.settings.secure_keyboard.side_channel.title'),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.side_channel.subtitle',
      ),
      trailing: Switch.adaptive(
        key: const ValueKey<String>('secure_keyboard_side_channel'),
        value: config.enabled,
        onChanged: busy ? null : onEnabledChanged,
      ),
      child: Column(
        children: <Widget>[
          _signalModeRow(),
          if (secureKeyboardRequiresPrivateAudioAcknowledgement(
            config.signalMode,
            mobileHaptics: mobileHaptics,
            privateAudioSupported: privateAudioSupported,
          )) ...<Widget>[
            const SizedBox(height: 10),
            _AcknowledgementRow(
              key: const ValueKey<String>('secure_keyboard_private_audio_ack'),
              value: config.privateAudioAcknowledged,
              enabled: !busy,
              onChanged: (value) =>
                  onChanged(config.copyWith(privateAudioAcknowledged: value)),
              title: i18n.t(
                'cipher_vault.settings.secure_keyboard.signal.private_audio_ack',
              ),
              subtitle: i18n.t(
                'cipher_vault.settings.secure_keyboard.signal.private_audio_ack.subtitle',
              ),
            ),
            if (_windowsRouteBindingRequired &&
                config.privateAudioAcknowledged) ...<Widget>[
              const SizedBox(height: 12),
              _privateAudioRouteBindingRow(),
            ],
          ],
          const SizedBox(height: 10),
          _layerCountRow(),
          const SizedBox(height: 12),
          _layerScopeRow(),
          const SizedBox(height: 12),
          _paletteRow(),
          if (secureKeyboardUsesHaptics(
            config.signalMode,
            mobileHaptics: mobileHaptics,
          )) ...<Widget>[const SizedBox(height: 12), _hapticStrengthRow()],
          const SizedBox(height: 12),
          _signalRepeatsRow(),
          const SizedBox(height: 12),
          _challengePolicyRow(),
          if (config.challengePolicy ==
              SecureKeyboardChallengePolicy.everyNCharacters) ...<Widget>[
            const SizedBox(height: 12),
            _SettingsStepper(
              stepperKey: 'secure_keyboard_interval_stepper',
              label: i18n.t(
                'cipher_vault.settings.secure_keyboard.interval.title',
              ),
              value: config.challengeIntervalCharacters,
              minimum: SecureKeyboardSideChannelConfig
                  .minimumChallengeIntervalCharacters,
              maximum: SecureKeyboardSideChannelConfig
                  .maximumChallengeIntervalCharacters,
              enabled: !busy,
              onChanged: (value) => onChanged(
                config.copyWith(challengeIntervalCharacters: value),
              ),
            ),
          ],
          const SizedBox(height: 14),
          _calibrationRow(context),
        ],
      ),
    );
  }

  bool get _windowsRouteBindingRequired =>
      !mobileHaptics &&
      privateAudioSupported &&
      secureKeyboardRequiresPrivateAudioAcknowledgement(
        config.signalMode,
        mobileHaptics: mobileHaptics,
        privateAudioSupported: privateAudioSupported,
      );

  Widget _privateAudioRouteBindingRow() {
    final bound = config.privateAudioRouteFingerprint != null;
    final statusKey = !bound
        ? 'cipher_vault.settings.secure_keyboard.audio_route.status.unbound'
        : config.privateAudioRouteManuallyConfirmed
        ? 'cipher_vault.settings.secure_keyboard.audio_route.status.confirmed'
        : 'cipher_vault.settings.secure_keyboard.audio_route.status.recognized';
    return _ControlRow(
      title: i18n.t('cipher_vault.settings.secure_keyboard.audio_route.title'),
      subtitle: i18n.t(statusKey),
      leading: Icon(
        bound ? Icons.link_rounded : Icons.link_off_rounded,
        size: 20,
      ),
      control: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: FilledButton.tonalIcon(
          key: const ValueKey<String>(
            'secure_keyboard_private_audio_route_check',
          ),
          onPressed: busy ? null : onPrivateAudioRouteCheckRequested,
          icon: const Icon(Icons.refresh_rounded),
          label: Text(
            i18n.t('cipher_vault.settings.secure_keyboard.audio_route.check'),
          ),
        ),
      ),
    );
  }

  Widget _signalModeRow() {
    final modes = <SecureKeyboardSignalMode>[
      SecureKeyboardSignalMode.automatic,
      if (mobileHaptics || config.signalMode == SecureKeyboardSignalMode.haptic)
        SecureKeyboardSignalMode.haptic,
      if (privateAudioSupported ||
          config.signalMode == SecureKeyboardSignalMode.privateAudio)
        SecureKeyboardSignalMode.privateAudio,
    ];
    return _ControlRow(
      title: i18n.t('cipher_vault.settings.secure_keyboard.signal.mode.title'),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.signal.mode.subtitle',
      ),
      control: _SettingsDropdown<SecureKeyboardSignalMode>(
        key: const ValueKey<String>('secure_keyboard_signal_mode'),
        value: config.signalMode,
        enabled: !busy,
        options: <DropdownMenuItem<SecureKeyboardSignalMode>>[
          for (final mode in modes)
            DropdownMenuItem<SecureKeyboardSignalMode>(
              value: mode,
              child: Text(i18n.t(_signalModeKey(mode))),
            ),
        ],
        onChanged: (mode) => onChanged(config.copyWith(signalMode: mode)),
      ),
    );
  }

  Widget _layerCountRow() {
    return _ControlRow(
      title: i18n.t('cipher_vault.settings.secure_keyboard.layer_count.title'),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.layer_count.subtitle',
      ),
      control: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: SegmentedButton<int>(
          key: const ValueKey<String>('secure_keyboard_layer_count'),
          showSelectedIcon: false,
          expandedInsets: EdgeInsets.zero,
          segments: const <ButtonSegment<int>>[
            ButtonSegment<int>(value: 2, label: Text('2')),
            ButtonSegment<int>(value: 3, label: Text('3')),
            ButtonSegment<int>(value: 4, label: Text('4')),
          ],
          selected: <int>{config.layerCount},
          onSelectionChanged: busy
              ? null
              : (selection) =>
                    onChanged(config.copyWith(layerCount: selection.single)),
        ),
      ),
    );
  }

  Widget _paletteRow() {
    return _ControlRow(
      title: i18n.t('cipher_vault.settings.secure_keyboard.palette.title'),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.palette.subtitle',
      ),
      control: _SettingsDropdown<int>(
        key: const ValueKey<String>('secure_keyboard_palette'),
        value: config.paletteId,
        enabled: !busy,
        options: <DropdownMenuItem<int>>[
          for (
            var paletteId = 0;
            paletteId < secureKeyboardPalettePresets.length;
            paletteId += 1
          )
            DropdownMenuItem<int>(
              value: paletteId,
              child: Row(
                children: <Widget>[
                  _PalettePreview(
                    colors: secureKeyboardPalettePresets[paletteId],
                  ),
                  const SizedBox(width: 8),
                  Flexible(
                    child: Text(
                      i18n.t(_paletteNameKey(paletteId)),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ),
        ],
        onChanged: (paletteId) =>
            onChanged(config.copyWith(paletteId: paletteId)),
      ),
    );
  }

  Widget _layerScopeRow() {
    final scope = config.layerScope;
    return _ControlRow(
      title: i18n.t('cipher_vault.settings.secure_keyboard.layer_scope.title'),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.layer_scope.subtitle',
      ),
      control: Column(
        key: const ValueKey<String>('secure_keyboard_layer_scope_control'),
        children: <Widget>[
          for (final family in SecureKeyboardPageFamily.values)
            CheckboxListTile(
              key: ValueKey<String>(
                'secure_keyboard_layer_scope_${family.name}',
              ),
              dense: true,
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.trailing,
              title: Text(i18n.t(_familyTitleKey(family))),
              value: scope.includes(family),
              onChanged: busy || scope.includes(family) && scope.isSingleFamily
                  ? null
                  : (included) => onChanged(
                      config.copyWith(
                        layerScope: scope.withFamily(family, included == true),
                      ),
                    ),
            ),
        ],
      ),
    );
  }

  Widget _hapticStrengthRow() {
    return _ControlRow(
      title: i18n.t(
        'cipher_vault.settings.secure_keyboard.signal.strength.title',
      ),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.signal.strength.subtitle',
      ),
      control: _SettingsDropdown<SecureKeyboardHapticStrength>(
        key: const ValueKey<String>('secure_keyboard_haptic_strength'),
        value: config.hapticStrength,
        enabled: !busy,
        options: <DropdownMenuItem<SecureKeyboardHapticStrength>>[
          for (final strength in SecureKeyboardHapticStrength.values)
            DropdownMenuItem<SecureKeyboardHapticStrength>(
              value: strength,
              child: Text(i18n.t(_hapticStrengthKey(strength))),
            ),
        ],
        onChanged: (strength) =>
            onChanged(config.copyWith(hapticStrength: strength)),
      ),
    );
  }

  Widget _signalRepeatsRow() {
    return _SettingsStepper(
      stepperKey: 'secure_keyboard_signal_repeats',
      label: i18n.t(
        'cipher_vault.settings.secure_keyboard.signal.repeats.title',
      ),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.signal.repeats.subtitle',
      ),
      value: config.signalRepeats,
      minimum: SecureKeyboardSideChannelConfig.minimumSignalRepeats,
      maximum: SecureKeyboardSideChannelConfig.maximumSignalRepeats,
      enabled: !busy,
      onChanged: (value) => onChanged(config.copyWith(signalRepeats: value)),
    );
  }

  Widget _challengePolicyRow() {
    return _ControlRow(
      title: i18n.t(
        'cipher_vault.settings.secure_keyboard.challenge_policy.title',
      ),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.challenge_policy.subtitle',
      ),
      control: _SettingsDropdown<SecureKeyboardChallengePolicy>(
        key: const ValueKey<String>('secure_keyboard_challenge_policy'),
        value: config.challengePolicy,
        enabled: !busy,
        options: <DropdownMenuItem<SecureKeyboardChallengePolicy>>[
          for (final policy in SecureKeyboardChallengePolicy.values)
            DropdownMenuItem<SecureKeyboardChallengePolicy>(
              value: policy,
              child: Text(i18n.t(_challengePolicyKey(policy))),
            ),
        ],
        onChanged: (policy) =>
            onChanged(config.copyWith(challengePolicy: policy)),
      ),
    );
  }

  Widget _calibrationRow(BuildContext context) {
    final calibrated = config.calibrationPassed;
    return _ControlRow(
      title: i18n.t('cipher_vault.settings.secure_keyboard.calibration.title'),
      subtitle: i18n.t(
        calibrated
            ? 'cipher_vault.settings.secure_keyboard.calibration.passed'
            : 'cipher_vault.settings.secure_keyboard.calibration.required',
        params: <String, Object?>{
          'rounds': secureKeyboardCalibrationRounds(config.layerCount),
        },
      ),
      leading: Icon(
        calibrated ? Icons.verified_rounded : Icons.warning_amber_rounded,
        color: calibrated
            ? Theme.of(context).colorScheme.primary
            : Theme.of(context).colorScheme.error,
      ),
      control: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: FilledButton.tonalIcon(
          key: const ValueKey<String>('secure_keyboard_practice'),
          onPressed: busy ? null : onCalibrationRequested,
          icon: const Icon(Icons.hearing_rounded),
          label: Text(i18n.t('cipher_vault.settings.secure_keyboard.practice')),
        ),
      ),
    );
  }
}

final class _RuleSettings extends StatelessWidget {
  const _RuleSettings({
    required this.config,
    required this.i18n,
    required this.busy,
    required this.onChanged,
  });

  final SecureKeyboardSideChannelConfig config;
  final AppI18n i18n;
  final bool busy;
  final ValueChanged<SecureKeyboardSideChannelConfig> onChanged;

  @override
  Widget build(BuildContext context) {
    final templates = SecureKeyboardRuleTemplate.values
        .where(
          (template) =>
              template != SecureKeyboardRuleTemplate.oddEven ||
              config.layerCount == 2,
        )
        .toList(growable: false);
    return _SettingsSubsection(
      sectionId: 'personal_rule',
      initiallyExpanded: false,
      expandTooltip: i18n.t('cipher_vault.settings.secure_keyboard.expand'),
      collapseTooltip: i18n.t('cipher_vault.settings.secure_keyboard.collapse'),
      icon: Icons.rule_rounded,
      title: i18n.t('cipher_vault.settings.secure_keyboard.rule.title'),
      subtitle: i18n.t('cipher_vault.settings.secure_keyboard.rule.subtitle'),
      trailing: IconButton(
        key: const ValueKey<String>('secure_keyboard_rule_help'),
        tooltip: i18n.t(
          'cipher_vault.settings.secure_keyboard.rule.help.tooltip',
        ),
        onPressed: () => showSecureKeyboardRuleHelp(context, i18n),
        icon: const Icon(Icons.help_outline_rounded),
      ),
      child: Column(
        children: <Widget>[
          _ControlRow(
            title: i18n.t(
              'cipher_vault.settings.secure_keyboard.rule.template.title',
            ),
            control: _SettingsDropdown<SecureKeyboardRuleTemplate>(
              key: const ValueKey<String>('secure_keyboard_rule_template'),
              value: config.ruleTemplate,
              enabled: !busy,
              options: <DropdownMenuItem<SecureKeyboardRuleTemplate>>[
                for (final template in templates)
                  DropdownMenuItem<SecureKeyboardRuleTemplate>(
                    value: template,
                    child: Text(i18n.t(_ruleTemplateKey(template))),
                  ),
              ],
              onChanged: (template) =>
                  onChanged(config.copyWith(ruleTemplate: template)),
            ),
          ),
          if (config.ruleTemplate ==
                  SecureKeyboardRuleTemplate.countPlusOffset ||
              config.ruleTemplate ==
                  SecureKeyboardRuleTemplate.offsetMinusCount) ...<Widget>[
            const SizedBox(height: 12),
            _SettingsStepper(
              stepperKey: 'secure_keyboard_offset_stepper',
              label: i18n.t(
                'cipher_vault.settings.secure_keyboard.offset.title',
              ),
              value: config.ruleOffset,
              minimum: SecureKeyboardSideChannelConfig.minimumRuleOffset,
              maximum: SecureKeyboardSideChannelConfig.maximumRuleOffset,
              enabled: !busy,
              onChanged: (value) =>
                  onChanged(config.copyWith(ruleOffset: value)),
            ),
          ],
        ],
      ),
    );
  }
}

final class _SystemAuthSettings extends StatelessWidget {
  const _SystemAuthSettings({
    required this.config,
    required this.i18n,
    required this.busy,
    required this.onChanged,
  });

  final SecureKeyboardSideChannelConfig config;
  final AppI18n i18n;
  final bool busy;
  final ValueChanged<SecureKeyboardSideChannelConfig> onChanged;

  @override
  Widget build(BuildContext context) {
    return _SettingsSubsection(
      sectionId: 'system_auth',
      initiallyExpanded: false,
      expandTooltip: i18n.t('cipher_vault.settings.secure_keyboard.expand'),
      collapseTooltip: i18n.t('cipher_vault.settings.secure_keyboard.collapse'),
      icon: Icons.fingerprint_rounded,
      title: i18n.t(
        'cipher_vault.settings.secure_keyboard.biometric_gate.title',
      ),
      subtitle: i18n.t(
        'cipher_vault.settings.secure_keyboard.biometric_gate.subtitle',
      ),
      trailing: Switch.adaptive(
        key: const ValueKey<String>('secure_keyboard_biometric_gate'),
        value: config.systemAuthGate,
        onChanged: busy
            ? null
            : (enabled) => onChanged(config.copyWith(systemAuthGate: enabled)),
      ),
    );
  }
}

final class _SecurityNotice extends StatelessWidget {
  const _SecurityNotice({required this.i18n});

  final AppI18n i18n;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(Icons.shield_outlined, size: 18, color: scheme.onSurfaceVariant),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            i18n.t('cipher_vault.settings.secure_keyboard.notice'),
            style: Theme.of(context).textTheme.bodySmall
                ?.copyWith(color: scheme.onSurfaceVariant, height: 1.35),
          ),
        ),
      ],
    );
  }
}

final class _SettingsSubsection extends StatefulWidget {
  const _SettingsSubsection({
    required this.sectionId,
    required this.initiallyExpanded,
    required this.expandTooltip,
    required this.collapseTooltip,
    required this.icon,
    required this.title,
    required this.subtitle,
    this.child,
    this.trailing,
  });

  final String sectionId;
  final bool initiallyExpanded;
  final String expandTooltip;
  final String collapseTooltip;
  final IconData icon;
  final String title;
  final String subtitle;
  final Widget? child;
  final Widget? trailing;

  @override
  State<_SettingsSubsection> createState() => _SettingsSubsectionState();
}

final class _SettingsSubsectionState extends State<_SettingsSubsection> {
  late bool _expanded = widget.initiallyExpanded;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final heading = _heading(theme);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Icon(widget.icon, size: 20, color: theme.colorScheme.primary),
            const SizedBox(width: 10),
            Expanded(
              child: widget.child == null
                  ? heading
                  : InkWell(
                      key: ValueKey<String>(
                        'secure_keyboard_${widget.sectionId}_header',
                      ),
                      onTap: _toggle,
                      child: heading,
                    ),
            ),
            if (widget.trailing != null) ...<Widget>[
              const SizedBox(width: 10),
              widget.trailing!,
            ],
            if (widget.child != null)
              IconButton(
                key: ValueKey<String>(
                  'secure_keyboard_${widget.sectionId}_expand',
                ),
                tooltip: _expanded
                    ? widget.collapseTooltip
                    : widget.expandTooltip,
                onPressed: _toggle,
                icon: Icon(
                  _expanded
                      ? Icons.expand_less_rounded
                      : Icons.expand_more_rounded,
                ),
              ),
          ],
        ),
        if (widget.child != null && _expanded)
          Padding(padding: const EdgeInsets.only(top: 12), child: widget.child),
      ],
    );
  }

  Widget _heading(ThemeData theme) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          widget.title,
          style: theme.textTheme.titleSmall?.copyWith(
            fontWeight: FontWeight.w800,
          ),
        ),
        const SizedBox(height: 3),
        Text(
          widget.subtitle,
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
            height: 1.3,
          ),
        ),
      ],
    );
  }

  void _toggle() => setState(() => _expanded = !_expanded);
}

final class _SettingsSectionDivider extends StatelessWidget {
  const _SettingsSectionDivider();

  @override
  Widget build(BuildContext context) {
    return const Padding(
      padding: EdgeInsets.symmetric(vertical: 20),
      child: Divider(height: 1),
    );
  }
}

final class _AcknowledgementRow extends StatelessWidget {
  const _AcknowledgementRow({
    required this.title,
    required this.subtitle,
    required this.value,
    required this.enabled,
    required this.onChanged,
    super.key,
  });

  final String title;
  final String subtitle;
  final bool value;
  final bool enabled;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return CheckboxListTile(
      value: value,
      onChanged: enabled ? (next) => onChanged(next == true) : null,
      controlAffinity: ListTileControlAffinity.trailing,
      contentPadding: EdgeInsets.zero,
      title: Text(
        title,
        style: theme.textTheme.bodyMedium?.copyWith(
          fontWeight: FontWeight.w700,
        ),
      ),
      subtitle: Text(
        subtitle,
        style: theme.textTheme.bodySmall?.copyWith(
          color: theme.colorScheme.onSurfaceVariant,
          height: 1.25,
        ),
      ),
    );
  }
}

final class _ControlRow extends StatelessWidget {
  const _ControlRow({
    required this.title,
    required this.control,
    this.subtitle,
    this.leading,
  });

  final String title;
  final String? subtitle;
  final Widget? leading;
  final Widget control;

  @override
  Widget build(BuildContext context) {
    final label = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (leading != null) ...<Widget>[leading!, const SizedBox(width: 8)],
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                title,
                style: Theme.of(context).textTheme.bodyMedium
                    ?.copyWith(fontWeight: FontWeight.w700),
              ),
              if (subtitle != null) ...<Widget>[
                const SizedBox(height: 2),
                Text(
                  subtitle!,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                    height: 1.25,
                  ),
                ),
              ],
            ],
          ),
        ),
      ],
    );
    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 540) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              label,
              const SizedBox(height: 8),
              SizedBox(width: double.infinity, child: control),
            ],
          );
        }
        return Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: <Widget>[
            Expanded(child: label),
            const SizedBox(width: 18),
            SizedBox(width: 280, child: control),
          ],
        );
      },
    );
  }
}

final class _SettingsDropdown<T> extends StatelessWidget {
  const _SettingsDropdown({
    required this.value,
    required this.options,
    required this.onChanged,
    required this.enabled,
    super.key,
  });

  final T value;
  final List<DropdownMenuItem<T>> options;
  final ValueChanged<T> onChanged;
  final bool enabled;

  @override
  Widget build(BuildContext context) {
    return ConstrainedBox(
      constraints: const BoxConstraints(minHeight: 48),
      child: InputDecorator(
        decoration: const InputDecoration(
          isDense: true,
          border: OutlineInputBorder(),
          contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 4),
        ),
        child: DropdownButtonHideUnderline(
          child: DropdownButton<T>(
            value: value,
            isExpanded: true,
            items: options,
            onChanged: enabled
                ? (next) {
                    if (next != null && next != value) {
                      onChanged(next);
                    }
                  }
                : null,
          ),
        ),
      ),
    );
  }
}

final class _SettingsStepper extends StatelessWidget {
  const _SettingsStepper({
    required this.stepperKey,
    required this.label,
    this.subtitle,
    required this.value,
    required this.minimum,
    required this.maximum,
    required this.enabled,
    required this.onChanged,
  });

  final String stepperKey;
  final String label;
  final String? subtitle;
  final int value;
  final int minimum;
  final int maximum;
  final bool enabled;
  final ValueChanged<int> onChanged;

  @override
  Widget build(BuildContext context) {
    return _ControlRow(
      title: label,
      subtitle: subtitle,
      control: Row(
        key: ValueKey<String>('${stepperKey}_control'),
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: <Widget>[
          IconButton(
            key: ValueKey<String>('${stepperKey}_minus'),
            tooltip: '$label -',
            onPressed: enabled && value > minimum
                ? () => onChanged(value - 1)
                : null,
            icon: const Icon(Icons.remove_circle_outline_rounded),
          ),
          ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 42),
            child: Text(
              '$value',
              key: ValueKey<String>('${stepperKey}_value'),
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.bodyMedium
                  ?.copyWith(fontWeight: FontWeight.w800),
            ),
          ),
          IconButton(
            key: ValueKey<String>('${stepperKey}_plus'),
            tooltip: '$label +',
            onPressed: enabled && value < maximum
                ? () => onChanged(value + 1)
                : null,
            icon: const Icon(Icons.add_circle_outline_rounded),
          ),
        ],
      ),
    );
  }
}

final class _PalettePreview extends StatelessWidget {
  const _PalettePreview({required this.colors});

  final List<int> colors;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        for (var index = 0; index < colors.length && index < 4; index += 1)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 1),
            child: Container(
              width: 8,
              height: 8,
              decoration: BoxDecoration(
                color: Color(colors[index]),
                shape: BoxShape.circle,
              ),
            ),
          ),
      ],
    );
  }
}

bool secureKeyboardUsesHaptics(
  SecureKeyboardSignalMode mode, {
  required bool mobileHaptics,
}) {
  return mode == SecureKeyboardSignalMode.haptic ||
      mode == SecureKeyboardSignalMode.automatic && mobileHaptics;
}

bool secureKeyboardRequiresPrivateAudioAcknowledgement(
  SecureKeyboardSignalMode mode, {
  required bool mobileHaptics,
  required bool privateAudioSupported,
}) {
  return mode == SecureKeyboardSignalMode.privateAudio ||
      mode == SecureKeyboardSignalMode.automatic &&
          !mobileHaptics &&
          privateAudioSupported;
}

String _familyTitleKey(SecureKeyboardPageFamily family) {
  return switch (family) {
    SecureKeyboardPageFamily.digits =>
      'cipher_vault.settings.secure_keyboard.family.digits',
    SecureKeyboardPageFamily.letters =>
      'cipher_vault.settings.secure_keyboard.family.letters',
    SecureKeyboardPageFamily.symbols =>
      'cipher_vault.settings.secure_keyboard.family.symbols',
  };
}

String _randomizationModeKey(SecureKeyboardRandomizationMode mode) {
  return switch (mode) {
    SecureKeyboardRandomizationMode.off =>
      'cipher_vault.settings.secure_keyboard.randomization.off',
    SecureKeyboardRandomizationMode.perSession =>
      'cipher_vault.settings.secure_keyboard.randomization.per_session',
    SecureKeyboardRandomizationMode.perCharacter =>
      'cipher_vault.settings.secure_keyboard.randomization.per_character',
  };
}

String _signalModeKey(SecureKeyboardSignalMode mode) {
  return switch (mode) {
    SecureKeyboardSignalMode.automatic =>
      'cipher_vault.settings.secure_keyboard.signal.mode.automatic',
    SecureKeyboardSignalMode.haptic =>
      'cipher_vault.settings.secure_keyboard.signal.mode.haptic',
    SecureKeyboardSignalMode.privateAudio =>
      'cipher_vault.settings.secure_keyboard.signal.mode.private_audio',
  };
}

String _hapticStrengthKey(SecureKeyboardHapticStrength strength) {
  return switch (strength) {
    SecureKeyboardHapticStrength.gentle =>
      'cipher_vault.settings.secure_keyboard.signal.strength.gentle',
    SecureKeyboardHapticStrength.balanced =>
      'cipher_vault.settings.secure_keyboard.signal.strength.balanced',
    SecureKeyboardHapticStrength.strong =>
      'cipher_vault.settings.secure_keyboard.signal.strength.strong',
  };
}

String _challengePolicyKey(SecureKeyboardChallengePolicy policy) {
  return switch (policy) {
    SecureKeyboardChallengePolicy.sessionStart =>
      'cipher_vault.settings.secure_keyboard.challenge_policy.session_start',
    SecureKeyboardChallengePolicy.pageSwitch =>
      'cipher_vault.settings.secure_keyboard.challenge_policy.page_switch',
    SecureKeyboardChallengePolicy.everyNCharacters =>
      'cipher_vault.settings.secure_keyboard.challenge_policy.every_n',
    SecureKeyboardChallengePolicy.manualOnly =>
      'cipher_vault.settings.secure_keyboard.challenge_policy.manual',
  };
}

String _ruleTemplateKey(SecureKeyboardRuleTemplate template) {
  return switch (template) {
    SecureKeyboardRuleTemplate.directCount =>
      'cipher_vault.settings.secure_keyboard.rule.direct_count',
    SecureKeyboardRuleTemplate.countPlusOffset =>
      'cipher_vault.settings.secure_keyboard.rule.count_plus_offset',
    SecureKeyboardRuleTemplate.offsetMinusCount =>
      'cipher_vault.settings.secure_keyboard.rule.offset_minus_count',
    SecureKeyboardRuleTemplate.oddEven =>
      'cipher_vault.settings.secure_keyboard.rule.odd_even',
  };
}

String _paletteNameKey(int paletteId) {
  return switch (paletteId) {
    0 => 'cipher_vault.settings.secure_keyboard.palette.classic',
    1 => 'cipher_vault.settings.secure_keyboard.palette.colorblind',
    _ => 'cipher_vault.settings.secure_keyboard.palette.soft_dark',
  };
}
