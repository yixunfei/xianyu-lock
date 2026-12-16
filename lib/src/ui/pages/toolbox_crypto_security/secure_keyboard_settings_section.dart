import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../../app/cipher_vault_settings_controller.dart';
import '../../../i18n/app_i18n.dart';
import '../../../services/crypto_native/crypto_native_random.dart';
import '../../../services/secure_input/secure_keyboard_challenge.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';
import '../../../services/secure_input/secure_keyboard_private_audio_route.dart';
import '../../../services/secure_input/secure_keyboard_signal.dart';
import '../../shared/secure_input/flutter_secure_input_dialog.dart'
    show verifySecureInputSetting;
import '../../shared/secure_input/secure_input_rehearsal_dialog.dart';
import 'secure_keyboard_audio_route_confirmation_dialog.dart';
import 'secure_keyboard_calibration_reuse_dialog.dart';
import 'secure_keyboard_settings_panel.dart';

typedef SecureKeyboardCalibrationRunner = Future<bool> Function(
  SecureKeyboardSideChannelConfig config,
);

typedef SecureKeyboardPrivateAudioRouteInspector =
    Future<SecureKeyboardPrivateAudioRouteEvidence> Function();

typedef SecureKeyboardCapabilityProbe = Future<bool> Function(
  SecureKeyboardSideChannelConfig config,
);

final class SecureKeyboardSettingsSection extends StatefulWidget {
  const SecureKeyboardSettingsSection({
    required this.controller,
    required this.i18n,
    this.calibrationRunner,
    this.capabilityProbe,
    this.privateAudioRouteInspector,
    super.key,
  });

  final CipherVaultSettingsController controller;
  final AppI18n i18n;
  final SecureKeyboardCalibrationRunner? calibrationRunner;
  final SecureKeyboardCapabilityProbe? capabilityProbe;
  final SecureKeyboardPrivateAudioRouteInspector? privateAudioRouteInspector;

  @override
  State<SecureKeyboardSettingsSection> createState() =>
      _SecureKeyboardSettingsSectionState();
}

final class _SecureKeyboardSettingsSectionState
    extends State<SecureKeyboardSettingsSection> {
  bool _busy = false;
  bool _expanded = true;

  bool get _mobileHaptics =>
      defaultTargetPlatform == TargetPlatform.android ||
      defaultTargetPlatform == TargetPlatform.iOS;

  bool get _privateAudioSupported =>
      _mobileHaptics || defaultTargetPlatform == TargetPlatform.windows;

  @override
  Widget build(BuildContext context) {
    final policy = widget.controller.secureKeyboardPolicy;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const SizedBox(height: 16),
        const Divider(height: 1),
        const SizedBox(height: 16),
        _sectionHeader(context),
        if (_expanded)
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const SizedBox(height: 18),
              _settingsPanel(policy),
              if (_busy) ...<Widget>[
                const SizedBox(height: 12),
                const LinearProgressIndicator(
                  key: ValueKey<String>('secure_keyboard_settings_busy'),
                ),
              ],
            ],
          ),
      ],
    );
  }

  Widget _sectionHeader(BuildContext context) {
    final theme = Theme.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Expanded(
          child: InkWell(
            key: const ValueKey<String>('secure_keyboard_settings_header'),
            onTap: () => setState(() => _expanded = !_expanded),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  widget.i18n.t('cipher_vault.settings.secure_keyboard.title'),
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  widget.i18n.t(
                    'cipher_vault.settings.secure_keyboard.subtitle',
                  ),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                    height: 1.35,
                  ),
                ),
              ],
            ),
          ),
        ),
        IconButton(
          key: const ValueKey<String>('secure_keyboard_settings_expand'),
          tooltip: widget.i18n.t(
            _expanded
                ? 'cipher_vault.settings.secure_keyboard.collapse'
                : 'cipher_vault.settings.secure_keyboard.expand',
          ),
          onPressed: () => setState(() => _expanded = !_expanded),
          icon: Icon(
            _expanded ? Icons.expand_less_rounded : Icons.expand_more_rounded,
          ),
        ),
      ],
    );
  }

  Widget _settingsPanel(SecureKeyboardPolicy policy) {
    return SecureKeyboardSettingsPanel(
      policy: policy,
      i18n: widget.i18n,
      busy: _busy,
      mobileHaptics: _mobileHaptics,
      privateAudioSupported: _privateAudioSupported,
      onRandomizationChanged: (family, mode) => unawaited(
        _runSettingUpdate(() async {
          final saved = await widget.controller.setSecureKeyboardRandomization(
            family,
            mode,
          );
          if (!saved) {
            throw StateError('secure keyboard settings were not persisted');
          }
        }),
      ),
      onSideChannelChanged: (next) => unawaited(_updateSideChannel(next)),
      onSideChannelEnabledChanged: (enabled) =>
          unawaited(_setSideChannelEnabled(policy.sideChannel, enabled)),
      onPrivateAudioRouteCheckRequested: () => unawaited(
        _updateSideChannel(policy.sideChannel, forceAudioRouteInspection: true),
      ),
      onCalibrationRequested: () => unawaited(
        _runCalibration(
          policy.sideChannel,
          enableAfterSuccess: policy.sideChannel.enabled,
        ),
      ),
    );
  }

  Future<void> _setSideChannelEnabled(
    SecureKeyboardSideChannelConfig config,
    bool enabled,
  ) async {
    if (!enabled) {
      await _updateSideChannel(config.copyWith(enabled: false));
      return;
    }
    if (secureKeyboardRequiresPrivateAudioAcknowledgement(
          config.signalMode,
          mobileHaptics: _mobileHaptics,
          privateAudioSupported: _privateAudioSupported,
        ) &&
        !config.privateAudioAcknowledged) {
      _showMessage(
        'cipher_vault.settings.secure_keyboard.signal.private_audio_required',
      );
      return;
    }
    if (!config.calibrationPassed) {
      await _runCalibration(config, enableAfterSuccess: true);
      return;
    }
    final choice = await showSecureKeyboardCalibrationReuseDialog(
      context,
      i18n: widget.i18n,
    );
    if (!mounted || choice == SecureKeyboardCalibrationReuseChoice.cancel) {
      return;
    }
    if (choice == SecureKeyboardCalibrationReuseChoice.recalibrate) {
      await _runCalibration(config, enableAfterSuccess: true);
      return;
    }
    await _enableUsingPreviousCalibration(config);
  }

  Future<void> _enableUsingPreviousCalibration(
    SecureKeyboardSideChannelConfig config,
  ) async {
    if (_busy) {
      return;
    }
    setState(() => _busy = true);
    SecureKeyboardSideChannelConfig? recalibrate;
    var saved = false;
    var probeFailed = false;
    var cancelled = false;
    try {
      final prepared = await _prepareWindowsPrivateAudioRoute(config);
      if (prepared == null) {
        cancelled = true;
      } else {
        if (!config.hasSameCalibrationProfile(prepared)) {
          recalibrate = prepared;
        } else if (!await _probeSignalCapability(prepared)) {
          probeFailed = true;
        } else {
          saved = await widget.controller.setSecureKeyboardSideChannelConfig(
            prepared.copyWith(enabled: true),
          );
        }
      }
    } on Object {
      probeFailed = true;
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
    if (!mounted) {
      return;
    }
    if (recalibrate != null) {
      await _runCalibration(recalibrate, enableAfterSuccess: true);
    } else if (probeFailed) {
      _showMessage(
        'cipher_vault.settings.secure_keyboard.calibration.reuse.probe_failed',
      );
    } else if (!saved && !cancelled) {
      _showMessage('cipher_vault.settings.secure_keyboard.save_failed');
    }
  }

  Future<bool> _probeSignalCapability(
    SecureKeyboardSideChannelConfig config,
  ) async {
    final injected = widget.capabilityProbe;
    if (injected != null) {
      return injected(config);
    }
    final emitter = createSecureKeyboardSignalEmitter();
    try {
      return (await emitter.probe(config)).available;
    } finally {
      await emitter.dispose();
    }
  }

  Future<void> _runCalibration(
    SecureKeyboardSideChannelConfig config, {
    required bool enableAfterSuccess,
  }) async {
    if (_busy) {
      return;
    }
    if (secureKeyboardRequiresPrivateAudioAcknowledgement(
          config.signalMode,
          mobileHaptics: _mobileHaptics,
          privateAudioSupported: _privateAudioSupported,
        ) &&
        !config.privateAudioAcknowledged) {
      _showMessage(
        'cipher_vault.settings.secure_keyboard.signal.private_audio_required',
      );
      return;
    }
    setState(() => _busy = true);
    var messageKey = 'cipher_vault.settings.secure_keyboard.calibration.failed';
    try {
      final routePrepared = await _prepareWindowsPrivateAudioRoute(config);
      if (routePrepared == null) {
        return;
      }
      final staged = routePrepared.copyWith(
        enabled: false,
        calibrationPassed: false,
      );
      final stagedSaved = await widget.controller
          .setSecureKeyboardSideChannelConfig(staged);
      if (!stagedSaved) {
        messageKey = 'cipher_vault.settings.secure_keyboard.save_failed';
      } else if (mounted) {
        final prepared = widget.controller.secureKeyboardPolicy.sideChannel;
        final passed = await _performCalibration(prepared);
        if (passed) {
          final saved = await widget.controller
              .setSecureKeyboardSideChannelConfig(
                prepared.copyWith(
                  enabled: enableAfterSuccess,
                  calibrationPassed: true,
                ),
              );
          messageKey = saved
              ? enableAfterSuccess
                    ? 'cipher_vault.settings.secure_keyboard.calibration.enabled'
                    : 'cipher_vault.settings.secure_keyboard.calibration.saved'
              : 'cipher_vault.settings.secure_keyboard.save_failed';
        }
      }
    } on Object {
      messageKey = 'cipher_vault.settings.secure_keyboard.calibration.failed';
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
    if (mounted) {
      _showMessage(messageKey);
    }
  }

  Future<bool> _performCalibration(
    SecureKeyboardSideChannelConfig config,
  ) async {
    final injectedRunner = widget.calibrationRunner;
    if (injectedRunner != null) {
      return injectedRunner(config);
    }
    final emitter = createSecureKeyboardSignalEmitter();
    final random = CryptoNativeRandom(bufferBytes: 4);
    try {
      return await showSecureInputRehearsal(
        context,
        config: config,
        generator: SecureKeyboardChallengeGenerator(random: random),
        emitter: emitter,
      );
    } on Object {
      return false;
    } finally {
      random.dispose();
      try {
        await emitter.dispose();
      } on Object {
        // Playback teardown is best effort after the mode is already disabled.
      }
    }
  }

  Future<void> _updateSideChannel(
    SecureKeyboardSideChannelConfig next, {
    bool forceAudioRouteInspection = false,
  }) async {
    if (_busy) {
      return;
    }
    setState(() => _busy = true);
    var saved = false;
    try {
      final current = widget.controller.secureKeyboardPolicy.sideChannel;
      var prepared = _clearUnusedAudioRouteBinding(next);
      final shouldInspect =
          forceAudioRouteInspection ||
          _shouldInspectAudioRoute(current, prepared);
      if (shouldInspect) {
        final routePrepared = await _prepareWindowsPrivateAudioRoute(prepared);
        if (routePrepared == null) {
          return;
        }
        prepared = routePrepared;
      }
      saved = await widget.controller.setSecureKeyboardSideChannelConfig(
        prepared,
        verify: () async =>
            mounted &&
            await verifySecureInputSetting(
              context,
              widget.i18n.t(
                'cipher_vault.settings.secure_keyboard.verify_change',
              ),
            ),
      );
    } on Object {
      saved = false;
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
    if (!saved && mounted) {
      _showMessage('cipher_vault.settings.secure_keyboard.save_failed');
    }
  }

  bool _shouldInspectAudioRoute(
    SecureKeyboardSideChannelConfig current,
    SecureKeyboardSideChannelConfig next,
  ) {
    return _requiresWindowsAudioRouteBinding(next) &&
        next.privateAudioAcknowledged &&
        (!current.privateAudioAcknowledged ||
            !_requiresWindowsAudioRouteBinding(current) ||
            current.signalMode != next.signalMode);
  }

  SecureKeyboardSideChannelConfig _clearUnusedAudioRouteBinding(
    SecureKeyboardSideChannelConfig config,
  ) {
    if (!config.privateAudioAcknowledged ||
        config.signalMode == SecureKeyboardSignalMode.haptic) {
      return config.copyWith(clearPrivateAudioRouteBinding: true);
    }
    return config;
  }

  bool _requiresWindowsAudioRouteBinding(
    SecureKeyboardSideChannelConfig config,
  ) {
    return defaultTargetPlatform == TargetPlatform.windows &&
        secureKeyboardRequiresPrivateAudioAcknowledgement(
          config.signalMode,
          mobileHaptics: _mobileHaptics,
          privateAudioSupported: _privateAudioSupported,
        );
  }

  Future<SecureKeyboardSideChannelConfig?> _prepareWindowsPrivateAudioRoute(
    SecureKeyboardSideChannelConfig config,
  ) async {
    if (!_requiresWindowsAudioRouteBinding(config)) {
      return config;
    }
    if (!config.privateAudioAcknowledged) {
      _showMessage(
        'cipher_vault.settings.secure_keyboard.signal.private_audio_required',
      );
      return null;
    }
    final SecureKeyboardPrivateAudioRouteEvidence evidence;
    try {
      evidence = await _inspectWindowsPrivateAudioRoute();
    } on Object {
      _showMessage(
        'cipher_vault.settings.secure_keyboard.signal.private_audio_route_unavailable',
      );
      return null;
    }
    if (!mounted ||
        evidence.kind == SecureKeyboardPrivateAudioRouteKind.unavailable ||
        evidence.endpointFingerprint == null) {
      if (mounted) {
        _showMessage(
          'cipher_vault.settings.secure_keyboard.signal.private_audio_route_unavailable',
        );
      }
      return null;
    }
    if (evidence.kind ==
        SecureKeyboardPrivateAudioRouteKind.recognizedPrivate) {
      return config.copyWith(
        privateAudioRouteFingerprint: evidence.endpointFingerprint,
        privateAudioRouteManuallyConfirmed: false,
      );
    }
    if (config.privateAudioRouteManuallyConfirmed &&
        config.privateAudioRouteFingerprint == evidence.endpointFingerprint) {
      return config;
    }
    final confirmed = await showSecureKeyboardAudioRouteConfirmation(
      context,
      i18n: widget.i18n,
    );
    if (!mounted || !confirmed) {
      return null;
    }
    return config.copyWith(
      privateAudioRouteFingerprint: evidence.endpointFingerprint,
      privateAudioRouteManuallyConfirmed: true,
    );
  }

  Future<SecureKeyboardPrivateAudioRouteEvidence>
  _inspectWindowsPrivateAudioRoute() {
    final injected = widget.privateAudioRouteInspector;
    if (injected != null) {
      return injected();
    }
    return SecureKeyboardPrivateAudioRouteVerifier(
      const MethodChannel(secureKeyboardSignalChannelName),
      protocol: SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1,
    ).inspect();
  }

  Future<void> _runSettingUpdate(Future<void> Function() action) async {
    if (_busy) {
      return;
    }
    setState(() => _busy = true);
    var succeeded = false;
    try {
      await action();
      succeeded = true;
    } on Object {
      // The UI reports a bounded error; no configuration or secret is logged.
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
    if (!succeeded && mounted) {
      _showMessage('cipher_vault.settings.secure_keyboard.save_failed');
    }
  }

  void _showMessage(String key) {
    if (!mounted) {
      return;
    }
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(widget.i18n.t(key))));
  }
}
