import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';
import '../../../services/secure_input/secure_keyboard_challenge.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';
import '../../../services/secure_input/secure_keyboard_signal.dart';
import 'secure_keyboard_signal_error_text.dart';

/// Runs a side-channel calibration sized to cap adaptive blind-guess
/// acceptance at 1 / 1024. A cancelled, failed, or imperfect run returns
/// false.
Future<bool> showSecureInputRehearsal(
  BuildContext context, {
  required SecureKeyboardSideChannelConfig config,
  required SecureKeyboardChallengeGenerator generator,
  required SecureKeyboardSignalEmitter emitter,
}) async {
  final result = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _SecureInputRehearsalDialog(
      config: config,
      generator: generator,
      emitter: emitter,
    ),
  );
  return result ?? false;
}

final class _SecureInputRehearsalDialog extends StatefulWidget {
  const _SecureInputRehearsalDialog({
    required this.config,
    required this.generator,
    required this.emitter,
  });

  final SecureKeyboardSideChannelConfig config;
  final SecureKeyboardChallengeGenerator generator;
  final SecureKeyboardSignalEmitter emitter;

  @override
  State<_SecureInputRehearsalDialog> createState() =>
      _SecureInputRehearsalDialogState();
}

final class _SecureInputRehearsalDialogState
    extends State<_SecureInputRehearsalDialog>
    with WidgetsBindingObserver {
  late final SecureKeyboardSideChannelConfig _config;
  late final int _layerCount;
  late final int _totalRounds;
  late final List<SecureKeyboardChallenge> _challenges;
  int _round = 0;
  int _correctCount = 0;
  SecureKeyboardChallenge? _challenge;
  int? _pickedLayer;
  bool? _lastCorrect;
  bool _playing = false;
  bool _failed = false;
  bool _boundaryInvalidated = false;
  SecureKeyboardSignalFailure? _signalFailure;

  bool get _answerEnabled =>
      !_playing && !_failed && _challenge != null && _pickedLayer == null;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _config = widget.config.sanitize();
    _layerCount = _config.layerCount;
    _totalRounds = secureKeyboardCalibrationRounds(_layerCount);
    _challenges = _buildChallengeCoverage();
    unawaited(_initialize());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    unawaited(_disposeEmitterBestEffort());
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed && mounted && !_failed) {
      _invalidateForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || _failed) {
      return;
    }
    try {
      if (event.viewId == View.of(context).viewId &&
          event.state != ui.ViewFocusState.focused) {
        _invalidateForBoundary();
      }
    } on Object {
      _invalidateForBoundary();
    }
  }

  Future<void> _initialize() async {
    _setPlaying(true);
    try {
      final capability = await widget.emitter.probe(_config);
      if (!mounted) {
        return;
      }
      if (!capability.available) {
        _setFailed(capability.failure);
        return;
      }
      await _startRound(1);
    } on Object {
      if (mounted) {
        _setFailed();
      }
    }
  }

  Future<void> _startRound(int round) async {
    if (!mounted || _failed) {
      return;
    }
    final challenge = _challenges[round - 1];
    setState(() {
      _round = round;
      _challenge = challenge;
      _pickedLayer = null;
      _lastCorrect = null;
      _playing = true;
    });
    await _play(challenge);
  }

  Future<void> _play(SecureKeyboardChallenge challenge) async {
    try {
      await widget.emitter.emit(challenge, _config);
      if (mounted && identical(_challenge, challenge)) {
        _setPlaying(false);
      }
    } on SecureKeyboardSignalException catch (error) {
      if (mounted && identical(_challenge, challenge)) {
        _setFailed(error.failure);
      }
    } on Object {
      if (mounted && identical(_challenge, challenge)) {
        _setFailed();
      }
    }
  }

  void _pick(int layer) {
    final challenge = _challenge;
    if (!_answerEnabled || challenge == null) {
      return;
    }
    final correct =
        layer ==
        resolveActiveLayer(
          challenge: challenge,
          template: _config.ruleTemplate,
          offset: _config.ruleOffset,
          layerCount: _layerCount,
        );
    setState(() {
      _pickedLayer = layer;
      _lastCorrect = correct;
      if (correct) {
        _correctCount += 1;
      }
    });
  }

  Future<void> _replay() async {
    final challenge = _challenge;
    if (challenge == null || _playing || _failed) {
      return;
    }
    _setPlaying(true);
    await _play(challenge);
  }

  Future<void> _advance() async {
    if (_pickedLayer == null || _playing || _failed) {
      return;
    }
    if (_round >= _totalRounds) {
      Navigator.of(context).pop(_correctCount == _totalRounds);
      return;
    }
    await _startRound(_round + 1);
  }

  void _setPlaying(bool value) {
    if (mounted) {
      setState(() => _playing = value);
    }
  }

  void _setFailed([SecureKeyboardSignalFailure? signalFailure]) {
    setState(() {
      _playing = false;
      _failed = true;
      _signalFailure = signalFailure;
    });
  }

  void _invalidateForBoundary() {
    if (_boundaryInvalidated || !mounted) {
      return;
    }
    _boundaryInvalidated = true;
    unawaited(_disposeEmitterBestEffort());
    _setFailed();
  }

  Future<void> _disposeEmitterBestEffort() async {
    try {
      await widget.emitter.dispose();
    } on Object {
      // Calibration has already failed closed; teardown cannot restore it.
    }
  }

  void _cancel() {
    unawaited(_disposeEmitterBestEffort());
    Navigator.of(context).pop(false);
  }

  List<SecureKeyboardChallenge> _buildChallengeCoverage() {
    final cues = <int>[for (var cue = 1; cue <= _layerCount; cue += 1) cue];
    for (var upper = cues.length; upper > 1; upper -= 1) {
      final index = widget.generator.random.nextInt(upper);
      final swap = cues[upper - 1];
      cues[upper - 1] = cues[index];
      cues[index] = swap;
    }
    final challenges = <SecureKeyboardChallenge>[
      for (final cue in cues) SecureKeyboardChallenge(cue),
    ];
    while (challenges.length < _totalRounds) {
      challenges.add(widget.generator.next(_layerCount));
    }
    return List<SecureKeyboardChallenge>.unmodifiable(challenges);
  }

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final scheme = Theme.of(context).colorScheme;
    final colors = secureKeyboardPaletteById(_config.paletteId);
    final answered = _pickedLayer != null;
    final finished = _round >= _totalRounds && answered;
    return AlertDialog(
      title: Text(
        i18n.t('cipher_vault.settings.secure_keyboard.rehearsal.title'),
      ),
      content: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 440),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                i18n.t(
                  'cipher_vault.settings.secure_keyboard.rehearsal.instruction',
                ),
              ),
              const SizedBox(height: 12),
              if (_playing) _playingStatus(i18n),
              if (_failed) _failureStatus(i18n, scheme),
              if (_round > 0) ...<Widget>[
                Text(
                  i18n.t(
                    'cipher_vault.settings.secure_keyboard.rehearsal.round',
                    params: <String, Object?>{
                      'round': _round,
                      'total': _totalRounds,
                    },
                  ),
                  style: Theme.of(context).textTheme.labelLarge
                      ?.copyWith(color: scheme.onSurfaceVariant),
                ),
                const SizedBox(height: 10),
                Text(
                  i18n.t(
                    'cipher_vault.settings.secure_keyboard.rehearsal.options_label',
                  ),
                  style: Theme.of(context).textTheme.labelLarge,
                ),
                const SizedBox(height: 8),
                _layerOptions(i18n, colors),
              ],
              if (answered) ...<Widget>[
                const SizedBox(height: 10),
                Text(
                  i18n.t(
                    _lastCorrect == true
                        ? 'cipher_vault.settings.secure_keyboard.rehearsal.correct'
                        : 'cipher_vault.settings.secure_keyboard.rehearsal.incorrect',
                  ),
                  key: const ValueKey<String>('secure_rehearsal_result'),
                  style: TextStyle(
                    color: _lastCorrect == true ? scheme.primary : scheme.error,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                if (finished) ...<Widget>[
                  const SizedBox(height: 6),
                  Text(
                    i18n.t(
                      'cipher_vault.settings.secure_keyboard.rehearsal.score',
                      params: <String, Object?>{
                        'correct': _correctCount,
                        'total': _totalRounds,
                      },
                    ),
                    key: const ValueKey<String>('secure_rehearsal_score'),
                  ),
                ],
              ],
            ],
          ),
        ),
      ),
      actions: <Widget>[
        TextButton(
          onPressed: _cancel,
          child: Text(
            i18n.t('cipher_vault.settings.secure_keyboard.rehearsal.cancel'),
          ),
        ),
        IconButton(
          key: const ValueKey<String>('secure_rehearsal_replay'),
          tooltip: i18n.t('cipher_vault.settings.secure_keyboard.rechallenge'),
          onPressed: _playing || _failed || _challenge == null ? null : _replay,
          icon: const Icon(Icons.replay_rounded),
        ),
        if (answered)
          FilledButton(
            key: const ValueKey<String>('secure_rehearsal_next'),
            onPressed: _advance,
            child: Text(
              i18n.t(
                finished
                    ? 'cipher_vault.settings.secure_keyboard.rehearsal.finish'
                    : 'cipher_vault.settings.secure_keyboard.rehearsal.next',
              ),
            ),
          ),
      ],
    );
  }

  Widget _playingStatus(AppI18n i18n) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Row(
        key: const ValueKey<String>('secure_rehearsal_playing'),
        children: <Widget>[
          const SizedBox.square(
            dimension: 18,
            child: CircularProgressIndicator(strokeWidth: 2),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              i18n.t('cipher_vault.settings.secure_keyboard.rehearsal.playing'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _failureStatus(AppI18n i18n, ColorScheme scheme) {
    return Row(
      key: const ValueKey<String>('secure_rehearsal_failure'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(Icons.error_outline_rounded, color: scheme.error),
        const SizedBox(width: 10),
        Expanded(
          child: Text(
            '${i18n.t(secureKeyboardSignalFailureTextKey(_signalFailure, fallbackKey: 'cipher_vault.settings.secure_keyboard.signal.playback_failed'))}\n${i18n.t('cipher_vault.settings.secure_keyboard.rehearsal.signal_failed')}',
            style: TextStyle(color: scheme.error),
          ),
        ),
      ],
    );
  }

  Widget _layerOptions(AppI18n i18n, List<int> colors) {
    final columns = _layerCount == 4 ? 2 : _layerCount;
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        for (
          var firstLayer = 1;
          firstLayer <= _layerCount;
          firstLayer += columns
        ) ...<Widget>[
          if (firstLayer > 1) const SizedBox(height: 8),
          Row(
            children: <Widget>[
              for (var index = 0; index < columns; index += 1) ...<Widget>[
                if (index > 0) const SizedBox(width: 8),
                Expanded(
                  child: SizedBox(
                    height: 48,
                    child: _layerOption(i18n, colors, firstLayer + index),
                  ),
                ),
              ],
            ],
          ),
        ],
      ],
    );
  }

  Widget _layerOption(AppI18n i18n, List<int> colors, int layer) {
    return FilledButton.tonal(
      key: ValueKey<String>('secure_rehearsal_option_$layer'),
      onPressed: _answerEnabled ? () => _pick(layer) : null,
      style: FilledButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 8),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(7)),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: <Widget>[
          Container(
            width: 18,
            height: 18,
            decoration: BoxDecoration(
              color: Color(
                colors.length >= layer ? colors[layer - 1] : 0xFF000000,
              ),
              shape: BoxShape.circle,
            ),
          ),
          const SizedBox(width: 7),
          Flexible(
            child: Text(
              i18n.t(
                'cipher_vault.settings.secure_keyboard.rehearsal.layer_option',
                params: <String, Object?>{'layer': layer},
              ),
            ),
          ),
        ],
      ),
    );
  }
}
