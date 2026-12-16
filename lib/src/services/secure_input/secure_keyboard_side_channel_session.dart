import 'dart:async';

import 'package:flutter/foundation.dart';

import 'secure_keyboard_challenge.dart';
import 'secure_keyboard_policy.dart';
import 'secure_keyboard_signal_models.dart';

enum SecureKeyboardCueState {
  disabled,
  preparing,
  awaiting,
  playing,
  ready,
  failed,
}

enum SecureKeyboardCueFailure {
  calibrationRequired,
  signalUnavailable,
  playbackFailed,
}

final class SecureKeyboardSideChannelSession extends ChangeNotifier {
  factory SecureKeyboardSideChannelSession({
    required SecureKeyboardSideChannelConfig config,
    required SecureKeyboardChallengeGenerator challengeGenerator,
    required SecureKeyboardSignalEmitter signalEmitter,
    required bool disposeEmitter,
  }) {
    return SecureKeyboardSideChannelSession._(
      config,
      challengeGenerator,
      signalEmitter,
      disposeEmitter,
    );
  }

  SecureKeyboardSideChannelSession._(
    this.config,
    this._challengeGenerator,
    this._signalEmitter,
    this._disposeEmitter,
  ) : _state = SecureKeyboardCueState.disabled;

  final SecureKeyboardSideChannelConfig config;
  final SecureKeyboardChallengeGenerator _challengeGenerator;
  final SecureKeyboardSignalEmitter _signalEmitter;
  final bool _disposeEmitter;

  SecureKeyboardCueState _state;
  SecureKeyboardCueFailure? _failure;
  SecureKeyboardSignalFailure? _signalFailure;
  SecureKeyboardPageFamily? _currentFamily;
  int _resolvedLayer = 0;
  int _insertsSinceChallenge = 0;
  int _playbackGeneration = 0;
  bool _capabilityReady = false;
  bool _disposed = false;

  SecureKeyboardCueState get state => _state;
  SecureKeyboardCueFailure? get failure => _failure;
  SecureKeyboardSignalFailure? get signalFailure => _signalFailure;
  int get activeLayer => currentFamilyLayered ? _resolvedLayer : 0;
  bool get currentFamilyLayered {
    final family = _currentFamily;
    return config.enabled &&
        family != null &&
        config.layerScope.includes(family);
  }

  bool get inputAllowed =>
      !currentFamilyLayered || _state == SecureKeyboardCueState.ready;
  bool get canPlayChallenge =>
      currentFamilyLayered &&
      _capabilityReady &&
      (_state == SecureKeyboardCueState.awaiting ||
          _state == SecureKeyboardCueState.ready);
  bool get canRetry =>
      currentFamilyLayered &&
      _state == SecureKeyboardCueState.failed &&
      _failure != SecureKeyboardCueFailure.calibrationRequired;

  Future<void> initialize(SecureKeyboardPageFamily initialFamily) async {
    if (!config.enabled || _disposed) {
      return;
    }
    _currentFamily = initialFamily;
    if (!currentFamilyLayered) {
      _setState(SecureKeyboardCueState.disabled);
      return;
    }
    if (!config.calibrationPassed) {
      _fail(SecureKeyboardCueFailure.calibrationRequired);
      return;
    }
    await _prepareCurrentFamily(forceNewChallenge: _resolvedLayer == 0);
  }

  Future<bool> retry() async {
    if (!canRetry || _disposed || !config.calibrationPassed) {
      return false;
    }
    if (!await _prepareCapability()) {
      return false;
    }
    _setState(SecureKeyboardCueState.awaiting);
    return playChallenge();
  }

  Future<bool> playChallenge() async {
    if (!canPlayChallenge || _disposed) {
      return false;
    }
    final generation = ++_playbackGeneration;
    _failure = null;
    _signalFailure = null;
    _resolvedLayer = 0;
    _insertsSinceChallenge = 0;
    _setState(SecureKeyboardCueState.playing);
    late final SecureKeyboardChallenge challenge;
    late final int resolvedLayer;
    try {
      challenge = _challengeGenerator.next(config.layerCount);
      resolvedLayer = resolveActiveLayer(
        challenge: challenge,
        template: config.ruleTemplate,
        offset: config.ruleOffset,
        layerCount: config.layerCount,
      );
      await _signalEmitter.emit(challenge, config);
    } on SecureKeyboardSignalException catch (error) {
      if (!_isCurrent(generation)) {
        return false;
      }
      _capabilityReady = false;
      _signalFailure = error.failure;
      _fail(SecureKeyboardCueFailure.playbackFailed);
      return false;
    } on Object {
      if (!_isCurrent(generation)) {
        return false;
      }
      _capabilityReady = false;
      _fail(SecureKeyboardCueFailure.playbackFailed);
      return false;
    }
    if (!_isCurrent(generation)) {
      return false;
    }
    _resolvedLayer = resolvedLayer;
    _insertsSinceChallenge = 0;
    _setState(SecureKeyboardCueState.ready);
    return true;
  }

  Future<void> handlePageChanged(SecureKeyboardPageFamily family) async {
    if (_disposed || !config.enabled) {
      return;
    }
    _currentFamily = family;
    _playbackGeneration += 1;
    _capabilityReady = false;
    if (!currentFamilyLayered) {
      _failure = null;
      _signalFailure = null;
      _setState(SecureKeyboardCueState.disabled);
      return;
    }
    _setState(SecureKeyboardCueState.awaiting);
    await _prepareCurrentFamily(
      forceNewChallenge:
          config.challengePolicy == SecureKeyboardChallengePolicy.pageSwitch ||
          _resolvedLayer == 0,
    );
  }

  void handleInsert(SecureKeyboardPageFamily family) {
    if (!inputAllowed ||
        !currentFamilyLayered ||
        family != _currentFamily ||
        config.challengePolicy !=
            SecureKeyboardChallengePolicy.everyNCharacters) {
      return;
    }
    _insertsSinceChallenge += 1;
    if (_insertsSinceChallenge >= config.challengeIntervalCharacters) {
      unawaited(playChallenge());
    }
  }

  bool _isCurrent(int generation) =>
      !_disposed && generation == _playbackGeneration;

  Future<void> _prepareCurrentFamily({required bool forceNewChallenge}) async {
    if (!currentFamilyLayered || _disposed) {
      return;
    }
    if (!config.calibrationPassed) {
      _fail(SecureKeyboardCueFailure.calibrationRequired);
      return;
    }
    if (!_capabilityReady && !await _prepareCapability()) {
      return;
    }
    if (!currentFamilyLayered || _disposed) {
      return;
    }
    _setState(SecureKeyboardCueState.awaiting);
    if (config.challengePolicy == SecureKeyboardChallengePolicy.manualOnly) {
      _setState(
        _resolvedLayer == 0
            ? SecureKeyboardCueState.awaiting
            : SecureKeyboardCueState.ready,
      );
      return;
    }
    if (forceNewChallenge) {
      await playChallenge();
    } else {
      _setState(SecureKeyboardCueState.ready);
    }
  }

  Future<bool> _prepareCapability() async {
    final generation = ++_playbackGeneration;
    _capabilityReady = false;
    _failure = null;
    _signalFailure = null;
    _setState(SecureKeyboardCueState.preparing);
    try {
      final capability = await _signalEmitter.probe(config);
      if (!_isCurrent(generation)) {
        return false;
      }
      if (!capability.available) {
        _signalFailure = capability.failure;
        _fail(SecureKeyboardCueFailure.signalUnavailable);
        return false;
      }
      _capabilityReady = true;
      return true;
    } on SecureKeyboardSignalException catch (error) {
      if (_isCurrent(generation)) {
        _signalFailure = error.failure;
        _fail(SecureKeyboardCueFailure.signalUnavailable);
      }
      return false;
    } on Object {
      if (_isCurrent(generation)) {
        _fail(SecureKeyboardCueFailure.signalUnavailable);
      }
      return false;
    }
  }

  void _fail(SecureKeyboardCueFailure failure) {
    _resolvedLayer = 0;
    _failure = failure;
    _setState(SecureKeyboardCueState.failed);
  }

  void _setState(SecureKeyboardCueState state) {
    _state = state;
    if (!_disposed) {
      notifyListeners();
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _playbackGeneration += 1;
    _resolvedLayer = 0;
    _currentFamily = null;
    _insertsSinceChallenge = 0;
    if (_disposeEmitter) {
      unawaited(_disposeEmitterBestEffort());
    }
    super.dispose();
  }

  Future<void> _disposeEmitterBestEffort() async {
    try {
      await _signalEmitter.dispose();
    } on Object {
      // The session is already invalidated; teardown cannot reopen input.
    }
  }
}
