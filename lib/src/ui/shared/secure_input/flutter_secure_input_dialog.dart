import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:local_auth/local_auth.dart';

import '../../../i18n/app_i18n.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/crypto_native/crypto_native_random.dart';
import '../../../services/secure_input/android_hardware_auth.dart';
import '../../../services/secure_input/secure_input_models.dart';
import '../../../services/secure_input/secure_keyboard_challenge.dart';
import '../../../services/secure_input/secure_keyboard_mapping.dart';
import '../../../services/secure_input/secure_keyboard_models.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';
import '../../../services/secure_input/secure_keyboard_side_channel_session.dart';
import '../../../services/secure_input/secure_keyboard_signal.dart';
import '../../../services/secure_input/secure_input_session.dart';
import '../../../services/secure_input/secure_input_session_factory.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../sensitive_ui_operation_epoch.dart';
import 'secure_input_dialog_content.dart';
import 'secure_input_dialog_resources.dart';
import 'secure_input_system_auth_runner.dart';

typedef SecureInputSessionCreator = SecureInputSession Function({
  required SensitiveValueKind kind,
  required int maximumUtf8Bytes,
});

typedef SecureInputPasteAction = Future<bool> Function(
  SecureInputSession session,
);

typedef SecureInputSystemAuthGate = Future<bool> Function({
  required String localizedReason,
});

/// Windows Hello does not support biometric-only requests. Other supported
/// platforms keep the stricter biometric-only policy.
Future<bool> defaultSecureInputSystemAuthGate({
  required String localizedReason,
}) => _authenticateSecureInput(
  LocalAuthentication(),
  localizedReason: localizedReason,
);

Future<bool> _authenticateSecureInput(
  LocalAuthentication authentication, {
  required String localizedReason,
}) {
  if (Platform.isAndroid) return _inputAuth.authenticate(localizedReason);
  return authentication.authenticate(
    localizedReason: localizedReason,
    biometricOnly: defaultTargetPlatform != TargetPlatform.windows,
    sensitiveTransaction: true,
    persistAcrossBackgrounding: false,
  );
}

final _inputAuth = AndroidHardwareAuth('secure-input');

final class FlutterSecureInputCancellation extends ChangeNotifier {
  bool _cancelled = false;
  bool _immediate = false;

  bool get cancelled => _cancelled;

  bool get immediate => _immediate;

  void cancel({bool immediate = true}) {
    if (_cancelled) {
      return;
    }
    _cancelled = true;
    _immediate = immediate;
    notifyListeners();
  }
}

final class FlutterSecureInputDialog extends StatefulWidget {
  const FlutterSecureInputDialog({
    required this.prompt,
    required this.cancellation,
    this.onPaste,
    this.sessionCreator = createSecureInputSession,
    this.keyboardMappingCreator = createSecureKeyboardMapping,
    this.policy = const SecureKeyboardPolicy(),
    this.privacyHardened = true,
    this.signalEmitter,
    this.challengeGenerator,
    this.systemAuthGate,
    this.nativePromptCoordinator,
    this.promptAdoptionTimeout = const Duration(seconds: 15),
    this.promptAdoptionStability = const Duration(milliseconds: 200),
    super.key,
  }) : assert(promptAdoptionTimeout > Duration.zero),
       assert(promptAdoptionStability >= Duration.zero);

  final ToolboxSecureSecretPrompt prompt;
  final FlutterSecureInputCancellation cancellation;
  final SecureInputPasteAction? onPaste;
  final SecureInputSessionCreator sessionCreator;
  final SecureKeyboardMappingCreator keyboardMappingCreator;

  final SecureKeyboardPolicy policy;

  final bool privacyHardened;
  final SecureKeyboardSignalEmitter? signalEmitter;
  final SecureKeyboardChallengeGenerator? challengeGenerator;

  /// Injected system authentication gate for tests and platform overrides.
  final SecureInputSystemAuthGate? systemAuthGate;
  final ToolboxNativePromptInteractionCoordinator? nativePromptCoordinator;
  final Duration promptAdoptionTimeout;
  final Duration promptAdoptionStability;

  @override
  State<FlutterSecureInputDialog> createState() =>
      _FlutterSecureInputDialogState();
}

SecureInputSystemAuthRunner _createSystemAuthRunner({
  required ToolboxNativePromptInteractionCoordinator coordinator,
  required LocalAuthentication authentication,
  required SecureInputSystemAuthGate? injectedGate,
  required Duration adoptionTimeout,
  required Duration adoptionStability,
}) {
  return SecureInputSystemAuthRunner(
    coordinator: coordinator,
    gate:
        injectedGate ??
        ({required localizedReason}) => _authenticateSecureInput(
          authentication,
          localizedReason: localizedReason,
        ),
    cancelGate: injectedGate == null
        ? () async {
            if (Platform.isAndroid) {
              await _inputAuth.cancel();
            } else {
              await authentication.stopAuthentication();
            }
          }
        : null,
    adoptionTimeout: adoptionTimeout,
    adoptionStability: adoptionStability,
  );
}

/// Settings use a new system prompt. A previous input or vault grant cannot
/// authorize turning off the gate or switching to a mode that bypasses it.
Future<bool> verifySecureInputSetting(
  BuildContext context,
  String reason,
) async {
  if (!context.mounted || ModalRoute.of(context)?.isCurrent != true) {
    return false;
  }
  final observer = _SettingPromptObserver(View.of(context).viewId);
  final runner = _createSystemAuthRunner(
    coordinator: observer.coordinator,
    authentication: LocalAuthentication(),
    injectedGate: null,
    adoptionTimeout: const Duration(seconds: 5),
    adoptionStability: const Duration(milliseconds: 200),
  );
  final binding = WidgetsBinding.instance;
  final lifecycle = binding.lifecycleState;
  if (lifecycle != null) observer.didChangeAppLifecycleState(lifecycle);
  binding.addObserver(observer);
  try {
    return await runner.run(
      localizedReason: reason,
      canAdopt: () =>
          context.mounted && ModalRoute.of(context)?.isCurrent == true,
    );
  } finally {
    binding.removeObserver(observer);
    runner.dispose();
    observer.coordinator.dispose();
  }
}

final class _SettingPromptObserver with WidgetsBindingObserver {
  _SettingPromptObserver(this.viewId);
  final int viewId;
  final coordinator = ToolboxNativePromptInteractionCoordinator();

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) =>
      coordinator.updateLifecycle(nativePromptHostLifecycle(state));

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (event.viewId == viewId) {
      coordinator.updateViewFocused(event.state == ui.ViewFocusState.focused);
    }
  }
}

typedef _SecureInputResourceCreation = ({
  SecureInputSession? session,
  SecureKeyboardMapping? keyboardMapping,
  ToolboxSecureSecretResult? failure,
});

_SecureInputResourceCreation _createSecureInputResources({
  required SecureInputSessionCreator sessionCreator,
  required SecureKeyboardMappingCreator keyboardMappingCreator,
  required SensitiveValueKind kind,
  required int maximumUtf8Bytes,
  required SecureKeyboardLayoutConfiguration keyboardConfiguration,
}) {
  final SecureInputSession session;
  try {
    session = sessionCreator(kind: kind, maximumUtf8Bytes: maximumUtf8Bytes);
  } on CryptoNativeException catch (error) {
    return (
      session: null,
      keyboardMapping: null,
      failure: secureInputSessionCreationFailure(error),
    );
  } on Object {
    return (
      session: null,
      keyboardMapping: null,
      failure: secureInputUnavailableFailure(
        reason: ToolboxSecureInputFailureReason.sessionCreationFailed,
        operation: 'secure_input_session_create',
        recovery: ToolboxSecureInputRecoveryAction.repairInstallation,
      ),
    );
  }
  try {
    final mapping = keyboardMappingCreator(
      target: session,
      configuration: keyboardConfiguration,
    );
    return (session: session, keyboardMapping: mapping, failure: null);
  } on CryptoNativeException catch (error) {
    return (
      session: session,
      keyboardMapping: null,
      failure: secureInputKeyboardCreationFailure(error),
    );
  } on Object {
    return (
      session: session,
      keyboardMapping: null,
      failure: secureInputUnavailableFailure(
        reason: ToolboxSecureInputFailureReason.keyboardInitializationFailed,
        operation: 'secure_keyboard_mapping_create',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      ),
    );
  }
}

final class _FlutterSecureInputDialogState
    extends State<FlutterSecureInputDialog>
    with WidgetsBindingObserver {
  SecureInputSession? _session;
  SecureKeyboardMapping? _keyboardMapping;
  ToolboxSecureSecretResult? _startupFailure;
  bool _invalid = false;
  bool _pasteBusy = false;
  bool _closing = false;
  bool _startupGatesComplete = false;
  bool _systemAuthInProgress = false;

  late final SecureKeyboardSignalEmitter _signalEmitter;
  late final SecureKeyboardChallengeGenerator _challengeGenerator;
  CryptoNativeRandom? _ownedChallengeRandom;
  late final SecureKeyboardSideChannelSession _sideChannelSession;
  late final ToolboxNativePromptInteractionCoordinator _nativePromptCoordinator;
  final ToolboxNativePromptSoftBoundaryGuard _nativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  late final bool _ownsNativePromptCoordinator;
  late final bool _sideChannelActive;
  late final SecureInputSystemAuthRunner _systemAuthRunner;
  late final LocalAuthentication _localAuthentication;
  bool _sideChannelDisposed = false;

  bool get _inputAllowed =>
      _startupGatesComplete &&
      !_systemAuthInProgress &&
      (!_sideChannelActive || _sideChannelSession.inputAllowed);

  @override
  void initState() {
    super.initState();
    _sideChannelActive = widget.policy.sideChannel.enabled;
    _systemAuthInProgress = widget.policy.sideChannel.systemAuthGate;
    _signalEmitter =
        widget.signalEmitter ?? createSecureKeyboardSignalEmitter();
    final ownedChallengeRandom = widget.challengeGenerator == null
        ? CryptoNativeRandom(bufferBytes: 4)
        : null;
    _ownedChallengeRandom = ownedChallengeRandom;
    _challengeGenerator =
        widget.challengeGenerator ??
        SecureKeyboardChallengeGenerator(random: ownedChallengeRandom!);
    _sideChannelSession = SecureKeyboardSideChannelSession(
      config: widget.policy.sideChannel,
      challengeGenerator: _challengeGenerator,
      signalEmitter: _signalEmitter,
      disposeEmitter: widget.signalEmitter == null,
    )..addListener(_handleSideChannelStateChanged);
    _ownsNativePromptCoordinator = widget.nativePromptCoordinator == null;
    _nativePromptCoordinator =
        widget.nativePromptCoordinator ??
        ToolboxNativePromptInteractionCoordinator(
          scope: 'secure-input-system-auth',
        );
    _localAuthentication = LocalAuthentication();
    _systemAuthRunner = _createSystemAuthRunner(
      coordinator: _nativePromptCoordinator,
      authentication: _localAuthentication,
      injectedGate: widget.systemAuthGate,
      adoptionTimeout: widget.promptAdoptionTimeout,
      adoptionStability: widget.promptAdoptionStability,
    );
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _nativePromptCoordinator.updateLifecycle(
        nativePromptHostLifecycle(lifecycle),
      );
    }
    widget.cancellation.addListener(_handleCancellation);
    if (widget.cancellation.cancelled) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _handleCancellation();
        }
      });
      return;
    }
    final creation = _createSecureInputResources(
      sessionCreator: widget.sessionCreator,
      keyboardMappingCreator: widget.keyboardMappingCreator,
      kind: widget.prompt.kind,
      maximumUtf8Bytes: widget.prompt.maximumUtf8Bytes,
      keyboardConfiguration: widget.policy.layoutConfigurationFor(
        widget.prompt.kind,
      ),
    );
    _session = creation.session;
    _keyboardMapping = creation.keyboardMapping;
    _startupFailure = creation.failure;
    if (creation.failure != null) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _closeFailure());
      return;
    }
    WidgetsBinding.instance.addPostFrameCallback((_) => _handleStartupGates());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    widget.cancellation.removeListener(_handleCancellation);
    _releaseSideChannelSession();
    _ownedChallengeRandom?.dispose();
    _ownedChallengeRandom = null;
    _systemAuthRunner.dispose();
    _nativePromptBoundaryGuard.dispose();
    if (_ownsNativePromptCoordinator) {
      unawaited(
        _systemAuthRunner.whenShutdown.whenComplete(
          _nativePromptCoordinator.dispose,
        ),
      );
    }
    _releaseKeyboardMapping();
    _releaseSession();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _nativePromptCoordinator.updateLifecycle(nativePromptHostLifecycle(state));
    final preserved = preserveSensitiveUiForNativePromptLifecycle(
      state: state,
      coordinator: _nativePromptCoordinator,
      guard: _nativePromptBoundaryGuard,
      shouldClearAfterAbandonment: _shouldClearAfterPromptAbandonment,
      onAbandoned: _failClosedForBoundary,
    );
    if (preserved) {
      FocusManager.instance.primaryFocus?.unfocus();
    } else if (shouldClearSensitiveUiForLifecycle(state)) {
      _failClosedForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted) {
      return;
    }
    try {
      if (event.viewId != View.of(context).viewId) {
        return;
      }
      final focused = event.state == ui.ViewFocusState.focused;
      _nativePromptCoordinator.updateViewFocused(focused);
      final preserved = preserveSensitiveUiForNativePromptFocus(
        focused: focused,
        coordinator: _nativePromptCoordinator,
        guard: _nativePromptBoundaryGuard,
        shouldClearAfterAbandonment: _shouldClearAfterPromptAbandonment,
        onAbandoned: _failClosedForBoundary,
      );
      if (preserved) {
        FocusManager.instance.primaryFocus?.unfocus();
      } else if (shouldClearSensitiveUiForViewFocus(context, event)) {
        _failClosedForBoundary();
      }
    } on Object {
      _failClosedForBoundary();
    }
  }

  @override
  Widget build(BuildContext context) {
    final session = _session;
    final keyboardMapping = _keyboardMapping;
    final enabled =
        session?.isActive == true &&
        keyboardMapping != null &&
        !_closing &&
        !_pasteBusy &&
        _inputAllowed;
    return SecureInputDialogContent(
      prompt: widget.prompt,
      snapshot: session?.snapshot,
      keyboardMapping: _systemAuthInProgress ? null : keyboardMapping,
      policy: widget.policy,
      sideChannelSession: _sideChannelSession,
      sideChannelActive: _sideChannelActive,
      invalid: _invalid,
      systemAuthInProgress: _systemAuthInProgress,
      startupGatesComplete: _startupGatesComplete,
      closing: _closing,
      inputEnabled: enabled,
      cancelEnabled: session?.isActive == true && !_closing,
      privacyHardened: widget.privacyHardened,
      actionAllowed: _canMutateKeyboard,
      shouldRefreshAfterInsert: (family) =>
          widget.policy.modeFor(family) ==
          SecureKeyboardRandomizationMode.perCharacter,
      onPageChanged: _sideChannelActive
          ? _sideChannelSession.handlePageChanged
          : null,
      onChallenge: _sideChannelActive ? _runChallengeAction : null,
      onChanged: () {
        _markValid();
        if (_sideChannelActive) {
          _sideChannelSession.handleInsert(
            _keyboardMapping!.currentPage.family,
          );
        }
      },
      onError: _failForKeyboardMapping,
      onBackspace: () => _mutate(_session!.backspace),
      onClear: () => _mutate(_session!.clear),
      onCursorLeft: () => _moveCursor(-1),
      onCursorRight: () => _moveCursor(1),
      onPaste: widget.onPaste == null ? null : _paste,
      onCancel: _cancel,
      onSubmit: _submit,
    );
  }

  bool _canMutateKeyboard() {
    return mounted &&
        !_closing &&
        !_pasteBusy &&
        _keyboardMapping != null &&
        _session?.isActive == true &&
        _inputAllowed;
  }

  Future<void> _handleStartupGates() async {
    if (!mounted || _closing) {
      return;
    }
    final sideChannel = widget.policy.sideChannel;
    if (sideChannel.systemAuthGate) {
      setState(() => _systemAuthInProgress = true);
      final passed = await _runSystemAuthGate();
      if (!mounted || _closing) {
        return;
      }
      if (!passed) {
        _cancel();
        return;
      }
      setState(() => _systemAuthInProgress = false);
    }
    if (_sideChannelActive) {
      await _sideChannelSession.initialize(
        _keyboardMapping!.currentPage.family,
      );
      if (!mounted || _closing) {
        return;
      }
    }
    setState(() => _startupGatesComplete = true);
  }

  Future<bool> _runSystemAuthGate() {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return _systemAuthRunner.run(
      localizedReason: i18n.t(
        'cipher_vault.settings.secure_keyboard.biometric_reason',
      ),
      canAdopt: () => mounted && !_closing,
    );
  }

  void _runChallengeAction() {
    if (!_sideChannelActive || !mounted || _closing || !_startupGatesComplete) {
      return;
    }
    unawaited(
      _sideChannelSession.canRetry
          ? _sideChannelSession.retry()
          : _sideChannelSession.playChallenge(),
    );
  }

  void _handleSideChannelStateChanged() {
    if (mounted && !_closing) {
      setState(() {});
    }
  }

  bool _shouldClearAfterPromptAbandonment() {
    return mounted &&
        !_closing &&
        !_nativePromptCoordinator.hostReady &&
        !_nativePromptBoundaryGuard.hasControlledBoundary(
          _nativePromptCoordinator,
        );
  }

  void _failClosedForBoundary() {
    _cancel(immediate: true);
  }

  Future<void> _paste() async {
    final session = _session;
    final action = widget.onPaste;
    if (_closing ||
        _pasteBusy ||
        !_inputAllowed ||
        session == null ||
        !session.isActive ||
        action == null) {
      return;
    }
    setState(() => _pasteBusy = true);
    try {
      final completed = await action(session);
      if (mounted && !_closing) {
        setState(() => _invalid = !completed);
      }
    } on Object {
      if (mounted && !_closing) {
        setState(() => _invalid = true);
      }
    } finally {
      if (mounted && !_closing) {
        setState(() => _pasteBusy = false);
      }
    }
  }

  void _mutate(VoidCallback operation) {
    if (_closing || !_inputAllowed || _session?.isActive != true) {
      return;
    }
    try {
      operation();
      setState(() => _invalid = false);
    } on CryptoNativeException catch (error) {
      _close(
        secureInputSessionMutationFailure(error),
        cancelSession: true,
        immediate: true,
      );
    } on Object {
      _close(
        secureInputSessionMutationFailure(),
        cancelSession: true,
        immediate: true,
      );
    }
  }

  void _markValid() {
    if (mounted && !_closing) {
      setState(() => _invalid = false);
    }
  }

  void _failForKeyboardMapping() {
    if (_closing) {
      return;
    }
    _close(
      secureInputUnavailableFailure(
        reason: ToolboxSecureInputFailureReason.keyboardInitializationFailed,
        operation: 'secure_keyboard_mapping_operation',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      ),
      cancelSession: true,
      immediate: true,
    );
  }

  void _submit() {
    final session = _session;
    if (_closing || !_inputAllowed || session == null || !session.isActive) {
      return;
    }
    if (!widget.prompt.allowEmpty && session.snapshot.isEmpty) {
      setState(() => _invalid = true);
      return;
    }
    try {
      final credential = session.submit(allowEmpty: widget.prompt.allowEmpty);
      _close(ToolboxSecureSecretResult.accepted(credential));
    } on CryptoNativeException catch (error) {
      _close(
        secureInputSubmitFailure(error),
        cancelSession: true,
        immediate: true,
      );
    } on Object {
      _close(
        secureInputUnavailableFailure(
          reason: ToolboxSecureInputFailureReason.unexpectedFailure,
          operation: 'secure_input_submit',
          recovery: ToolboxSecureInputRecoveryAction.restartApplication,
        ),
        cancelSession: true,
        immediate: true,
      );
    }
  }

  void _handleCancellation() {
    if (widget.cancellation.cancelled) {
      _cancel(immediate: widget.cancellation.immediate);
    }
  }

  void _cancel({bool immediate = false}) {
    if (_closing) {
      return;
    }
    _close(
      ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.cancelled),
      cancelSession: true,
      immediate: immediate,
    );
  }

  void _closeFailure() {
    if (!mounted || _closing || _startupFailure == null) {
      return;
    }
    _close(_startupFailure!, cancelSession: true);
  }

  void _moveCursor(int delta) =>
      _mutate(() => moveSecureInputCursor(_session!, delta));

  void _close(
    ToolboxSecureSecretResult result, {
    bool cancelSession = false,
    bool immediate = false,
  }) {
    if (_closing) {
      result.credential?.dispose();
      return;
    }
    setState(() => _closing = true);
    _systemAuthRunner.dispose();
    _releaseSideChannelSession();
    _releaseKeyboardMapping();
    if (cancelSession) {
      _cancelSession();
    }
    final navigator = Navigator.of(context);
    final route = ModalRoute.of(context);
    if (immediate) {
      if (route?.isActive == true) {
        navigator.removeRoute(route!, result);
      } else {
        result.credential?.dispose();
      }
      return;
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || route?.isActive != true) {
        result.credential?.dispose();
        return;
      }
      if (route!.isCurrent) {
        navigator.pop(result);
      } else {
        navigator.removeRoute(route, result);
      }
    });
  }

  void _releaseKeyboardMapping() {
    final mapping = _keyboardMapping;
    _keyboardMapping = null;
    disposeSecureKeyboardMappingBestEffort(mapping);
  }

  void _releaseSideChannelSession() {
    if (_sideChannelDisposed) {
      return;
    }
    _sideChannelDisposed = true;
    _sideChannelSession
      ..removeListener(_handleSideChannelStateChanged)
      ..dispose();
  }

  void _cancelSession() {
    final session = _session;
    _session = null;
    cancelSecureInputSessionBestEffort(session);
  }

  void _releaseSession() {
    final session = _session;
    _session = null;
    disposeSecureInputSessionBestEffort(session);
  }
}
