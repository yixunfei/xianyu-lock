import 'dart:async';

import 'dart:convert';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../core/crypto/strict_utf8_validation.dart';
import '../../../features/crypto_tools/infrastructure/symmetric_crypto_stage_engine.dart';
import '../../../features/password_derivation/domain/derivation_biometry.dart';
import '../../../features/password_derivation/infrastructure/password_derivation_backend.dart';
import '../../../features/password_derivation/domain/password_derivation_profile.dart';
import '../../../features/password_derivation/infrastructure/password_derivation_biometrics.dart';
import '../../../features/password_derivation/infrastructure/password_derivation_native.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/crypto_picker/crypto_save_support.dart'
    show CryptoSavePickerForTesting;
import '../../shared/secure_memory_consent_coordinator.dart';
import '../../shared/native_credential_input_field.dart';
import '../../shared/native_crypto_credential_coordinator.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import '../fingerprint_mapping/fingerprint_key_export.dart';
import '../fingerprint_mapping/fingerprint_mapping_controls.dart';
import 'derivation_biometric_notice.dart';
import 'password_derivation_dialogs.dart';
import 'password_derivation_form.dart';

class PasswordDerivationPanel extends StatefulWidget {
  const PasswordDerivationPanel({
    super.key,
    this.backend,
    this.biometrics,
    this.prompt,
    this.initialProfile,
    this.fingerprintMapping = false,
    this.savePickerForTesting,
  });
  final PasswordDerivationBackend? backend;
  final PasswordDerivationBiometrics? biometrics;
  final NativeCryptoCredentialPrompt? prompt;
  final PasswordDerivationProfile? initialProfile;
  final bool fingerprintMapping;
  final CryptoSavePickerForTesting? savePickerForTesting;
  @override
  State<PasswordDerivationPanel> createState() =>
      _PasswordDerivationPanelState();
}

class _PasswordDerivationPanelState extends State<PasswordDerivationPanel>
    with WidgetsBindingObserver {
  final _short = NativeCredentialInputController();
  final _master = NativeCredentialInputController();
  final _prompts = ToolboxNativePromptInteractionCoordinator(
    scope: 'password-derivation',
  );
  final _boundary = ToolboxNativePromptSoftBoundaryGuard();
  FingerprintKeyExport? _exporter;
  MappingOutput _output = MappingOutput.raw;
  final _clipboard = SensitiveClipboardCoordinator();
  final _fields = <String, TextEditingController>{
    for (final entry in {
      'purpose': '',
      'account': '',
      'revision': '1',
      'length': '32',
      'count': '5',
      'alphabet': PasswordDerivationProfile.defaultAlphabet,
      'exclude': '',
    }.entries)
      entry.key: TextEditingController(text: entry.value),
  };
  late final PasswordDerivationBackend _backend;
  late final PasswordDerivationBiometrics _biometrics;
  late final NativeCryptoCredentialCoordinator _input;
  late final ToolboxSecureSecretService _secrets;
  String? _salt, _message, _verificationMessage;
  DerivationBiometricCapability? _capability;
  int _probeId = 0;
  bool get _biometricAvailable => _capability?.available == true;
  // Only public configuration is compared, never the inputs or output.
  String? _acknowledgedProfile, _resultProfile;
  bool _busy = false, _useMaster = false, _useBiometric = false;
  int _epoch = 0,
      _classes = 15,
      _memory = 65536,
      _iterations = 3,
      _parallelism = 4;
  ToolboxCryptoAlgorithm _algorithm =
      ToolboxCryptoAlgorithm.aesXchacha20Poly1305;
  List<ToolboxCryptoCascadeCipher> _cascade = [ToolboxCryptoCascadeCipher.aes];
  List<CryptoNativeCredentialHandle> _results = [];
  final Set<CryptoNativeCredentialHandle> _transient = {};

  @override
  void initState() {
    super.initState();
    _backend = widget.backend ?? NativePasswordDerivationBackend();
    _biometrics =
        widget.biometrics ?? PlatformPasswordDerivationBiometrics(_prompts);
    _input = NativeCryptoCredentialCoordinator(
      promptInteractionCoordinator: _prompts,
      promptForTesting: widget.prompt,
    );
    _secrets = ToolboxSecureSecretService(
      promptInteractionCoordinator: _prompts,
    );
    if (widget.fingerprintMapping) {
      _exporter = FingerprintKeyExport(
        onFocusRecovered: () {
          // The picker verified the native window after a missing Flutter focus event.
          _prompts.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
          _prompts.updateViewFocused(true);
        },
      );
      _fields['purpose']!.text = 'fingerprint';
      _fields['count']!.text = '1';
    }
    if (widget.initialProfile != null) _loadProfile(widget.initialProfile!);
    _short.addListener(_credentialChanged);
    _master.addListener(_credentialChanged);
    WidgetsBinding.instance.addObserver(this);
    unawaited(_probe());
  }

  Future<void> _probe() async {
    final request = ++_probeId;
    DerivationBiometricCapability value;
    try {
      value = await _biometrics.capabilities();
    } on Object {
      value = DerivationBiometricCapability.unavailable;
    }
    if (mounted && request == _probeId) setState(() => _capability = value);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _prompts.updateLifecycle(
      ToolboxNativePromptHostLifecycle.values.byName(state.name),
    );
    if (_exporter?.preserveLifecycle(state, _clearSensitive) == true) return;
    if (state == AppLifecycleState.resumed) {
      if (!_busy) unawaited(_probe());
      return;
    }
    if (state == AppLifecycleState.inactive && _preservePrompt()) return;
    _clearSensitive();
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (!mounted || event.viewId != View.of(context).viewId) return;
    final focused = event.state == ui.ViewFocusState.focused;
    _prompts.updateViewFocused(focused);
    if (_exporter?.preserveFocus(focused, _clearSensitive) == true) return;
    if (!focused && !_preservePrompt()) _clearSensitive();
  }

  bool _preservePrompt() {
    if (!_boundary.hasControlledBoundary(_prompts)) return false;
    _boundary.preserveActiveBoundary(
      coordinator: _prompts,
      shouldClear: () => mounted,
      onAbandoned: _clearSensitive,
    );
    return true;
  }

  void _update(VoidCallback action) {
    if (mounted) setState(action);
  }

  void _credentialChanged() {
    if (mounted) setState(_discardResults);
  }

  void _discardResults() {
    _epoch++;
    _resultProfile = null;
    for (final result in _results) {
      result.dispose();
    }
    _results = [];
  }

  void _changed() => setState(() {
    _discardResults();
    _message = null;
  });
  CryptoNativeCredentialHandle _track(CryptoNativeCredentialHandle handle) {
    _transient.add(handle);
    return handle;
  }

  void _release(CryptoNativeCredentialHandle? handle) {
    if (handle != null && _transient.remove(handle)) handle.dispose();
  }

  void _clearTransient() {
    for (final handle in _transient) {
      handle.dispose();
    }
    _transient.clear();
  }

  int _actionGeneration = 0;

  void _clearSensitive() {
    _actionGeneration++;
    _verificationMessage = null;
    _message = null;
    _exporter?.cancel();
    _input.memoryConsent.clearWorkspace();
    _backend.cancel();
    _clearTransient();
    _short.clear();
    _master.clear();
    _clipboard.invalidatePendingFlows();
    _discardResults();
    unawaited(_biometrics.cancel());
    unawaited(_secrets.cancelActiveSensitiveAction());
    unawaited(_secrets.clearOwnedClipboard());
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _short.removeListener(_credentialChanged);
    _master.removeListener(_credentialChanged);
    _backend.cancel();
    _clearTransient();
    _short.dispose();
    _master.dispose();
    _discardResults();
    _boundary.dispose();
    _exporter?.dispose();
    _prompts.dispose();
    _clipboard.dispose();
    unawaited(_biometrics.cancel());
    unawaited(_secrets.cancelActiveSensitiveAction());
    unawaited(_secrets.clearOwnedClipboard());
    for (final field in _fields.values) {
      field.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => CryptoToolSettingsPanel(
    title: widget.fingerprintMapping
        ? mappingText(context, 'binding')
        : derivationText(context, 'title'),
    subtitle: !widget.fingerprintMapping
        ? derivationText(context, 'subtitle')
        : _capability?.method == DerivationBiometry.system
        ? mappingText(context, 'system')
        : null,
    children: [
      SecureMemoryDegradedBanner(
        controller: _input.memoryConsent,
        onRevoke: () {
          _input.memoryConsent.revoke();
          _clearSensitive();
        },
      ),
      if (widget.fingerprintMapping)
        FingerprintMappingControls(
          salt: _useBiometric ? _salt : null,
          output: _output,
          busy: _busy,
          capability: _capability,
          onRetry: _probe,
          onVerify: _verifyMapping,
          verificationMessage: _verificationMessage,
          onCreate: _enroll,
          onImport: () => _captureProfile(false),
          onBackup: _backupFactor,
          onProfile: () => _captureProfile(true),
          onChanged: (value) {
            if (value == _output) return;
            _clearSensitive();
            setState(() {
              _output = value;
              _message = null;
            });
          },
          onSave: _saveMappedKey,
          onClear: _clearSensitive,
        ),
      if (!widget.fingerprintMapping ||
          (_useBiometric && _output == MappingOutput.password))
        ..._passwordControls(),
      if (_message != null)
        Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Semantics(liveRegion: true, child: Text(_message!)),
        ),
      if (_resultProfile != null && _resultProfile != _acknowledgedProfile)
        _backupChoice()
      else
        for (final item in _results.indexed)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    '${derivationText(context, 'result')} ${item.$1 + 1} · ••••••••',
                  ),
                ),
                Flexible(child: _protectedActions(item.$2)),
              ],
            ),
          ),
    ],
  );

  List<Widget> _passwordControls() => [
    _buildForm(),
    const SizedBox(height: 16),
    Wrap(
      spacing: 8,
      runSpacing: 8,
      children: [
        FilledButton.icon(
          key: const ValueKey('derive_passwords'),
          onPressed: _busy || (_useBiometric && !_biometricAvailable)
              ? null
              : _generate,
          icon: const Icon(Icons.key),
          label: Text(derivationText(context, _busy ? 'working' : 'generate')),
        ),
        if (!widget.fingerprintMapping) ...[
          OutlinedButton(
            onPressed: _busy ? null : () => _captureProfile(true),
            child: Text(derivationText(context, 'export')),
          ),
          OutlinedButton(
            onPressed: _busy ? null : () => _captureProfile(false),
            child: Text(derivationText(context, 'import')),
          ),
          TextButton(
            onPressed: _clearSensitive,
            child: Text(derivationText(context, 'clear')),
          ),
        ],
      ],
    ),
  ];
  Widget _backupChoice() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const SizedBox(height: 12),
      Semantics(
        liveRegion: true,
        child: Text(derivationText(context, 'backup_pending')),
      ),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          FilledButton(
            key: const ValueKey('derivation_backup_now'),
            onPressed: _busy ? null : () => _captureProfile(true),
            child: Text(derivationText(context, 'export')),
          ),
          TextButton(
            key: const ValueKey('derivation_skip_backup'),
            onPressed: _busy
                ? null
                : () => setState(() {
                    _acknowledgedProfile = _resultProfile;
                  }),
            child: Text(derivationText(context, 'backup_skip')),
          ),
        ],
      ),
    ],
  );
  Widget _buildForm() => PasswordDerivationForm(
    fields: _fields,
    busy: _busy,
    shortInput: _short,
    masterInput: _master,
    useMaster: _useMaster,
    useBiometric: _useBiometric,
    capability: _capability,
    onRetry: _probe,
    showBiometricControls: !widget.fingerprintMapping,
    algorithm: _algorithm,
    cascade: _cascade,
    requiredClasses: _classes,
    memoryKib: _memory,
    iterations: _iterations,
    parallelism: _parallelism,
    onChanged: _changed,
    onCapture: _capture,
    onMaster: (v) {
      setState(() {
        _useMaster = v;
        _discardResults();
      });
      if (!v) _master.clear();
    },
    onAlgorithm: (v) => setState(() {
      _algorithm = v;
      _discardResults();
    }),
    onCascade: (v) => setState(() {
      _cascade = v;
      _discardResults();
    }),
    onClasses: (v) => setState(() {
      _classes = v;
      _discardResults();
    }),
    onKdf: (v) => setState(() {
      _memory = v;
      _iterations = v == 65536
          ? 3
          : v == 131072
          ? 4
          : 6;
      _parallelism = 4;
      _discardResults();
    }),
    onEnroll: _enroll,
    onRestore: _restoreFactor,
    onBackupFactor: _backupFactor,
  );
}

extension _FingerprintMappingActions on _PasswordDerivationPanelState {
  String get _reason => widget.fingerprintMapping
      ? mappingText(context, 'reason')
      : derivationText(context, 'biometric_reason');

  Future<void> _verifyMapping() => _run(() async {
    final salt = _salt;
    final epoch = _epoch;
    if (salt == null ||
        !_useBiometric ||
        !_biometricAvailable ||
        !_current(epoch)) {
      return;
    }
    if (!await _input.ensureMemoryProtection(
          context: context,
          argon2MemoryKib: 0,
          knownCredentialBytes: 43,
        ) ||
        !mounted ||
        !_current(epoch)) {
      return;
    }
    final factor = await _biometrics.unlock(
      salt,
      mappingText(context, 'verify'),
    );
    // Verification is a real read of this profile's binding. No authorization
    // or factor is carried over to another action.
    factor?.dispose();
    if (!mounted || !_current(epoch)) return;
    _update(
      () => _verificationMessage = factor == null
          ? derivationText(context, 'operation_failed')
          : mappingText(context, 'verified'),
    );
  }, verifying: true);

  void _biometryFailed(BiometryIssue issue, bool verifying) {
    if (!mounted || !_prompts.hostReady) return;
    _update(() {
      if (issue == BiometryIssue.lockedOut ||
          issue == BiometryIssue.notEnrolled ||
          issue == BiometryIssue.unavailable) {
        _probeId++;
        _capability = DerivationBiometricCapability(
          _capability?.method ?? DerivationBiometry.system,
          issue: issue,
        );
      } else if (verifying) {
        _verificationMessage = biometryIssueText(context, issue);
      } else {
        _message = biometryIssueText(context, issue);
      }
    });
  }

  Future<void> _saveMappedKey() => _run(() async {
    final salt = _salt;
    final exporter = _exporter;
    final epoch = _epoch;
    if (exporter == null ||
        salt == null ||
        !_useBiometric ||
        !_biometricAvailable ||
        !_current(epoch)) {
      return;
    }
    final mode = switch (_output) {
      MappingOutput.raw => FingerprintKeyMode.raw,
      MappingOutput.combined => FingerprintKeyMode.combined,
      MappingOutput.password => throw StateError('Wrong output mode.'),
    };
    if (!await confirmMappingExport(context, _output) ||
        !mounted ||
        !_current(epoch)) {
      return;
    }
    final outcome = await exporter.run(
      context: context,
      mode: mode,
      salt: salt,
      input: _input,
      backend: _backend,
      biometrics: _biometrics,
      isCurrent: () => _current(epoch),
      pickerForTesting: widget.savePickerForTesting,
    );
    if (!mounted) return;
    if (outcome == ToolboxPickerSaveOutcome.indeterminate) {
      _update(
        () => _message = cryptoToolText(
          context,
          'toolbox.crypto.common.export_indeterminate',
        ),
      );
    } else if (outcome == ToolboxPickerSaveOutcome.committed &&
        _current(epoch)) {
      _update(() => _message = mappingText(context, 'saved'));
    }
  });
}

extension _PasswordDerivationActions on _PasswordDerivationPanelState {
  PasswordDerivationProfile _profile({bool? biometric}) {
    _salt ??= base64Url
        .encode(CryptoNative.randomBytes(32))
        .replaceAll('=', '');
    StrictUtf8Validation.encodedLength(
      _fields['alphabet']!.text,
      maximumBytes: 1024,
    );
    StrictUtf8Validation.encodedLength(
      _fields['exclude']!.text,
      maximumBytes: 1024,
    );
    final excluded = _fields['exclude']!.text.runes.toSet();
    final profile = PasswordDerivationProfile(
      salt: _salt!,
      purpose: _fields['purpose']!.text,
      account: _fields['account']!.text,
      revision: int.tryParse(_fields['revision']!.text) ?? 0,
      length: int.tryParse(_fields['length']!.text) ?? 0,
      alphabet: String.fromCharCodes(
        _fields['alphabet']!.text.runes
            .where((c) => !excluded.contains(c))
            .toSet(),
      ),
      requiredClasses: _classes,
      useMaster: _useMaster,
      useBiometric: biometric ?? _useBiometric,
      stages: stagesFor(
        _algorithm,
        cascade: _cascade,
      ).map((s) => s.nativeAlgorithm.id).toList(),
      memoryKib: _memory,
      iterations: _iterations,
      parallelism: _parallelism,
    );
    profile.validate();
    return profile;
  }

  void _loadProfile(PasswordDerivationProfile profile) {
    profile.validate();
    _salt = profile.salt;
    _fields['purpose']!.text = profile.purpose;
    _fields['account']!.text = profile.account;
    _fields['revision']!.text = '${profile.revision}';
    _fields['length']!.text = '${profile.length}';
    _fields['alphabet']!.text = profile.alphabet;
    _fields['exclude']!.clear();
    _classes = profile.requiredClasses;
    _useMaster = profile.useMaster;
    _useBiometric = profile.useBiometric;
    _memory = profile.memoryKib;
    _iterations = profile.iterations;
    _parallelism = profile.parallelism;
    _algorithm = ToolboxCryptoAlgorithm.customCascade;
    _cascade = profile.stages
        .map(
          (id) => ToolboxCryptoCascadeCipher.values.firstWhere(
            (c) =>
                stagesFor(
                  ToolboxCryptoAlgorithm.customCascade,
                  cascade: [c],
                ).single.nativeAlgorithm.id ==
                id,
          ),
        )
        .toList();
  }

  Future<void> _run(
    Future<void> Function() action, {
    bool verifying = false,
  }) async {
    if (_busy) return;
    final generation = _actionGeneration;
    _update(() {
      _busy = true;
      _message = null;
      _verificationMessage = null;
    });
    try {
      await action();
    } on PasswordDerivationCancelled {
      return;
    } on DerivationBiometricException catch (error) {
      if (generation != _actionGeneration) return;
      _biometryFailed(error.issue, verifying);
    } on Object catch (error) {
      if (mounted && generation == _actionGeneration) {
        _update(
          () => _message =
              error is CryptoNativeException && error.isMemoryLockUnavailable
              ? cryptoToolText(
                  context,
                  'toolbox.crypto.secure_input.error.memory_protection',
                )
              : derivationText(context, 'operation_failed'),
        );
      }
    } finally {
      if (mounted) _update(() => _busy = false);
    }
  }

  Future<void> _capture(bool master) => _run(() async {
    await (master ? _master : _short).capture(
      () => _input.prompt(
        context: context,
        argon2MemoryKib: 0,
        confirmation: false,
        allowEmpty: false,
        minimumUnicodeScalars: 1,
        purpose: NativeCryptoCredentialPurpose.keyDerivation,
        warnIfWeak: master,
      ),
    );
  });

  Future<void> _generate() => _run(() async {
    final profile = _profile();
    if ((widget.fingerprintMapping && !profile.useBiometric) ||
        (profile.useBiometric && !_biometricAvailable)) {
      throw const FormatException('Required binding is unavailable.');
    }
    final count = int.tryParse(_fields['count']!.text) ?? 0;
    if (!_short.configured ||
        _useMaster && !_master.configured ||
        count < 1 ||
        count > PasswordDerivationProfile.maximumBatch) {
      throw const FormatException('Missing or invalid inputs.');
    }
    if (!await _input.ensureMemoryProtection(
          context: context,
          argon2MemoryKib: _memory,
          knownCredentialBytes: [
            _short.selectedBytes ?? 0,
            if (_useMaster) _master.selectedBytes ?? 0,
          ].reduce((a, b) => a > b ? a : b),
        ) ||
        !mounted ||
        !_prompts.hostReady) {
      return;
    }
    _discardResults();
    final epoch = _epoch;
    final short = _track(_short.duplicateSelection().credential!);
    CryptoNativeCredentialHandle? master, factor;
    try {
      if (_useMaster) master = _track(_master.duplicateSelection().credential!);
      if (_useBiometric) {
        factor = await _biometrics.unlock(
          profile.salt,
          derivationText(context, 'biometric_reason'),
        );
        if (factor == null) {
          if (mounted && _epoch == epoch) {
            _update(
              () => _message = derivationText(context, 'operation_failed'),
            );
          }
          return;
        }
      }
      if (factor != null) _track(factor);
      if (!mounted || epoch != _epoch) return;
      final results = await _backend.derive(
        profile: profile,
        shortCredential: short,
        masterCredential: master,
        biometricCredential: factor,
        count: count,
      );
      if (!mounted || epoch != _epoch || !_prompts.hostReady) {
        for (final result in results) {
          result.dispose();
        }
        return;
      }
      _update(() {
        _results = results;
        _resultProfile = profile.encode();
      });
    } finally {
      _release(short);
      _release(master);
      _release(factor);
    }
  });

  PasswordDerivationProfile _backupProfile() {
    if (!widget.fingerprintMapping || _output == MappingOutput.password) {
      return _profile();
    }
    final confirmed = _acknowledgedProfile ?? widget.initialProfile?.encode();
    if (confirmed == null) return _profile();
    final profile = PasswordDerivationProfile.decode(confirmed);
    if (profile.salt != _salt || !profile.useBiometric) {
      throw const FormatException('Mapping changed.');
    }
    try {
      if (_profile().encode() == confirmed) return profile;
    } on Object {
      // Incomplete password settings are not part of the confirmed mapping.
    }
    _update(
      () => _message = derivationText(context, 'backup_confirmed_profile'),
    );
    return profile;
  }

  Future<void> _captureProfile(bool exporting) => _run(() async {
    final epoch = _epoch;
    final text = await showDerivationPublicDataDialog(
      context,
      value: exporting ? _backupProfile().encode() : null,
    );
    if (text == null || !mounted || epoch != _epoch) return;
    if (exporting) {
      _update(() => _acknowledgedProfile = text);
      return;
    }
    final decoded = jsonDecode(text);
    final profile = PasswordDerivationProfile.decode(
      decoded is Map && decoded.containsKey('profile')
          ? jsonEncode(decoded['profile'])
          : text,
    );
    if (widget.fingerprintMapping && !profile.useBiometric) {
      _update(() => _message = mappingText(context, 'invalid'));
      return;
    }
    var rebind = false;
    if (decoded is Map<String, dynamic> && decoded.containsKey('recovery')) {
      if (!profile.useBiometric) {
        throw const FormatException('Profile mismatch.');
      }
      final choice = await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          title: Text(derivationText(dialog, 'import')),
          content: Text(derivationText(dialog, 'choose_restore')),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog),
              child: Text(MaterialLocalizations.of(dialog).cancelButtonLabel),
            ),
            OutlinedButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: Text(derivationText(dialog, 'profile_only')),
            ),
            FilledButton(
              onPressed: _biometricAvailable
                  ? () => Navigator.pop(dialog, true)
                  : null,
              child: Text(derivationText(dialog, 'restore_factor')),
            ),
          ],
        ),
      );
      if (!mounted || choice == null || epoch != _epoch) return;
      rebind = choice;
    }
    _input.memoryConsent.clearWorkspace();
    _short.clear();
    _master.clear();
    _update(() {
      _discardResults();
      _loadProfile(profile);
      _acknowledgedProfile = profile.encode();
      if (profile.useBiometric) {
        _message = derivationText(context, 'profile_loaded');
      }
    });
    // Clearing old credentials and adopting a profile advances the epoch.
    // The restore belongs to the new profile, with no await between them.
    if (rebind && mounted && decoded is Map<String, dynamic>) {
      await _restoreFromBackup(profile, decoded, _epoch);
    }
  });

  Future<bool> _showRecovery(
    PasswordDerivationProfile profile,
    CryptoNativeCredentialHandle factor,
  ) async {
    final recovery = _backend.exportRecovery(factor, profile.salt);
    _track(recovery.recoveryKey);
    final epoch = _epoch;
    try {
      final accepted = await showDerivationPublicDataDialog(
        context,
        value: jsonEncode({
          'profile': profile.toJson(),
          'recovery': jsonDecode(recovery.envelope),
        }),
        protectedKeyActions: _protectedActions(
          recovery.recoveryKey,
          recovery: true,
        ),
      );
      return accepted != null && mounted && epoch == _epoch;
    } finally {
      _release(recovery.recoveryKey);
    }
  }

  Future<void> _enroll() => _run(() async {
    if (widget.fingerprintMapping) {
      if (!_biometricAvailable || _useBiometric) return;
      // Never reuse an abandoned backup's salt with another random factor.
      _salt = null;
    }
    final profile = _profile(biometric: true);
    final epoch = _epoch;
    if (!await _input.ensureMemoryProtection(
          context: context,
          knownCredentialBytes: 43,
          argon2MemoryKib: 0,
        ) ||
        !mounted ||
        !_current(epoch)) {
      return;
    }
    final factor = _track(_backend.randomSecret());
    try {
      if (!await _showRecovery(profile, factor) ||
          !mounted ||
          epoch != _epoch) {
        return;
      }
      final accepted = await _biometrics.enroll(profile.salt, factor, _reason);
      if (!accepted) throw const FormatException('Binding not accepted.');
      if (mounted && epoch == _epoch) {
        _update(() {
          _useBiometric = true;
          _acknowledgedProfile = profile.encode();
          _discardResults();
        });
      }
    } finally {
      _release(factor);
    }
  });

  Future<void> _backupFactor() => _run(() async {
    final profile = _backupProfile();
    final epoch = _epoch;
    final factor = await _biometrics.unlock(
      profile.salt,
      derivationText(context, 'backup_factor'),
    );
    if (factor == null) {
      if (mounted && _epoch == epoch) {
        _update(() => _message = derivationText(context, 'operation_failed'));
      }
      return;
    }
    _track(factor);
    try {
      if (mounted && epoch == _epoch) await _showRecovery(profile, factor);
    } finally {
      _release(factor);
    }
  });

  Future<void> _restoreFactor() => _run(() async {
    final profile = _profile();
    final epoch = _epoch;
    final text = await showDerivationPublicDataDialog(context);
    if (text == null || !mounted || epoch != _epoch) return;
    await _restoreFromBackup(
      profile,
      jsonDecode(text) as Map<String, dynamic>,
      epoch,
    );
  });

  Future<void> _restoreFromBackup(
    PasswordDerivationProfile profile,
    Map<String, dynamic> backup,
    int epoch,
  ) async {
    if (!mounted ||
        _epoch != epoch ||
        !_biometricAvailable ||
        !_prompts.hostReady) {
      return;
    }
    final saved = PasswordDerivationProfile.decode(
      jsonEncode(backup['profile']),
    );
    if (saved.salt != profile.salt ||
        !saved.useBiometric ||
        !profile.useBiometric ||
        backup['recovery'] is! Map) {
      throw const FormatException('Profile mismatch.');
    }
    final credential = await _input.prompt(
      context: context,
      argon2MemoryKib: 0,
      confirmation: false,
      allowEmpty: false,
      minimumUnicodeScalars: 43,
    );
    if (credential.credential != null) _track(credential.credential!);
    try {
      if (!credential.accepted ||
          credential.credential == null ||
          !mounted ||
          epoch != _epoch) {
        return;
      }
      final factor = _track(
        _backend.restoreRecovery(
          recoveryKey: credential.credential!,
          profileSalt: profile.salt,
          envelope: jsonEncode(backup['recovery']),
        ),
      );
      try {
        final accepted = await _biometrics.restore(
          profile.salt,
          factor,
          derivationText(context, 'restore_factor'),
        );
        if (!accepted) {
          throw const FormatException('Binding not accepted.');
        }
        if (mounted && epoch == _epoch) {
          _update(() => _message = derivationText(context, 'restored'));
        }
      } finally {
        _release(factor);
      }
    } finally {
      _release(credential.credential);
    }
  }
}

extension _PasswordDerivationSecretActions on _PasswordDerivationPanelState {
  Widget _protectedActions(
    CryptoNativeCredentialHandle handle, {
    bool recovery = false,
  }) {
    final epoch = _epoch;
    return Wrap(
      spacing: 8,
      children: [
        TextButton.icon(
          icon: const Icon(Icons.visibility_outlined),
          label: Text(
            derivationText(context, recovery ? 'show_recovery' : 'reveal'),
          ),
          onPressed: () => _reveal(handle, recovery, epoch),
        ),
        TextButton.icon(
          icon: const Icon(Icons.copy),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.derivation.copy_secret',
              params: {'seconds': _clipboard.effectiveTtl.inSeconds},
            ),
          ),
          onPressed: () => _copy(handle, epoch),
        ),
      ],
    );
  }

  bool _current(int epoch) => mounted && epoch == _epoch && _prompts.hostReady;

  void _actionFailed(int epoch) {
    if (_current(epoch)) {
      _update(() => _message = derivationText(context, 'operation_failed'));
    }
  }

  Future<void> _reveal(
    CryptoNativeCredentialHandle handle,
    bool recovery,
    int epoch,
  ) async {
    if (!_current(epoch)) return;
    try {
      final result = await _secrets.revealCredential(
        handle,
        ToolboxSecureSecretReveal(
          title: derivationText(context, recovery ? 'recovery_key' : 'result'),
          dismissLabel: derivationText(context, 'close'),
          maximumDuration: const Duration(seconds: 30),
        ),
      );
      if (!result.completed) _actionFailed(epoch);
    } on Object {
      _actionFailed(epoch);
    }
  }

  Future<void> _copy(CryptoNativeCredentialHandle handle, int epoch) async {
    if (!_current(epoch)) return;
    try {
      final grant = await _clipboard.authorizeHandleOnlyCopy(
        context: context,
        contentClass: ToolboxClipboardContentClass.credential,
        ttl: _clipboard.ttl,
        isCurrent: () => _current(epoch),
      );
      if (grant == null || !_current(epoch)) return;
      final result = await _secrets
          .copyCredentialToClipboardWithExitAuthorization(
            handle,
            authorization: grant,
          );
      if (result.status ==
          ToolboxSecureSecretActionStatus.clipboardUnconfirmed) {
        if (_current(epoch)) {
          _update(
            () => _message = cryptoToolText(
              context,
              'toolbox.crypto.clipboard.cleanup_unconfirmed',
            ),
          );
        }
      } else if (!result.completed) {
        _actionFailed(epoch);
      }
    } on Object {
      _actionFailed(epoch);
    }
  }
}
