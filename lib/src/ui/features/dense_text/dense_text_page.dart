import 'dart:convert';
import 'dart:ui' show ViewFocusEvent, ViewFocusState;

import 'package:flutter/material.dart';

import '../../../features/dense_text/application/dense_text_service.dart';
import '../../../features/dense_text/domain/dense_text_models.dart';
import '../../../features/dense_text/domain/dense_text_crypto_options.dart';
import '../../../features/dense_text/infrastructure/dense_text_codec.dart';
import '../../../features/dense_text/infrastructure/native_dense_text_service.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_native_prompt_interaction.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../pages/toolbox_crypto_security/toolbox_security_work_admission.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/sensitive_ui_operation_epoch.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import 'dense_text_panels.dart';
import 'dense_text_crypto_controls.dart';
import '../../shared/complex_cascade_notice_coordinator.dart';

class DenseTextPage extends StatefulWidget {
  const DenseTextPage({
    super.key,
    this.service = const NativeDenseTextService(),
    this.promptForTesting,
  });
  final DenseTextService service;
  final Future<ToolboxSecureSecretResult> Function()? promptForTesting;

  @override
  State<DenseTextPage> createState() => _DenseTextPageState();
}

class _DenseTextPageState extends State<DenseTextPage>
    with WidgetsBindingObserver {
  final _input = TextEditingController();
  final _cover = TextEditingController();
  final _clipboard = SensitiveClipboardCoordinator();
  final _prompt = ToolboxNativePromptInteractionCoordinator();
  final _picker = createCryptoPickerInteractionCoordinator();
  final _promptBoundary = ToolboxNativePromptSoftBoundaryGuard();
  final _pickerBoundary = ToolboxPickerSoftBoundaryGuard();
  late final _secrets = ToolboxSecureSecretService(
    promptInteractionCoordinator: _prompt,
  );
  DenseTextEncoding _encoding = DenseTextEncoding.invisible;
  DenseTextOperation _operation = DenseTextOperation.encryptAndHide;
  DenseTextCryptoOptions _cryptoOptions = const DenseTextCryptoOptions();
  bool get _decode => _operation.extracts;
  bool _busy = false;
  int _generation = 0;
  DenseTextResult? _result;
  String? _status;
  ToolboxSecurityWorkCancellationToken? _cancellation;
  static int _operationId = 0;

  String _t(String key, [Map<String, Object?> params = const {}]) =>
      cryptoToolText(context, 'toolbox.crypto.dense_text.$key', params: params);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _prompt.updateLifecycle(nativePromptHostLifecycle(lifecycle));
      _picker.updateLifecycle(
        ToolboxPickerHostLifecycle.values.byName(lifecycle.name),
      );
    }
  }

  @override
  void dispose() {
    _generation++;
    _cancellation?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    _input.dispose();
    _cover.dispose();
    _clipboard.dispose();
    _promptBoundary.dispose();
    _pickerBoundary.dispose();
    _prompt.dispose();
    _picker.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _prompt.updateLifecycle(nativePromptHostLifecycle(state));
    _picker.updateLifecycle(
      ToolboxPickerHostLifecycle.values.byName(state.name),
    );
    if (state == AppLifecycleState.resumed) return;
    final preserve =
        preserveSensitiveUiForNativePromptLifecycle(
          state: state,
          coordinator: _prompt,
          guard: _promptBoundary,
          shouldClearAfterAbandonment: _shouldClearAfterAbandonment,
          onAbandoned: _clearOnBlur,
        ) ||
        preserveSensitiveUiForPickerLifecycle(
          state: state,
          guard: _pickerBoundary,
          coordinators: [_picker],
          shouldClearAfterAbandonment: _shouldClearAfterAbandonment,
          onAbandoned: _clearOnBlur,
        );
    if (!preserve) _clear(revokeClipboard: state == AppLifecycleState.detached);
  }

  @override
  void didChangeViewFocus(ViewFocusEvent event) {
    if (!mounted || event.viewId != View.of(context).viewId) return;
    final focused = event.state == ViewFocusState.focused;
    _prompt.updateViewFocused(focused);
    _picker.updateViewFocused(focused);
    if (focused) return;
    final preserve =
        preserveSensitiveUiForNativePromptFocus(
          focused: focused,
          coordinator: _prompt,
          guard: _promptBoundary,
          shouldClearAfterAbandonment: _shouldClearAfterAbandonment,
          onAbandoned: _clearOnBlur,
        ) ||
        preserveSensitiveUiForPickerFocus(
          focused: focused,
          guard: _pickerBoundary,
          coordinators: [_picker],
          shouldClearAfterAbandonment: _shouldClearAfterAbandonment,
          onAbandoned: _clearOnBlur,
        );
    if (!preserve) _clearOnBlur();
  }

  bool _shouldClearAfterAbandonment() =>
      mounted &&
      !_prompt.hostReady &&
      !_picker.hostReady &&
      !_promptBoundary.hasControlledBoundary(_prompt) &&
      !_pickerBoundary.hasControlledBoundary([_picker]);

  void _clearOnBlur() => _clear(revokeClipboard: false);

  void _clear({bool revokeClipboard = true}) {
    if (!mounted) return;
    RetainedToolCleanup.discardEditorHistory(context);
    _generation++;
    _cancellation?.cancel();
    _input.clear();
    if (revokeClipboard) {
      _clipboard.clear();
    } else {
      // Switching to the paste destination must not revoke a committed lease.
      _clipboard.invalidatePendingFlows();
    }
    _cover.clear();
    setState(() {
      _result = null;
      _status = null;
    });
  }

  bool _current(int generation) => mounted && generation == _generation;

  void _changed() => setState(() {
    _result = null;
    _status = null;
  });

  Future<void> _run() async {
    if (_busy) return;
    final generation = ++_generation;
    final cancellation = ToolboxSecurityWorkCancellationToken();
    _cancellation = cancellation;
    CryptoNativeCredentialHandle? credential;
    setState(() {
      _busy = true;
      _result = null;
      _status = null;
    });
    try {
      DenseTextLimits.textBytes(_input.text, _operation.maximumInputBytes);
      if (!_decode && _encoding == DenseTextEncoding.invisible) {
        DenseTextCodec.validateCover(_cover.text);
      }
      if (_operation == DenseTextOperation.encryptAndHide &&
          !await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
            context,
            algorithm: _cryptoOptions.algorithm,
            customCascade: _cryptoOptions.cascade,
          )) {
        return;
      }
      if (!_current(generation)) return;
      if (_operation.needsCredential) {
        final response =
            await (widget.promptForTesting?.call() ??
                _secrets.promptCredential(_keyPrompt()));
        credential = response.credential;
        if (!_current(generation) ||
            response.status == ToolboxSecureSecretStatus.cancelled) {
          return;
        }
        if (response.status != ToolboxSecureSecretStatus.accepted ||
            credential == null) {
          throw const DenseTextException(DenseTextFailure.unavailable);
        }
      }
      final ownedCredential = credential;
      final input = _input.text;
      final cover = _cover.text;
      final operation = _operation;
      final options = _cryptoOptions;
      final kdfBytes = !operation.needsCredential
          ? 0
          : operation.extracts
          ? ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes
          : options.strength.argon2WorkingMemoryBytes;
      final encoding = _encoding;
      final result = await toolboxSecurityWorkAdmissionController.schedule(
        spec: ToolboxSecurityWorkSpec(
          operationId: 'dense-text-${_operationId++}',
          estimatedAdditionalPeakBytes: kdfBytes + 96 * 1024 * 1024,
          memoryHardBytes: kdfBytes,
          cpuSlots: 1,
        ),
        cancellationToken: cancellation,
        body: () => widget.service.transform(
          operation: operation,
          options: options,
          input: input,
          cover: cover,
          encoding: encoding,
          credential: ownedCredential,
        ),
      );
      if (_current(generation)) setState(() => _result = result);
    } on ToolboxSecurityWorkCancelledException {
      // Invalidated results never reappear after leaving or clearing the page.
    } catch (error) {
      if (_current(generation)) _showError(error);
    } finally {
      credential?.dispose();
      if (identical(_cancellation, cancellation)) _cancellation = null;
      if (mounted) setState(() => _busy = false);
    }
  }

  ToolboxSecureSecretPrompt _keyPrompt() => ToolboxSecureSecretPrompt(
    title: _t('key_title'),
    message: _t('key_message'),
    confirmLabel: _t('run'),
    cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
    invalidLabel: _t('error_empty'),
    maximumUtf8Bytes: 1024,
  );

  void _showError(Object error) {
    final key = error is DenseTextException
        ? 'error_${error.failure.name}'
        : 'error_unavailable';
    setState(() => _status = _t(key));
  }

  Future<void> _import({bool cover = false}) async {
    if (_busy) return;
    final generation = ++_generation;
    setState(() {
      _busy = true;
      _status = null;
    });
    CryptoPickedFile? file;
    try {
      file = await pickCryptoFilePurposeBound(
        interactionCoordinator: _picker,
        purpose: 'dense-text-import',
        maxBytes: cover
            ? DenseTextLimits.coverBytes
            : _operation.maximumInputBytes,
        allowedExtensions: const ['txt'],
      );
      if (file == null || !_current(generation)) return;
      // The decoder already consumes one optional TXT encoding signature.
      final value = utf8.decode(file.bytes);
      (cover ? _cover : _input).text = value;
      _changed();
    } on FormatException {
      if (_current(generation)) {
        _showError(const DenseTextException(DenseTextFailure.malformed));
      }
    } catch (error) {
      if (_current(generation)) _showError(error);
    } finally {
      wipeCryptoBytes(file?.bytes);
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _copy() async {
    final result = _result;
    if (_busy || result == null) return;
    final generation = _generation;
    setState(() => _busy = true);
    try {
      final copied = await _clipboard.copyWithConsent(
        context: context,
        text: result.text,
        contentClass: result.operation == DenseTextOperation.extractAndDecrypt
            ? ToolboxClipboardContentClass.recoveredPlaintext
            : ToolboxClipboardContentClass.encryptedEnvelope,
        isCurrent: () => _current(generation),
      );
      if (copied && _current(generation)) {
        setState(() => _status = _t('copied'));
      }
    } catch (error) {
      if (_current(generation)) _showError(error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _save() async {
    final result = _result;
    if (_busy || result == null) return;
    final generation = _generation;
    setState(() => _busy = true);
    final bytes = utf8.encode(result.text);
    try {
      final name = _decode
          ? 'dense_text_decoded.txt'
          : 'dense_text_encoded.txt';
      final saved = await saveCryptoBytesPurposeBound(
        interactionCoordinator: _picker,
        useAndroidDocumentSave: true,
        purpose: 'dense-text-export',
        dialogTitle: _t('export'),
        fileName: name,
        extension: 'txt',
        bytes: bytes,
        fallbackSegments: const ['cipher_vault', 'dense_text'],
        fallbackFileName: name,
        isCurrent: () => _current(generation),
      );
      if (!_current(generation)) return;
      final key = switch (saved.outcome) {
        ToolboxPickerSaveOutcome.committed => 'saved',
        ToolboxPickerSaveOutcome.indeterminate => 'save_uncertain',
        ToolboxPickerSaveOutcome.cancelledBeforeCommit => null,
      };
      if (key != null) setState(() => _status = _t(key));
    } catch (error) {
      if (_current(generation)) _showError(error);
    } finally {
      wipeCryptoBytes(bytes);
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => CipherVaultToolPage(
    clearOnRetainedBlur: _clearOnBlur,
    title: _t('title'),
    subtitle: _t('subtitle'),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DenseTextNotice(text: _t('warning')),
        const SizedBox(height: 16),
        _options(),
        if (_operation == DenseTextOperation.encryptAndHide)
          _buildCryptoControls(),
        const SizedBox(height: 16),
        if (!_decode && _encoding == DenseTextEncoding.invisible) ...[
          DenseTextInput(
            controller: _cover,
            label: _t('cover'),
            enabled: !_busy,
            maximumBytes: DenseTextLimits.coverBytes,
            onChanged: _changed,
            onImport: () => _import(cover: true),
          ),
          const SizedBox(height: 16),
        ],
        DenseTextInput(
          controller: _input,
          label: _t(
            _decode
                ? 'encoded_input'
                : _operation == DenseTextOperation.hideCiphertext
                ? 'cipher_input'
                : 'payload',
          ),
          enabled: !_busy,
          maximumBytes: _operation.maximumInputBytes,
          onChanged: _changed,
          onImport: _import,
        ),
        const SizedBox(height: 16),
        Wrap(
          spacing: 12,
          runSpacing: 8,
          children: [
            FilledButton.icon(
              key: const ValueKey('dense_text_run'),
              onPressed: _busy ? null : _run,
              icon: const Icon(Icons.lock_outline),
              label: Text(_t(_operation.name)),
            ),
            TextButton(
              onPressed: _busy ? null : _clear,
              child: Text(_t('clear')),
            ),
          ],
        ),
        if (_busy) ...[
          const SizedBox(height: 12),
          const LinearProgressIndicator(),
        ],
        if (_status != null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Semantics(liveRegion: true, child: Text(_status!)),
          ),
        if (_result != null) ...[
          const SizedBox(height: 20),
          DenseTextOutput(
            result: _result!,
            decoded: _operation == DenseTextOperation.extractAndDecrypt,
            busy: _busy,
            onCopy: _copy,
            onSave: _save,
          ),
        ],
      ],
    ),
  );

  Widget _buildCryptoControls() => Padding(
    padding: const EdgeInsets.only(top: 16),
    child: DenseTextCryptoControls(
      options: _cryptoOptions,
      enabled: !_busy,
      onChanged: (value) => setState(() {
        _cryptoOptions = value;
        _result = null;
        _status = null;
      }),
    ),
  );

  Widget _options() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: [
          for (final operation in DenseTextOperation.values)
            ChoiceChip(
              label: Text(_t(operation.name)),
              selected: _operation == operation,
              onSelected: _busy
                  ? null
                  : (_) {
                      if (_operation == operation) return;
                      _clear();
                      setState(() => _operation = operation);
                    },
            ),
        ],
      ),
      if (!_decode) ...[
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final encoding in DenseTextEncoding.values)
              ChoiceChip(
                label: Text(_t(encoding.name)),
                selected: _encoding == encoding,
                onSelected: _busy
                    ? null
                    : (_) {
                        setState(() {
                          _encoding = encoding;
                          _result = null;
                          _status = null;
                        });
                      },
              ),
          ],
        ),
        const SizedBox(height: 8),
        Text(_t('${_encoding.name}_detail')),
      ] else
        Text(
          _t(
            _operation == DenseTextOperation.extractCiphertext
                ? 'cipher_extract_notice'
                : 'auto_detect',
          ),
        ),
      if (_operation == DenseTextOperation.hideCiphertext)
        Text(_t('cipher_input_detail')),
    ],
  );
}
