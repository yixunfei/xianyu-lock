import 'dart:ui' as ui;

import 'package:flutter/material.dart';

import 'password_derivation_panel.dart';

import '../../../services/toolbox_crypto_extra_service.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import '../../pages/toolbox/toolbox_ui_tokens.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';

String _friendlyPasswordGeneratorError(BuildContext context, Object error) {
  if (error is ToolboxCryptoExtraException) {
    return error.message;
  }
  return cryptoToolText(
    context,
    'toolbox.crypto.error.operation_failed_redacted',
  );
}

const Color _passwordGeneratorAccent = Color(0xFF5E6B2D);
const int _passwordGeneratorMaxNumericFieldCodeUnits = 16;

Widget buildPasswordGeneratorPageForTesting({
  ToolboxCryptoExtraService? service,
  ToolboxCryptoPasswordMode initialMode = ToolboxCryptoPasswordMode.password,
}) {
  return PasswordGeneratorPage(service: service, initialMode: initialMode);
}

class PasswordGeneratorPage extends StatefulWidget {
  const PasswordGeneratorPage({
    this.service,
    this.initialMode = ToolboxCryptoPasswordMode.password,
    super.key,
  });

  final ToolboxCryptoExtraService? service;
  final ToolboxCryptoPasswordMode initialMode;

  @override
  State<PasswordGeneratorPage> createState() => _PasswordGeneratorPageState();
}

class _PasswordGeneratorPageState extends State<PasswordGeneratorPage>
    with WidgetsBindingObserver {
  late final ToolboxCryptoExtraService _service;
  late final TextEditingController _lengthController;
  late final TextEditingController _batchCountController;
  late final TextEditingController _customCharsetController;
  late final TextEditingController _excludeCharactersController;
  late final TextEditingController _wordCountController;
  late final TextEditingController _separatorController;

  late ToolboxCryptoPasswordMode _mode;
  final SensitiveClipboardCoordinator _clipboardClearer =
      SensitiveClipboardCoordinator();
  bool _includeLowercase = true;
  bool _includeUppercase = true;
  bool _includeDigits = true;
  bool _includeSymbols = true;
  bool _capitalizeWords = false;
  bool _appendNumber = true;
  List<ToolboxCryptoPasswordResult> _results =
      const <ToolboxCryptoPasswordResult>[];
  String? _statusMessage;
  String? _error;
  bool _generating = false;
  int _sensitiveEpoch = 0;
  bool _appResumed = true;

  @override
  void initState() {
    super.initState();
    _service = widget.service ?? ToolboxCryptoExtraService();
    _mode = widget.initialMode;
    _lengthController = TextEditingController(text: '24');
    _batchCountController = TextEditingController(text: '5');
    _customCharsetController = TextEditingController();
    _excludeCharactersController = TextEditingController(
      text: ToolboxCryptoExtraService.defaultPasswordExcludedCharacters,
    );
    _wordCountController = TextEditingController(
      text: ToolboxCryptoExtraService.defaultPassphraseWordCount.toString(),
    );
    _separatorController = TextEditingController(text: '-');
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    super.didChangeAppLifecycleState(state);
    _appResumed = state == AppLifecycleState.resumed;
    if (state != AppLifecycleState.resumed) {
      _clearSensitiveStateForBoundary();
    }
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    super.didChangeViewFocus(event);
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    if (event.state != ui.ViewFocusState.focused) {
      _clearSensitiveStateForBoundary();
    }
  }

  void _clearSensitiveStateForBoundary() {
    _clipboardClearer.invalidatePendingFlows();
    if (mounted) {
      setState(_resetResultState);
    } else {
      _resetResultState();
    }
  }

  void _updatePasswordGeneratorUi(VoidCallback update) {
    if (mounted) {
      setState(update);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _clipboardClearer.dispose();
    _lengthController.dispose();
    _batchCountController.dispose();
    _customCharsetController.dispose();
    _excludeCharactersController.dispose();
    _wordCountController.dispose();
    _separatorController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      title: cryptoToolText(context, 'toolbox.crypto.password.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.password.subtitle'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildStageCard(context),
          const SizedBox(height: 14),
          _buildModePanel(context),
          const SizedBox(height: 14),
          if (_mode == ToolboxCryptoPasswordMode.derivation)
            const PasswordDerivationPanel()
          else ...<Widget>[
            _mode == ToolboxCryptoPasswordMode.password
                ? _buildPasswordOptionsPanel(context)
                : _buildPassphraseOptionsPanel(context),
            const SizedBox(height: 14),
            _buildActionButton(context),
            const SizedBox(height: 14),
            _buildResultPanel(context),
          ],
        ],
      ),
    );
  }
}

extension _PasswordGeneratorOptionPanels on _PasswordGeneratorPageState {
  Widget _buildStageCard(BuildContext context) {
    final firstResult = _results.isEmpty ? null : _results.first;
    final colorScheme = Theme.of(context).colorScheme;
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      color: colorScheme.surfaceContainerLowest,
      borderColor: _passwordGeneratorAccent.withValues(alpha: 0.22),
      shadowColor: _passwordGeneratorAccent,
      shadowOpacity: 0.06,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildStageHeader(context, firstResult),
          const SizedBox(height: 12),
          _buildStagePills(context),
          if (_statusMessage != null || _error != null) ...<Widget>[
            const SizedBox(height: 12),
            CryptoStatusBlock(
              message: _error ?? _statusMessage ?? '',
              accent: _passwordGeneratorAccent,
              isError: _error != null,
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildStageHeader(
    BuildContext context,
    ToolboxCryptoPasswordResult? firstResult,
  ) {
    final theme = Theme.of(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(
          width: 48,
          height: 48,
          decoration: BoxDecoration(
            color: _passwordGeneratorAccent.withValues(alpha: 0.14),
            borderRadius: BorderRadius.circular(16),
            border: Border.all(
              color: _passwordGeneratorAccent.withValues(alpha: 0.22),
            ),
          ),
          child: const Icon(
            Icons.password_rounded,
            color: _passwordGeneratorAccent,
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                cryptoToolText(context, 'toolbox.crypto.password.stage_title'),
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w800,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                firstResult == null
                    ? cryptoToolText(
                        context,
                        'toolbox.crypto.password.stage_empty',
                      )
                    : cryptoToolText(
                        context,
                        'toolbox.crypto.password.stage_ready',
                        params: <String, Object?>{
                          'count': _results.length.toString(),
                          'entropy': firstResult.entropyBits.toStringAsFixed(1),
                        },
                      ),
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                  height: 1.35,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildStagePills(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        ToolboxInfoPill(
          text: cryptoToolText(
            context,
            _mode == ToolboxCryptoPasswordMode.derivation
                ? 'toolbox.crypto.derivation.title'
                : _mode == ToolboxCryptoPasswordMode.password
                ? 'toolbox.crypto.password.mode_password'
                : 'toolbox.crypto.password.mode_passphrase',
          ),
          accent: _passwordGeneratorAccent,
          backgroundColor: _passwordGeneratorAccent.withValues(alpha: 0.08),
        ),
        ToolboxInfoPill(
          text: cryptoToolText(context, 'toolbox.crypto.password.chip_offline'),
          accent: _passwordGeneratorAccent,
          backgroundColor: _passwordGeneratorAccent.withValues(alpha: 0.08),
        ),
        ToolboxInfoPill(
          text: cryptoToolText(
            context,
            _mode == ToolboxCryptoPasswordMode.derivation
                ? 'toolbox.crypto.derivation.chip_no_saved_passwords'
                : 'toolbox.crypto.password.chip_no_storage',
          ),
          accent: _passwordGeneratorAccent,
          backgroundColor: _passwordGeneratorAccent.withValues(alpha: 0.08),
        ),
      ],
    );
  }

  Widget _buildModePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.password.mode_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.password.mode_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxCryptoPasswordMode>(
          label: cryptoToolText(context, 'toolbox.crypto.file.mode_label'),
          value: _mode,
          options: const <CryptoToolOption<ToolboxCryptoPasswordMode>>[
            CryptoToolOption<ToolboxCryptoPasswordMode>(
              value: ToolboxCryptoPasswordMode.password,
              labelKey: 'toolbox.crypto.password.mode_password',
            ),
            CryptoToolOption<ToolboxCryptoPasswordMode>(
              value: ToolboxCryptoPasswordMode.passphrase,
              labelKey: 'toolbox.crypto.password.mode_passphrase',
            ),
            CryptoToolOption<ToolboxCryptoPasswordMode>(
              value: ToolboxCryptoPasswordMode.derivation,
              labelKey: 'toolbox.crypto.derivation.title',
            ),
          ],
          onChanged: (value) {
            _updatePasswordGeneratorUi(() {
              _mode = value;
              _resetResultState();
            });
          },
        ),
      ],
    );
  }

  Widget _buildPasswordOptionsPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.password.options_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.password.options_subtitle',
      ),
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('password_generator_length_field'),
          controller: _lengthController,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password.length_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.password.length_helper',
            ),
          ),
          onChanged: (_) => _updatePasswordGeneratorUi(_resetResultState),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('password_generator_batch_field'),
          controller: _batchCountController,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password.batch_count_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.password.batch_count_helper',
            ),
          ),
          onChanged: (_) => _updatePasswordGeneratorUi(_resetResultState),
        ),
        const SizedBox(height: 10),
        ..._buildPasswordCharacterOptions(context),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>(
            'password_generator_custom_charset_field',
          ),
          controller: _customCharsetController,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password.custom_charset_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.password.custom_charset_helper',
            ),
          ),
          onChanged: (_) => _updatePasswordGeneratorUi(_resetResultState),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>(
            'password_generator_excluded_characters_field',
          ),
          controller: _excludeCharactersController,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password.exclude_charset_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.password.exclude_charset_helper',
            ),
          ),
          onChanged: (_) => _updatePasswordGeneratorUi(_resetResultState),
        ),
      ],
    );
  }

  List<Widget> _buildPasswordCharacterOptions(BuildContext context) {
    return <Widget>[
      _buildCheckbox(
        context,
        value: _includeLowercase,
        keyName: 'toolbox.crypto.password.include_lowercase',
        onChanged: (value) => _updatePasswordGeneratorUi(() {
          _includeLowercase = value;
          _resetResultState();
        }),
      ),
      _buildCheckbox(
        context,
        value: _includeUppercase,
        keyName: 'toolbox.crypto.password.include_uppercase',
        onChanged: (value) => _updatePasswordGeneratorUi(() {
          _includeUppercase = value;
          _resetResultState();
        }),
      ),
      _buildCheckbox(
        context,
        value: _includeDigits,
        keyName: 'toolbox.crypto.password.include_digits',
        onChanged: (value) => _updatePasswordGeneratorUi(() {
          _includeDigits = value;
          _resetResultState();
        }),
      ),
      _buildCheckbox(
        context,
        value: _includeSymbols,
        keyName: 'toolbox.crypto.password.include_symbols',
        onChanged: (value) => _updatePasswordGeneratorUi(() {
          _includeSymbols = value;
          _resetResultState();
        }),
      ),
    ];
  }

  Widget _buildPassphraseOptionsPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.password.passphrase_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.password.passphrase_subtitle',
      ),
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('password_generator_word_count_field'),
          controller: _wordCountController,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password.word_count_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.password.word_count_helper',
            ),
          ),
          onChanged: (_) => _updatePasswordGeneratorUi(_resetResultState),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey<String>('password_generator_separator_field'),
          controller: _separatorController,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.password.separator_label',
            ),
          ),
          onChanged: (_) => _updatePasswordGeneratorUi(_resetResultState),
        ),
        const SizedBox(height: 10),
        _buildCheckbox(
          context,
          value: _capitalizeWords,
          keyName: 'toolbox.crypto.password.capitalize_words',
          onChanged: (value) => _updatePasswordGeneratorUi(() {
            _capitalizeWords = value;
            _resetResultState();
          }),
        ),
        _buildCheckbox(
          context,
          value: _appendNumber,
          keyName: 'toolbox.crypto.password.append_number',
          onChanged: (value) => _updatePasswordGeneratorUi(() {
            _appendNumber = value;
            _resetResultState();
          }),
        ),
      ],
    );
  }

  Widget _buildCheckbox(
    BuildContext context, {
    required bool value,
    required String keyName,
    required ValueChanged<bool> onChanged,
  }) {
    return Material(
      color: Colors.transparent,
      child: CheckboxListTile(
        key: ValueKey<String>('password_generator_option_$keyName'),
        contentPadding: EdgeInsets.zero,
        value: value,
        onChanged: (newValue) => onChanged(newValue ?? false),
        title: Text(cryptoToolText(context, keyName)),
        controlAffinity: ListTileControlAffinity.leading,
      ),
    );
  }
}

extension _PasswordGeneratorResultPanels on _PasswordGeneratorPageState {
  Widget _buildActionButton(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_mode == ToolboxCryptoPasswordMode.password) ...[
          FilledButton.tonalIcon(
            key: const ValueKey('password_generator_generate_one'),
            onPressed: _generating ? null : () => _generate(single: true),
            icon: const Icon(Icons.key_rounded),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.password.generate_one'),
            ),
          ),
          const SizedBox(height: 8),
        ],
        FilledButton.icon(
          key: const ValueKey<String>('password_generator_generate_button'),
          onPressed: _generating ? null : _generate,
          icon: const Icon(Icons.casino_rounded),
          label: Text(
            cryptoToolText(
              context,
              _mode == ToolboxCryptoPasswordMode.password
                  ? 'toolbox.crypto.password.generate_batch'
                  : 'toolbox.crypto.password.generate',
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildResultPanel(BuildContext context) {
    final results = _results;
    final firstResult = results.isEmpty ? null : results.first;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.password.result_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.password.result_subtitle',
      ),
      children: <Widget>[
        if (firstResult == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password.no_result'),
            ),
          )
        else ...<Widget>[
          _buildGeneratedResultsPreview(context, results, firstResult),
          const SizedBox(height: 12),
          _buildResultActions(context, results),
        ],
      ],
    );
  }

  Widget _buildGeneratedResultsPreview(
    BuildContext context,
    List<ToolboxCryptoPasswordResult> results,
    ToolboxCryptoPasswordResult firstResult,
  ) {
    return CryptoToolPreviewFrame(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          for (var index = 0; index < results.length; index += 1) ...[
            if (index > 0) const Divider(height: 24),
            Row(
              children: <Widget>[
                Expanded(
                  child: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password.result_item_label',
                      params: <String, Object?>{
                        'index': (index + 1).toString(),
                      },
                    ),
                    style: Theme.of(context).textTheme.labelSmall?.copyWith(
                      color: _passwordGeneratorAccent,
                      fontWeight: FontWeight.w800,
                      letterSpacing: 0,
                    ),
                  ),
                ),
                IconButton.filledTonal(
                  tooltip: cryptoToolText(
                    context,
                    'toolbox.crypto.password.copy_item',
                  ),
                  onPressed: () => _copyText(results[index].value),
                  icon: const Icon(Icons.copy_rounded),
                ),
              ],
            ),
            const SizedBox(height: 6),
            CipherVaultSensitiveText(
              results[index].value,
              style: Theme.of(context).textTheme.titleMedium
                  ?.copyWith(fontWeight: FontWeight.w800, letterSpacing: 0),
            ),
          ],
          const SizedBox(height: 12),
          CryptoMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.password.generated_count_label',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.password.generated_count_value',
              params: <String, Object?>{'count': results.length.toString()},
            ),
          ),
          CryptoMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.password.entropy_label',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.password.entropy_value',
              params: <String, Object?>{
                'bits': firstResult.entropyBits.toStringAsFixed(1),
              },
            ),
          ),
          CryptoMetricRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.password.symbol_space_label',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.password.symbol_space_value',
              params: <String, Object?>{
                'count': firstResult.symbolSpace.toString(),
              },
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildResultActions(
    BuildContext context,
    List<ToolboxCryptoPasswordResult> results,
  ) {
    return Row(
      children: <Widget>[
        Expanded(
          child: OutlinedButton.icon(
            onPressed: () =>
                _copyText(results.map((result) => result.value).join('\n')),
            icon: const Icon(Icons.copy_rounded),
            label: Text(
              cryptoToolText(
                context,
                results.length == 1
                    ? 'toolbox.crypto.password.copy'
                    : 'toolbox.crypto.password.copy_all',
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        IconButton.filledTonal(
          tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
          onPressed: _clearResult,
          icon: const Icon(Icons.delete_sweep_rounded),
        ),
      ],
    );
  }
}

extension _PasswordGeneratorOperations on _PasswordGeneratorPageState {
  Future<void> _generate({bool single = false}) async {
    if (_generating) {
      return;
    }
    final operationEpoch = _sensitiveEpoch;
    _updatePasswordGeneratorUi(() {
      _generating = true;
      _error = null;
    });
    try {
      final request = _prepareGenerationRequest(single);
      final accepted = await _confirmGenerationRisksIfNeeded(request.risks);
      if (!accepted ||
          !mounted ||
          operationEpoch != _sensitiveEpoch ||
          !_appResumed) {
        return;
      }
      // This is the first point at which random generation is authorized. The
      // request closure captured the exact validated values shown for review.
      final results = request.generate();
      _updatePasswordGeneratorUi(() {
        _results = results;
        _statusMessage =
            _entropyWarning(results.first) ??
            cryptoToolText(
              context,
              'toolbox.crypto.password.generate_success',
              params: <String, Object?>{'count': results.length.toString()},
            );
        _error = null;
      });
    } catch (error) {
      if (!mounted) {
        return;
      }
      _updatePasswordGeneratorUi(() {
        _error = cryptoToolText(
          context,
          'toolbox.crypto.password.generate_failed',
          params: <String, Object?>{
            'error': _passwordGeneratorErrorText(error),
          },
        );
        _statusMessage = null;
      });
    } finally {
      if (mounted) {
        _updatePasswordGeneratorUi(() => _generating = false);
      }
    }
  }

  _PasswordGeneratorPreparedRequest _prepareGenerationRequest(bool single) {
    return _mode == ToolboxCryptoPasswordMode.password
        ? _preparePasswordGenerationRequest(single)
        : _preparePassphraseGenerationRequest();
  }

  _PasswordGeneratorPreparedRequest _preparePasswordGenerationRequest(
    bool single,
  ) {
    final length = _parseAsciiIntegerField(
      _lengthController.text,
      fieldKey: 'toolbox.crypto.password.length_label',
      minimum: ToolboxCryptoExtraService.minPasswordLength,
      maximum: ToolboxCryptoExtraService.maxPasswordLength,
    );
    final count = single
        ? 1
        : _parseAsciiIntegerField(
            _batchCountController.text,
            fieldKey: 'toolbox.crypto.password.batch_count_label',
            minimum: 1,
            maximum: ToolboxCryptoExtraService.maxPasswordBatchCount,
          );
    final customCharacterSet = _customCharsetController.text;
    final excludedCharacters = _excludeCharactersController.text;
    final includeLowercase = _includeLowercase;
    final includeUppercase = _includeUppercase;
    final includeDigits = _includeDigits;
    final includeSymbols = _includeSymbols;
    final estimate = _service.estimatePasswordGeneration(
      count: count,
      length: length,
      includeLowercase: includeLowercase,
      includeUppercase: includeUppercase,
      includeDigits: includeDigits,
      includeSymbols: includeSymbols,
      customCharacterSet: customCharacterSet,
      excludedCharacters: excludedCharacters,
    );
    final risks = <_PasswordGeneratorRisk>[];
    if (estimate.entropyBits <
        ToolboxCryptoExtraService.recommendedPasswordEntropyBits) {
      risks.add(
        _PasswordGeneratorRisk(
          key: 'toolbox.crypto.password.risk_detail_entropy',
          params: <String, Object?>{
            'bits': estimate.entropyBits.toStringAsFixed(1),
            'target': ToolboxCryptoExtraService.recommendedPasswordEntropyBits
                .toStringAsFixed(0),
          },
        ),
      );
    }
    if (length < ToolboxCryptoExtraService.recommendedMinPasswordLength) {
      risks.add(
        _PasswordGeneratorRisk(
          key: 'toolbox.crypto.password.risk_detail_short_length',
          params: <String, Object?>{'length': length.toString()},
        ),
      );
    }
    if (estimate.symbolSpace <
        ToolboxCryptoExtraService.recommendedMinPasswordSymbolSpace) {
      risks.add(
        _PasswordGeneratorRisk(
          key: 'toolbox.crypto.password.risk_detail_small_pool',
          params: <String, Object?>{'count': estimate.symbolSpace.toString()},
        ),
      );
    }
    if (count > ToolboxCryptoExtraService.recommendedMaxPasswordBatchCount) {
      risks.add(
        _PasswordGeneratorRisk(
          key: 'toolbox.crypto.password.risk_detail_large_batch',
          params: <String, Object?>{
            'count': count.toString(),
            'recommended': ToolboxCryptoExtraService
                .recommendedMaxPasswordBatchCount
                .toString(),
          },
        ),
      );
    }
    return _PasswordGeneratorPreparedRequest(
      risks: risks,
      generate: () => _service.generatePasswords(
        count: count,
        length: length,
        includeLowercase: includeLowercase,
        includeUppercase: includeUppercase,
        includeDigits: includeDigits,
        includeSymbols: includeSymbols,
        customCharacterSet: customCharacterSet,
        excludedCharacters: excludedCharacters,
      ),
    );
  }

  _PasswordGeneratorPreparedRequest _preparePassphraseGenerationRequest() {
    final wordCount = _parseAsciiIntegerField(
      _wordCountController.text,
      fieldKey: 'toolbox.crypto.password.word_count_label',
      minimum: ToolboxCryptoExtraService.minPassphraseWordCount,
      maximum: ToolboxCryptoExtraService.maxPassphraseWordCount,
    );
    final separator = _separatorController.text;
    final capitalizeWords = _capitalizeWords;
    final appendNumber = _appendNumber;
    final estimate = _service.estimatePassphraseGeneration(
      wordCount: wordCount,
      separator: separator,
      appendNumber: appendNumber,
    );
    final risks = <_PasswordGeneratorRisk>[];
    if (estimate.entropyBits <
        ToolboxCryptoExtraService.recommendedPassphraseEntropyBits) {
      risks.add(
        _PasswordGeneratorRisk(
          key: 'toolbox.crypto.password.risk_detail_entropy',
          params: <String, Object?>{
            'bits': estimate.entropyBits.toStringAsFixed(1),
            'target': ToolboxCryptoExtraService.recommendedPassphraseEntropyBits
                .toStringAsFixed(0),
          },
        ),
      );
    }
    if (wordCount < ToolboxCryptoExtraService.defaultPassphraseWordCount) {
      risks.add(
        _PasswordGeneratorRisk(
          key: 'toolbox.crypto.password.risk_detail_low_word_count',
          params: <String, Object?>{'count': wordCount.toString()},
        ),
      );
      if (_isPredictableSeparator(separator)) {
        risks.add(
          const _PasswordGeneratorRisk(
            key: 'toolbox.crypto.password.risk_detail_separator_predictable',
          ),
        );
      }
    }
    return _PasswordGeneratorPreparedRequest(
      risks: risks,
      generate: () => <ToolboxCryptoPasswordResult>[
        _service.generatePassphrase(
          wordCount: wordCount,
          separator: separator,
          capitalizeWords: capitalizeWords,
          appendNumber: appendNumber,
        ),
      ],
    );
  }

  int _parseAsciiIntegerField(
    String raw, {
    required String fieldKey,
    required int minimum,
    required int maximum,
  }) {
    if (raw.length > _passwordGeneratorMaxNumericFieldCodeUnits) {
      throw _PasswordGeneratorUiException(
        key: 'toolbox.crypto.password.error_invalid_number',
        params: <String, Object?>{'field': cryptoToolText(context, fieldKey)},
      );
    }
    // trim() is intentionally after the O(1) hostile-paste bound. The bounded
    // result must contain ASCII digits only; there is no fallback or clamp.
    final value = raw.trim();
    if (value.isEmpty) {
      throw _PasswordGeneratorUiException(
        key: 'toolbox.crypto.password.error_invalid_number',
        params: <String, Object?>{'field': cryptoToolText(context, fieldKey)},
      );
    }
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      if (codeUnit < 0x30 || codeUnit > 0x39) {
        throw _PasswordGeneratorUiException(
          key: 'toolbox.crypto.password.error_invalid_number',
          params: <String, Object?>{'field': cryptoToolText(context, fieldKey)},
        );
      }
    }
    final parsed = int.tryParse(value);
    if (parsed == null || parsed < minimum || parsed > maximum) {
      throw _PasswordGeneratorUiException(
        key: 'toolbox.crypto.password.error_invalid_number',
        params: <String, Object?>{'field': cryptoToolText(context, fieldKey)},
      );
    }
    return parsed;
  }

  bool _isPredictableSeparator(String separator) {
    if (separator.isEmpty) {
      return true;
    }
    int? first;
    var count = 0;
    // Resource validation already bounded the string and rejected malformed
    // UTF-16 before this rune iteration.
    for (final scalar in separator.runes) {
      first ??= scalar;
      count += 1;
      if (scalar != first || count > 1) {
        return false;
      }
    }
    return true;
  }

  String _passwordGeneratorErrorText(Object error) {
    if (error is _PasswordGeneratorUiException) {
      return cryptoToolText(context, error.key, params: error.params);
    }
    if (error is ToolboxCryptoPasswordInputException) {
      if (error.issue == ToolboxCryptoPasswordTextIssue.emptyPool) {
        return cryptoToolText(
          context,
          'toolbox.crypto.password.error_empty_pool',
        );
      }
      final field = error.field;
      if (field != null) {
        final fieldName = cryptoToolText(context, _passwordTextFieldKey(field));
        if (error.issue == ToolboxCryptoPasswordTextIssue.malformedUnicode) {
          return cryptoToolText(
            context,
            'toolbox.crypto.password.error_invalid_unicode',
            params: <String, Object?>{'field': fieldName},
          );
        }
        return cryptoToolText(
          context,
          'toolbox.crypto.password.error_resource_text_too_large',
          params: <String, Object?>{
            'field': fieldName,
            'max': _passwordTextFieldMaximum(field).toString(),
          },
        );
      }
    }
    return _friendlyPasswordGeneratorError(context, error);
  }

  String _passwordTextFieldKey(ToolboxCryptoPasswordTextField field) {
    return switch (field) {
      ToolboxCryptoPasswordTextField.customCharacterSet =>
        'toolbox.crypto.password.custom_charset_label',
      ToolboxCryptoPasswordTextField.excludedCharacters =>
        'toolbox.crypto.password.exclude_charset_label',
      ToolboxCryptoPasswordTextField.separator =>
        'toolbox.crypto.password.separator_label',
    };
  }

  int _passwordTextFieldMaximum(ToolboxCryptoPasswordTextField field) {
    return switch (field) {
      ToolboxCryptoPasswordTextField.customCharacterSet =>
        ToolboxCryptoExtraService.maxPasswordCustomCharacterSetUtf8Bytes,
      ToolboxCryptoPasswordTextField.excludedCharacters =>
        ToolboxCryptoExtraService.maxPasswordExcludedCharactersUtf8Bytes,
      ToolboxCryptoPasswordTextField.separator =>
        ToolboxCryptoExtraService.maxPassphraseSeparatorUtf8Bytes,
    };
  }

  Future<void> _copyText(String text) async {
    final operationEpoch = _sensitiveEpoch;
    final copied = await _clipboardClearer.copyWithConsent(
      context: context,
      text: text,
      contentClass: ToolboxClipboardContentClass.credential,
      isCurrent: () => mounted && operationEpoch == _sensitiveEpoch,
    );
    if (!copied || !mounted || operationEpoch != _sensitiveEpoch) {
      return;
    }
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.common.sensitive_clipboard_copied',
            params: <String, Object?>{
              'seconds': _clipboardClearer.lastCopySeconds.toString(),
            },
          ),
        ),
      ),
    );
  }
}

extension _PasswordGeneratorRiskOperations on _PasswordGeneratorPageState {
  Future<bool> _confirmGenerationRisksIfNeeded(
    List<_PasswordGeneratorRisk> risks,
  ) async {
    if (risks.isEmpty) {
      return true;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => PopScope(
        canPop: false,
        child: AlertDialog(
          key: const ValueKey<String>('password_generator_risk_dialog'),
          title: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password.risk_review_title',
            ),
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password.risk_review_body',
                  ),
                ),
                const SizedBox(height: 12),
                for (final risk in risks) ...<Widget>[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      const Padding(
                        padding: EdgeInsets.only(top: 2),
                        child: Icon(
                          Icons.warning_amber_rounded,
                          size: 20,
                          color: _passwordGeneratorAccent,
                        ),
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          cryptoToolText(
                            context,
                            risk.key,
                            params: risk.params,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 10),
                ],
              ],
            ),
          ),
          actions: <Widget>[
            TextButton(
              key: const ValueKey<String>('password_generator_risk_edit'),
              style: TextButton.styleFrom(
                minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
              ),
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password.risk_review_edit',
                ),
              ),
            ),
            FilledButton(
              key: const ValueKey<String>('password_generator_risk_continue'),
              style: FilledButton.styleFrom(
                minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
              ),
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.password.risk_review_continue',
                ),
              ),
            ),
          ],
        ),
      ),
    );
    return confirmed ?? false;
  }

  double _recommendedEntropyBitsForMode(ToolboxCryptoPasswordMode mode) =>
      mode == ToolboxCryptoPasswordMode.passphrase
      ? ToolboxCryptoExtraService.recommendedPassphraseEntropyBits
      : ToolboxCryptoExtraService.recommendedPasswordEntropyBits;

  String? _entropyWarning(ToolboxCryptoPasswordResult result) {
    final target = _recommendedEntropyBitsForMode(result.mode);
    if (result.entropyBits >= target) {
      return null;
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.password.low_entropy_warning',
      params: <String, Object?>{
        'bits': result.entropyBits.toStringAsFixed(1),
        'target': target.toStringAsFixed(0),
      },
    );
  }

  void _clearResult() {
    _updatePasswordGeneratorUi(_resetResultState);
  }

  void _resetResultState() {
    _sensitiveEpoch += 1;
    _clipboardClearer.invalidatePendingFlows();
    _results = const <ToolboxCryptoPasswordResult>[];
    _statusMessage = null;
    _error = null;
  }
}

class _PasswordGeneratorPreparedRequest {
  const _PasswordGeneratorPreparedRequest({
    required this.risks,
    required this.generate,
  });

  final List<_PasswordGeneratorRisk> risks;
  final List<ToolboxCryptoPasswordResult> Function() generate;
}

class _PasswordGeneratorRisk {
  const _PasswordGeneratorRisk({
    required this.key,
    this.params = const <String, Object?>{},
  });

  final String key;
  final Map<String, Object?> params;
}

class _PasswordGeneratorUiException implements Exception {
  const _PasswordGeneratorUiException({
    required this.key,
    this.params = const <String, Object?>{},
  });

  final String key;
  final Map<String, Object?> params;
}
