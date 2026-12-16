import 'package:flutter/material.dart';

import '../../services/crypto_native/crypto_native.dart';
import 'native_crypto_credential_coordinator.dart';

/// Owns one optional platform-native credential handle for a visible form.
///
/// The controller never exposes plaintext. Callers receive only duplicated
/// Rust handles for individual operations and must dispose those duplicates.
final class NativeCredentialInputController extends ChangeNotifier {
  CryptoNativeCredentialHandle? _credential;
  bool _configured = false;
  bool _busy = false;
  bool _disposed = false;
  int _epoch = 0;

  bool get configured => _configured;

  int? get selectedBytes => _credential?.utf8Length;

  /// Monotonic identity of the current selection and any in-flight replace.
  /// Sensitive operation snapshots use this instead of a configured boolean,
  /// so replacing credential A with B invalidates every duplicate of A.
  int get selectionGeneration => _epoch;

  bool get busy => _busy;

  Future<bool> capture(
    Future<NativeCryptoCredentialResult> Function() prompt,
  ) async {
    _requireActive();
    if (_busy) {
      return false;
    }
    final operationEpoch = ++_epoch;
    _busy = true;
    notifyListeners();
    NativeCryptoCredentialResult? result;
    try {
      result = await prompt();
      if (_disposed || operationEpoch != _epoch) {
        result.dispose();
        return false;
      }
      if (!result.accepted) {
        result.dispose();
        return false;
      }
      final previous = _credential;
      _credential = result.credential;
      _configured = true;
      previous?.dispose();
      return true;
    } finally {
      if (!_disposed && operationEpoch == _epoch) {
        _busy = false;
        notifyListeners();
      }
    }
  }

  Future<bool> captureRequiredHandle(
    Future<CryptoNativeCredentialHandle?> Function() prompt,
  ) {
    return capture(() async {
      final credential = await prompt();
      return credential == null
          ? const NativeCryptoCredentialResult.cancelled()
          : NativeCryptoCredentialResult.accepted(credential);
    });
  }

  NativeCryptoCredentialResult duplicateSelection() {
    _requireActive();
    if (!_configured) {
      throw StateError('No native credential has been configured.');
    }
    return NativeCryptoCredentialResult.accepted(_credential?.duplicate());
  }

  void clear() {
    _requireActive();
    _epoch += 1;
    final previous = _credential;
    _credential = null;
    final changed = _configured || _busy;
    _configured = false;
    _busy = false;
    previous?.dispose();
    if (changed) {
      notifyListeners();
    }
  }

  void _requireActive() {
    if (_disposed) {
      throw StateError('Native credential input controller is disposed.');
    }
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    _epoch += 1;
    _credential?.dispose();
    _credential = null;
    _configured = false;
    _busy = false;
    super.dispose();
  }
}

/// An actionable native-credential control that never embeds a Flutter text
/// editor and never receives plaintext password data.
final class NativeCredentialInputField extends StatelessWidget {
  const NativeCredentialInputField({
    required this.controlId,
    required this.controller,
    required this.title,
    required this.helperText,
    required this.inputLabel,
    required this.replaceLabel,
    required this.configuredLabel,
    required this.clearTooltip,
    required this.onCapture,
    this.onCleared,
    this.enabled = true,
    super.key,
  });

  final String controlId;
  final NativeCredentialInputController controller;
  final String title;
  final String helperText;
  final String inputLabel;
  final String replaceLabel;
  final String configuredLabel;
  final String clearTooltip;
  final Future<void> Function() onCapture;
  final VoidCallback? onCleared;
  final bool enabled;

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: controller,
      builder: (context, _) {
        final canInteract = enabled && !controller.busy;
        final colorScheme = Theme.of(context).colorScheme;
        return Container(
          key: ValueKey<String>(controlId),
          width: double.infinity,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: controller.configured
                ? colorScheme.primaryContainer.withValues(alpha: 0.28)
                : colorScheme.surfaceContainerLow,
            borderRadius: BorderRadius.circular(12),
            border: Border.all(
              color: controller.configured
                  ? colorScheme.primary.withValues(alpha: 0.45)
                  : colorScheme.outlineVariant,
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Icon(
                    controller.configured
                        ? Icons.enhanced_encryption_rounded
                        : Icons.password_rounded,
                    color: controller.configured
                        ? colorScheme.primary
                        : colorScheme.onSurfaceVariant,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          title,
                          style: Theme.of(context).textTheme.titleSmall,
                        ),
                        const SizedBox(height: 3),
                        Text(
                          controller.configured ? configuredLabel : helperText,
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                alignment: WrapAlignment.end,
                children: <Widget>[
                  OutlinedButton.icon(
                    key: ValueKey<String>('${controlId}_input_button'),
                    onPressed: canInteract ? onCapture : null,
                    icon: controller.busy
                        ? const SizedBox.square(
                            dimension: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Icon(Icons.keyboard_rounded),
                    label: Text(
                      controller.configured ? replaceLabel : inputLabel,
                    ),
                  ),
                  if (controller.configured)
                    IconButton.filledTonal(
                      key: ValueKey<String>('${controlId}_clear_button'),
                      tooltip: clearTooltip,
                      onPressed: canInteract
                          ? () {
                              controller.clear();
                              onCleared?.call();
                            }
                          : null,
                      icon: const Icon(Icons.key_off_rounded),
                    ),
                ],
              ),
            ],
          ),
        );
      },
    );
  }
}
