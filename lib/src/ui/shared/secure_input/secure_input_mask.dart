import 'package:flutter/material.dart';

final class SecureInputMask extends StatelessWidget {
  const SecureInputMask({
    required this.hasInput,
    this.privacyHardened = true,
    super.key,
  });

  final bool hasInput;
  final bool privacyHardened;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final visual = Container(
      height: 58,
      width: double.infinity,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest,
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(8),
      ),
      child: AnimatedContainer(
        key: ValueKey<bool>(hasInput),
        duration: const Duration(milliseconds: 120),
        curve: Curves.easeOut,
        width: 56,
        height: 30,
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: hasInput ? scheme.primaryContainer : Colors.transparent,
          border: Border.all(
            color: hasInput ? scheme.primary : scheme.outlineVariant,
          ),
          borderRadius: BorderRadius.circular(6),
        ),
        child: Icon(
          Icons.password_rounded,
          key: const ValueKey<String>('secure_input_presence_indicator'),
          size: 20,
          color: hasInput ? scheme.onPrimaryContainer : scheme.onSurfaceVariant,
        ),
      ),
    );
    if (privacyHardened) {
      return ExcludeSemantics(child: visual);
    }
    return Semantics(
      textField: true,
      readOnly: true,
      obscured: true,
      child: ExcludeSemantics(child: visual),
    );
  }
}
