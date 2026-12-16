import 'package:flutter/material.dart';

final class PasswordVaultV1AddRecordButton extends StatelessWidget {
  const PasswordVaultV1AddRecordButton({
    required this.label,
    required this.onPressed,
    super.key,
  });

  final String label;
  final VoidCallback? onPressed;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return FloatingActionButton.extended(
      heroTag: 'password-vault-v1-add',
      onPressed: onPressed,
      backgroundColor: colors.primary,
      foregroundColor: colors.onPrimary,
      icon: const Icon(Icons.add_rounded),
      label: Text(label),
    );
  }
}
