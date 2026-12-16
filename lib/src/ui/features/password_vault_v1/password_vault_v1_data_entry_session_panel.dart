import 'package:flutter/material.dart';

import '../../shared/crypto_tool_widgets.dart';

final class PasswordVaultV1DataEntrySessionPanel extends StatelessWidget {
  const PasswordVaultV1DataEntrySessionPanel({
    required this.active,
    required this.remaining,
    required this.enabled,
    required this.onStart,
    required this.onEnd,
    super.key,
  });

  final bool active;
  final Duration remaining;
  final bool enabled;
  final VoidCallback onStart;
  final VoidCallback onEnd;

  @override
  Widget build(BuildContext context) {
    final totalSeconds = (remaining.inMilliseconds + 999) ~/ 1000;
    final minutes = totalSeconds ~/ 60;
    final seconds = totalSeconds.remainder(60);
    final time = '$minutes:${seconds.toString().padLeft(2, '0')}';
    final colors = Theme.of(context).colorScheme;
    return DecoratedBox(
      decoration: BoxDecoration(
        color: active ? colors.tertiaryContainer : colors.surfaceContainerLow,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          children: <Widget>[
            Icon(active ? Icons.timer_outlined : Icons.playlist_add_rounded),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    cryptoToolText(
                      context,
                      active
                          ? 'toolbox.crypto.password_vault.v1_data_entry_active'
                          : 'toolbox.crypto.password_vault.v1_data_entry_inactive',
                      params: active ? <String, Object?>{'time': time} : null,
                    ),
                    style: Theme.of(context).textTheme.titleSmall
                        ?.copyWith(fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.password_vault.v1_data_entry_summary',
                    ),
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
            const SizedBox(width: 10),
            IconButton.filledTonal(
              key: ValueKey<String>(
                active
                    ? 'password_vault_v1_data_entry_end'
                    : 'password_vault_v1_data_entry_start',
              ),
              tooltip: cryptoToolText(
                context,
                active
                    ? 'toolbox.crypto.password_vault.v1_data_entry_end'
                    : 'toolbox.crypto.password_vault.v1_data_entry_start',
              ),
              onPressed: enabled ? (active ? onEnd : onStart) : null,
              icon: Icon(
                active ? Icons.stop_rounded : Icons.play_arrow_rounded,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
