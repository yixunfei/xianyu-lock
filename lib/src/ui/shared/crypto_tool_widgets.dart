import 'package:flutter/material.dart';

import '../../i18n/app_i18n.dart';

String cryptoToolText(
  BuildContext context,
  String key, {
  Map<String, Object?>? params,
}) {
  final i18n = AppI18n(Localizations.localeOf(context).languageCode);
  return i18n.t(key, params: params ?? const <String, Object?>{});
}

/// Keeps paste/select-all editing affordances while excluding actions that
/// can disclose a sensitive input through the platform context menu.
Widget cryptoToolSensitiveTextFieldContextMenuBuilder(
  BuildContext context,
  EditableTextState editableTextState,
) {
  final allowedItems = cryptoToolSensitiveTextFieldContextMenuItems(
    editableTextState.contextMenuButtonItems,
  );
  if (allowedItems.isEmpty) {
    return const SizedBox.shrink();
  }
  return AdaptiveTextSelectionToolbar.buttonItems(
    anchors: editableTextState.contextMenuAnchors,
    buttonItems: allowedItems,
  );
}

List<ContextMenuButtonItem> cryptoToolSensitiveTextFieldContextMenuItems(
  Iterable<ContextMenuButtonItem> items,
) => items
    .where(
      (item) =>
          item.type == ContextMenuButtonType.paste ||
          item.type == ContextMenuButtonType.selectAll,
    )
    .toList(growable: false);

Future<bool> confirmCryptoToolWeakPassphraseRisk(BuildContext context) async {
  if (!context.mounted) {
    return false;
  }
  final confirmed = await showDialog<bool>(
    context: context,
    barrierDismissible: false,
    builder: (dialogContext) => PopScope(
      canPop: false,
      child: AlertDialog(
        key: const ValueKey<String>('crypto_weak_passphrase_dialog'),
        title: Text(
          cryptoToolText(context, 'toolbox.crypto.stego.weak_passphrase_title'),
        ),
        content: SingleChildScrollView(
          child: Text(
            cryptoToolText(context, 'toolbox.crypto.file.risk_weak_passphrase'),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.file.risk_edit'),
            ),
          ),
          FilledButton(
            key: const ValueKey<String>('crypto_weak_passphrase_continue'),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.file.risk_continue'),
            ),
          ),
        ],
      ),
    ),
  );
  return confirmed == true;
}

final class CryptoToolOption<T> {
  const CryptoToolOption({required this.value, required this.labelKey});

  final T value;
  final String labelKey;

  String label(BuildContext context) => cryptoToolText(context, labelKey);
}

Future<void> showCryptoInfoSheet(
  BuildContext context, {
  required String title,
  required String description,
}) async {
  await showModalBottomSheet<void>(
    context: context,
    showDragHandle: true,
    useSafeArea: true,
    isScrollControlled: true,
    builder: (sheetContext) {
      final theme = Theme.of(sheetContext);
      return ConstrainedBox(
        constraints: BoxConstraints(
          maxHeight: MediaQuery.sizeOf(sheetContext).height * 0.72,
        ),
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(20, 0, 20, 24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Expanded(
                    child: Text(
                      title,
                      softWrap: true,
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton(
                    tooltip: MaterialLocalizations.of(sheetContext)
                        .closeButtonTooltip,
                    onPressed: () => Navigator.of(sheetContext).pop(),
                    icon: const Icon(Icons.close_rounded),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              SelectionArea(
                child: Text(
                  description,
                  softWrap: true,
                  style: theme.textTheme.bodyMedium?.copyWith(height: 1.5),
                ),
              ),
            ],
          ),
        ),
      );
    },
  );
}

final class CryptoInfoButton extends StatelessWidget {
  const CryptoInfoButton({
    required this.title,
    required this.description,
    this.iconSize = 19,
    super.key,
  });

  final String title;
  final String description;
  final double iconSize;

  @override
  Widget build(BuildContext context) {
    return IconButton(
      constraints: const BoxConstraints.tightFor(width: 48, height: 48),
      padding: EdgeInsets.zero,
      visualDensity: VisualDensity.standard,
      tooltip:
          '${MaterialLocalizations.of(context).moreButtonTooltip} · $title',
      onPressed: () =>
          showCryptoInfoSheet(context, title: title, description: description),
      icon: Icon(Icons.help_outline_rounded, size: iconSize),
    );
  }
}

final class CryptoInfoTitle extends StatelessWidget {
  const CryptoInfoTitle({
    required this.title,
    required this.description,
    this.style,
    this.trailing,
    super.key,
  });

  final String title;
  final String description;
  final TextStyle? style;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.center,
      children: <Widget>[
        Expanded(
          child: Wrap(
            spacing: 2,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              Text(title, softWrap: true, style: style),
              CryptoInfoButton(title: title, description: description),
            ],
          ),
        ),
        if (trailing != null) ...<Widget>[const SizedBox(width: 8), trailing!],
      ],
    );
  }
}

final class CryptoToolSettingsPanel extends StatelessWidget {
  const CryptoToolSettingsPanel({
    required this.title,
    required this.children,
    this.subtitle,
    this.titleTrailing,
    this.color,
    this.borderColor,
    this.shadowColor,
    this.shadowOpacity = 0.05,
    super.key,
  });

  final String title;
  final String? subtitle;
  final Widget? titleTrailing;
  final List<Widget> children;
  final Color? color;
  final Color? borderColor;
  final Color? shadowColor;
  final double shadowOpacity;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: color ?? theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: borderColor ?? theme.colorScheme.outlineVariant,
        ),
        boxShadow: <BoxShadow>[
          BoxShadow(
            color: (shadowColor ?? Colors.black).withValues(
              alpha: shadowOpacity,
            ),
            blurRadius: 18,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: Material(
        type: MaterialType.transparency,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            if (subtitle == null && titleTrailing == null)
              Text(
                title,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w800,
                ),
              )
            else if (subtitle != null)
              CryptoInfoTitle(
                title: title,
                description: subtitle!,
                trailing: titleTrailing,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w800,
                ),
              )
            else
              Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: <Widget>[
                  Expanded(
                    child: Text(
                      title,
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  titleTrailing!,
                ],
              ),
            const SizedBox(height: 14),
            ...children,
          ],
        ),
      ),
    );
  }
}

final class CryptoToolCollapsibleHeader extends StatelessWidget {
  const CryptoToolCollapsibleHeader({
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.accent,
    required this.expanded,
    required this.onTap,
    super.key,
  });

  final String title;
  final String subtitle;
  final IconData icon;
  final Color accent;
  final bool expanded;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Semantics(
      button: true,
      enabled: onTap != null,
      expanded: expanded,
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          borderRadius: BorderRadius.circular(8),
          onTap: onTap,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 220),
            curve: Curves.easeInOutCubic,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: accent.withValues(alpha: expanded ? 0.12 : 0.07),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: accent.withValues(alpha: expanded ? 0.42 : 0.24),
              ),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: <Widget>[
                Container(
                  width: 36,
                  height: 36,
                  decoration: BoxDecoration(
                    color: accent.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Icon(icon, size: 20, color: accent),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: CryptoInfoTitle(
                    title: title,
                    description: subtitle,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w800,
                      color: colorScheme.onSurface,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  width: 34,
                  height: 34,
                  decoration: BoxDecoration(
                    color: colorScheme.surface.withValues(alpha: 0.82),
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: accent.withValues(alpha: 0.24)),
                  ),
                  child: AnimatedRotation(
                    turns: expanded ? 0.5 : 0,
                    duration: const Duration(milliseconds: 220),
                    curve: Curves.easeInOutCubic,
                    child: Icon(
                      Icons.keyboard_arrow_down_rounded,
                      color: accent,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

final class CryptoToolResponsiveChipWrap extends StatelessWidget {
  const CryptoToolResponsiveChipWrap({
    required this.children,
    this.spacing = 8,
    this.runSpacing = 8,
    super.key,
  });

  final List<Widget> children;
  final double spacing;
  final double runSpacing;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final bounded = constraints.hasBoundedWidth;
        return Wrap(
          spacing: spacing,
          runSpacing: runSpacing,
          children: children
              .map(
                (child) => bounded
                    ? ConstrainedBox(
                        constraints: BoxConstraints(
                          maxWidth: constraints.maxWidth,
                        ),
                        child: child,
                      )
                    : child,
              )
              .toList(growable: false),
        );
      },
    );
  }
}

final class CryptoToolSegmentedField<T> extends StatelessWidget {
  const CryptoToolSegmentedField({
    required this.label,
    required this.value,
    required this.options,
    required this.onChanged,
    this.inlineHelp,
    super.key,
  });

  final String label;
  final String? inlineHelp;
  final T value;
  final List<CryptoToolOption<T>> options;
  final ValueChanged<T>? onChanged;

  @override
  Widget build(BuildContext context) {
    final choices = CryptoToolResponsiveChipWrap(
      children: options
          .map((option) {
            return ChoiceChip(
              selected: option.value == value,
              label: Text(option.label(context), softWrap: true),
              onSelected: onChanged == null
                  ? null
                  : (_) => onChanged!(option.value),
            );
          })
          .toList(growable: false),
    );
    if (inlineHelp case final description?) {
      return Row(
        children: [
          Expanded(
            child: Semantics(container: true, label: label, child: choices),
          ),
          CryptoInfoButton(title: label, description: description),
        ],
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(label, style: Theme.of(context).textTheme.labelLarge),
        const SizedBox(height: 8),
        choices,
      ],
    );
  }
}

final class CryptoToolColorOption {
  const CryptoToolColorOption({required this.color, required this.labelKey});

  final Color color;
  final String labelKey;

  String label(BuildContext context) => cryptoToolText(context, labelKey);
}

final class CryptoToolColorField extends StatelessWidget {
  const CryptoToolColorField({
    required this.label,
    required this.value,
    required this.options,
    required this.onChanged,
    super.key,
  });

  final String label;
  final Color value;
  final List<CryptoToolColorOption> options;
  final ValueChanged<Color> onChanged;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(label, style: theme.textTheme.labelLarge),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: options
              .map((option) {
                final selected = option.color.toARGB32() == value.toARGB32();
                return Tooltip(
                  message: option.label(context),
                  child: InkWell(
                    borderRadius: BorderRadius.circular(999),
                    onTap: () => onChanged(option.color),
                    child: AnimatedContainer(
                      duration: const Duration(milliseconds: 160),
                      width: 44,
                      height: 44,
                      decoration: BoxDecoration(
                        color: option.color,
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: selected
                              ? theme.colorScheme.primary
                              : theme.colorScheme.outlineVariant,
                          width: selected ? 3 : 1,
                        ),
                        boxShadow: <BoxShadow>[
                          if (selected)
                            BoxShadow(
                              color: option.color.withValues(alpha: 0.35),
                              blurRadius: 14,
                              spreadRadius: 1,
                            ),
                        ],
                      ),
                      child: selected
                          ? Icon(
                              Icons.check_rounded,
                              color: option.color.computeLuminance() > 0.5
                                  ? Colors.black
                                  : Colors.white,
                            )
                          : null,
                    ),
                  ),
                );
              })
              .toList(growable: false),
        ),
      ],
    );
  }
}

final class CryptoToolSliderField extends StatelessWidget {
  const CryptoToolSliderField({
    required this.label,
    required this.valueText,
    required this.value,
    required this.min,
    required this.max,
    required this.onChanged,
    this.divisions,
    super.key,
  });

  final String label;
  final String valueText;
  final double value;
  final double min;
  final double max;
  final int? divisions;
  final ValueChanged<double> onChanged;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(child: Text(label, style: theme.textTheme.labelLarge)),
            Text(
              valueText,
              style: theme.textTheme.labelMedium?.copyWith(
                fontWeight: FontWeight.w800,
              ),
            ),
          ],
        ),
        Slider(
          value: value,
          min: min,
          max: max,
          divisions: divisions,
          onChanged: onChanged,
        ),
      ],
    );
  }
}

final class CryptoToolPreviewFrame extends StatelessWidget {
  const CryptoToolPreviewFrame({required this.child, super.key});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerHighest.withValues(alpha: 0.5),
        borderRadius: BorderRadius.circular(22),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Material(type: MaterialType.transparency, child: child),
    );
  }
}

final class CryptoMetricRow extends StatelessWidget {
  const CryptoMetricRow({required this.label, required this.value, super.key});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SizedBox(
            width: 96,
            child: Text(
              label,
              style: theme.textTheme.labelMedium?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              value,
              style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
            ),
          ),
        ],
      ),
    );
  }
}

final class CryptoDigestActions extends StatelessWidget {
  const CryptoDigestActions({
    super.key,
    required this.hex,
    required this.base64,
    required this.copy,
    required this.clear,
  });
  final String hex;
  final String base64;
  final ValueChanged<String>? copy;
  final VoidCallback? clear;
  @override
  Widget build(BuildContext context) => Wrap(
    spacing: 10,
    runSpacing: 8,
    crossAxisAlignment: WrapCrossAlignment.center,
    children: [
      for (final item in [(hex, 'hex'), (base64, 'base64')])
        OutlinedButton.icon(
          key: ValueKey('crypto_digest_copy_${item.$2}'),
          onPressed: copy == null ? null : () => copy!(item.$1),
          icon: const Icon(Icons.copy_rounded),
          label: Text(
            cryptoToolText(context, 'toolbox.crypto.hash.copy_${item.$2}'),
          ),
        ),
      IconButton.filledTonal(
        tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
        onPressed: clear,
        icon: const Icon(Icons.delete_sweep_rounded),
      ),
    ],
  );
}

/// Bring a completed operation or validation error into view without moving
/// keyboard focus, announcing the input, or scrolling on every keystroke.
class CryptoActionFeedback extends StatefulWidget {
  const CryptoActionFeedback({
    super.key,
    required this.message,
    required this.reveal,
    required this.child,
  });
  final String message;
  final bool reveal;
  final Widget child;

  @override
  State<CryptoActionFeedback> createState() => _CryptoActionFeedbackState();
}

class _CryptoActionFeedbackState extends State<CryptoActionFeedback> {
  @override
  void initState() {
    super.initState();
    _reveal();
  }

  @override
  void didUpdateWidget(CryptoActionFeedback oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!oldWidget.reveal || oldWidget.message != widget.message) _reveal();
  }

  void _reveal() {
    if (!widget.reveal) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted ||
          !widget.reveal ||
          ModalRoute.of(context)?.isCurrent == false) {
        return;
      }
      Scrollable.ensureVisible(
        context,
        alignment: 0.16,
        duration: MediaQuery.disableAnimationsOf(context)
            ? Duration.zero
            : const Duration(milliseconds: 180),
        curve: Curves.easeOut,
      );
    });
  }

  @override
  Widget build(BuildContext context) =>
      Semantics(liveRegion: true, child: widget.child);
}

final class CryptoStatusBlock extends StatelessWidget {
  const CryptoStatusBlock({
    required this.message,
    required this.accent,
    this.isError = false,
    this.busy = false,
    super.key,
  });

  final String message;
  final Color accent;
  final bool isError;
  final bool busy;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final color = isError ? theme.colorScheme.error : accent;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (busy && !isError) ...<Widget>[
            LinearProgressIndicator(
              minHeight: 4,
              color: color,
              semanticsLabel: message,
              backgroundColor: color.withValues(alpha: 0.12),
            ),
            const SizedBox(height: 10),
          ],
          Text(
            message,
            style: theme.textTheme.bodySmall?.copyWith(
              color: isError
                  ? theme.colorScheme.error
                  : theme.colorScheme.onSurface,
              height: 1.35,
            ),
          ),
        ],
      ),
    );
  }
}

final class CryptoBusyBodyOverlay extends StatelessWidget {
  const CryptoBusyBodyOverlay({
    required this.message,
    this.accent,
    this.onCancel,
    super.key,
  });

  final String message;
  final Color? accent;
  final VoidCallback? onCancel;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final effectiveAccent = accent ?? theme.colorScheme.primary;
    return Material(
      elevation: 10,
      shadowColor: Colors.black.withValues(alpha: 0.24),
      borderRadius: BorderRadius.circular(16),
      clipBehavior: Clip.antiAlias,
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.all(12),
        color: theme.colorScheme.surface,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            LinearProgressIndicator(
              semanticsLabel: message,
              minHeight: 4,
              color: effectiveAccent,
              backgroundColor: effectiveAccent.withValues(alpha: 0.12),
            ),
            const SizedBox(height: 10),
            Text(
              message,
              softWrap: true,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurface,
                height: 1.35,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 10),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(Icons.security_rounded, size: 18, color: effectiveAccent),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.common.background_cancel_notice',
                    ),
                    softWrap: true,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      height: 1.35,
                    ),
                  ),
                ),
              ],
            ),
            if (onCancel != null) ...<Widget>[
              const SizedBox(height: 10),
              Align(
                alignment: AlignmentDirectional.centerEnd,
                child: OutlinedButton.icon(
                  onPressed: onCancel,
                  icon: const Icon(Icons.close_rounded),
                  label: Text(
                    MaterialLocalizations.of(context).cancelButtonLabel,
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
