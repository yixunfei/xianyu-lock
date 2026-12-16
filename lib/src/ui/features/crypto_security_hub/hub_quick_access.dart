import 'hub_dependencies.dart';
import 'hub_models.dart';

class QuickAccessSection extends StatefulWidget {
  const QuickAccessSection({
    required this.modules,
    required this.onAdd,
    required this.onRemove,
    this.onMove,
    super.key,
  });

  final List<HubModule> modules;
  final VoidCallback onAdd;
  final Future<void> Function(String moduleId) onRemove;
  final Future<void> Function(String, int)? onMove;
  @override
  State<QuickAccessSection> createState() => _QuickAccessState();
}

class _QuickAccessState extends State<QuickAccessSection> {
  bool editing = false;
  List<HubModule> get modules => widget.modules;
  VoidCallback get onAdd => widget.onAdd;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: Text(
                cryptoToolText(context, 'cipher_vault.hub.quick.title'),
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
            if (modules.isNotEmpty)
              IconButton(
                key: const ValueKey('hub_edit_shortcuts'),
                tooltip: editing
                    ? MaterialLocalizations.of(context).okButtonLabel
                    : cryptoToolText(
                        context,
                        'cipher_vault.hub.edit_shortcuts',
                      ),
                onPressed: () => setState(() => editing = !editing),
                icon: Icon(editing ? Icons.done_rounded : Icons.edit_outlined),
              ),
            IconButton.filledTonal(
              tooltip: cryptoToolText(
                context,
                'cipher_vault.hub.quick.add_tooltip',
              ),
              icon: const Icon(Icons.add_rounded),
              onPressed: onAdd,
            ),
          ],
        ),
        const SizedBox(height: 8),
        if (modules.isEmpty)
          Material(
            color: Colors.transparent,
            child: InkWell(
              borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
              onTap: onAdd,
              child: ToolboxSurfaceCard(
                padding: const EdgeInsets.all(14),
                radius: ToolboxUiTokens.cardRadius,
                color: colorScheme.surfaceContainerLowest,
                borderColor: colorScheme.outlineVariant,
                shadowOpacity: 0,
                child: Row(
                  children: <Widget>[
                    Icon(
                      Icons.add_circle_outline_rounded,
                      color: colorScheme.primary,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        cryptoToolText(context, 'cipher_vault.hub.quick.empty'),
                        style: theme.textTheme.bodySmall?.copyWith(
                          color: colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          )
        else
          LayoutBuilder(
            builder: (context, constraints) {
              const spacing = 8.0;
              final scale = MediaQuery.textScalerOf(context).scale(14) / 14;
              final columns = editing
                  ? 1
                  : ((constraints.maxWidth + spacing) /
                            (136 * scale.clamp(1, 3)))
                        .floor()
                        .clamp(1, 4);
              final width =
                  (constraints.maxWidth - spacing * (columns - 1)) / columns;
              return Wrap(
                spacing: spacing,
                runSpacing: spacing,
                children: [
                  for (final (index, module) in modules.indexed)
                    SizedBox(
                      width: index == modules.length - 1 && index % columns == 0
                          ? constraints.maxWidth
                          : width,
                      child: QuickModuleTile(
                        horizontal:
                            columns > 1 &&
                            index == modules.length - 1 &&
                            index % columns == 0,
                        module: module,
                        editing: editing,
                        onRemove: () => widget.onRemove(module.id),
                        onUp: index == 0
                            ? null
                            : () => widget.onMove?.call(module.id, -1),
                        onDown: index == modules.length - 1
                            ? null
                            : () => widget.onMove?.call(module.id, 1),
                      ),
                    ),
                ],
              );
            },
          ),
      ],
    );
  }
}

class QuickModuleTile extends StatelessWidget {
  const QuickModuleTile({
    required this.module,
    required this.editing,
    this.horizontal = false,
    required this.onRemove,
    this.onUp,
    this.onDown,
    super.key,
  });

  final HubModule module;
  final bool editing;
  final bool horizontal;
  final VoidCallback onRemove;
  final VoidCallback? onUp;
  final VoidCallback? onDown;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final labels = WidgetsLocalizations.of(context);
    final label = Text(
      module.title,
      style: theme.textTheme.titleSmall?.copyWith(fontWeight: FontWeight.w700),
    );
    return Material(
      color: theme.colorScheme.surfaceContainerLowest,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
        side: BorderSide(color: module.accent.withValues(alpha: 0.28)),
      ),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: editing ? null : () => module.open(context),
        child: Container(
          padding: const EdgeInsets.all(12),
          constraints: BoxConstraints(minHeight: horizontal ? 64 : 92),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  DecoratedBox(
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(12),
                      color: module.accent.withValues(alpha: 0.12),
                    ),
                    child: Padding(
                      padding: const EdgeInsets.all(8),
                      child: Icon(
                        module.icon,
                        color: theme.brightness == Brightness.dark
                            ? theme.colorScheme.primary
                            : module.accent,
                        size: 21,
                      ),
                    ),
                  ),
                  if (horizontal) ...[
                    const SizedBox(width: 12),
                    Expanded(child: label),
                  ] else
                    const Spacer(),
                  if (!editing)
                    Icon(
                      Icons.arrow_outward_rounded,
                      size: 16,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                ],
              ),
              if (!horizontal) ...[const SizedBox(height: 8), label],
              if (editing)
                Wrap(
                  alignment: WrapAlignment.end,
                  children: [
                    IconButton(
                      onPressed: onUp,
                      tooltip: '${labels.reorderItemUp} · ${module.title}',
                      icon: const Icon(Icons.arrow_upward_rounded),
                    ),
                    IconButton(
                      onPressed: onDown,
                      tooltip: '${labels.reorderItemDown} · ${module.title}',
                      icon: const Icon(Icons.arrow_downward_rounded),
                    ),
                    IconButton(
                      onPressed: onRemove,
                      tooltip:
                          '${cryptoToolText(context, "cipher_vault.hub.quick.remove_tooltip")} · ${module.title}',
                      icon: const Icon(Icons.remove_circle_outline_rounded),
                    ),
                  ],
                ),
            ],
          ),
        ),
      ),
    );
  }
}
