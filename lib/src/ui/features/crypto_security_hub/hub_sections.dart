import 'hub_dependencies.dart';
import 'hub_models.dart';

class HubSection extends StatelessWidget {
  const HubSection({
    required this.id,
    required this.title,
    required this.modules,
    required this.collapsed,
    required this.onToggle,
    super.key,
  });

  final String id;
  final String title;
  final List<HubModule> modules;
  final bool collapsed;
  final Future<void> Function(bool collapsed) onToggle;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final tooltip = cryptoToolText(
      context,
      collapsed
          ? 'cipher_vault.hub.section.expand_tooltip'
          : 'cipher_vault.hub.section.collapse_tooltip',
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Tooltip(
          message: tooltip,
          child: Material(
            color: Colors.transparent,
            child: InkWell(
              borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
              onTap: () => onToggle(!collapsed),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 12),
                child: Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        title,
                        style: theme.textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w800,
                        ),
                      ),
                    ),
                    Icon(
                      collapsed
                          ? Icons.keyboard_arrow_down_rounded
                          : Icons.keyboard_arrow_up_rounded,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
        if (!collapsed) ...<Widget>[
          const SizedBox(height: 8),
          for (final (index, module) in modules.indexed) ...<Widget>[
            CryptoSecurityModuleCard(module: module),
            if (index != modules.length - 1) const SizedBox(height: 10),
          ],
        ],
      ],
    );
  }
}

class CryptoSecurityModuleCard extends StatelessWidget {
  const CryptoSecurityModuleCard({required this.module, this.onTap, super.key});
  final VoidCallback? onTap;

  final HubModule module;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Material(
      color: Colors.transparent,
      child: InkWell(
        borderRadius: BorderRadius.circular(ToolboxUiTokens.cardRadius),
        onTap: onTap ?? () => module.open(context),
        child: ToolboxSurfaceCard(
          padding: const EdgeInsets.all(14),
          radius: ToolboxUiTokens.cardRadius,
          color: theme.colorScheme.surfaceContainerLowest,
          borderColor: module.accent.withValues(alpha: 0.22),
          shadowColor: module.accent,
          shadowOpacity: 0.03,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Container(
                width: 44,
                height: 44,
                decoration: BoxDecoration(
                  color: module.accent.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(
                    ToolboxUiTokens.iconRadius,
                  ),
                ),
                child: Icon(module.icon, color: module.accent),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: LayoutBuilder(
                  builder: (context, bounds) {
                    final label = Text(
                      module.title,
                      softWrap: true,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    );
                    final help = CryptoInfoButton(
                      title: module.title,
                      description: module.subtitle,
                    );
                    if (bounds.maxWidth < 100) {
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [label, help],
                      );
                    }
                    return Row(
                      children: [
                        Expanded(child: label),
                        help,
                      ],
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
