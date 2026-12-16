import 'package:flutter/material.dart';

import '../../app/cipher_vault_settings_controller.dart';
import '../../app/non_sensitive_navigation_observer.dart';
import '../../i18n/app_i18n.dart';
import '../widgets/page_header.dart';
import 'toolbox/toolbox_ui_tokens.dart';

export '../../app/non_sensitive_navigation_observer.dart'
    show RetainedToolCleanup;

class CipherVaultEmbeddedNavigation extends InheritedWidget {
  const CipherVaultEmbeddedNavigation({
    super.key,
    required this.onBack,
    required super.child,
  });

  final VoidCallback onBack;

  static CipherVaultEmbeddedNavigation? maybeOf(BuildContext context) {
    return context
        .dependOnInheritedWidgetOfExactType<CipherVaultEmbeddedNavigation>();
  }

  @override
  bool updateShouldNotify(CipherVaultEmbeddedNavigation oldWidget) {
    return onBack != oldWidget.onBack;
  }
}

class CipherVaultToolPage extends StatelessWidget {
  const CipherVaultToolPage({
    super.key,
    required this.title,
    required this.subtitle,
    required this.child,
    this.appBarActions,
    this.backgroundColor,
    this.scrollController,
    this.floatingActionButton,
    this.bodyOverlay,
    this.clearOnRetainedBlur,
    this.showPageHeader = true,
    this.contentMaxWidth = ToolboxUiTokens.contentMaxWidth,
  });

  final String title;
  final String subtitle;
  final Widget child;
  final List<Widget>? appBarActions;
  final Color? backgroundColor;
  final ScrollController? scrollController;
  final Widget? floatingActionButton;
  final Widget? bodyOverlay;
  final VoidCallback? clearOnRetainedBlur;
  final bool showPageHeader;
  final double contentMaxWidth;

  @override
  Widget build(BuildContext context) {
    final embeddedNavigation = CipherVaultEmbeddedNavigation.maybeOf(context);
    final compact =
        CipherVaultSettingsScope.maybeOf(context)?.density ==
        CipherVaultDensity.compact;
    final horizontalPadding = compact
        ? 12.0
        : ToolboxUiTokens.pageHorizontalPadding;
    final clear = clearOnRetainedBlur;
    final scrollBody = ListView(
      controller: scrollController,
      padding: EdgeInsets.fromLTRB(
        horizontalPadding,
        compact ? 8 : ToolboxUiTokens.pageTopPadding,
        horizontalPadding,
        compact ? 18 : ToolboxUiTokens.pageBottomPadding,
      ),
      children: <Widget>[
        Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(maxWidth: contentMaxWidth),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                if (showPageHeader) ...<Widget>[
                  PageHeader(
                    eyebrow: AppI18n(
                      Localizations.localeOf(context).languageCode,
                    ).t('cipher_vault.app.eyebrow'),
                    title: title,
                    subtitle: subtitle,
                  ),
                  SizedBox(height: compact ? 14 : 18),
                ],
                if (clear == null)
                  child
                else
                  RetainedToolCleanup(clear: clear, child: child),
              ],
            ),
          ),
        ),
      ],
    );
    return Scaffold(
      backgroundColor: backgroundColor,
      appBar: AppBar(
        automaticallyImplyLeading: embeddedNavigation == null,
        leading: embeddedNavigation == null
            ? null
            : IconButton(
                tooltip: MaterialLocalizations.of(context).backButtonTooltip,
                onPressed: embeddedNavigation.onBack,
                icon: const Icon(Icons.arrow_back_rounded),
              ),
        title: Text(title),
        actions: appBarActions,
      ),
      floatingActionButton: floatingActionButton,
      body: bodyOverlay == null
          ? scrollBody
          : Stack(
              fit: StackFit.expand,
              children: <Widget>[
                scrollBody,
                ModalBarrier(
                  dismissible: false,
                  color: Theme.of(context).colorScheme.scrim
                      .withValues(alpha: 0.12),
                ),
                Positioned(
                  left: horizontalPadding,
                  right: horizontalPadding,
                  bottom: 0,
                  child: SafeArea(
                    top: false,
                    minimum: const EdgeInsets.only(bottom: 12),
                    child: Center(
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          maxWidth: ToolboxUiTokens.contentMaxWidth,
                        ),
                        child: bodyOverlay!,
                      ),
                    ),
                  ),
                ),
              ],
            ),
    );
  }
}

class CipherVaultMetricCard extends StatelessWidget {
  const CipherVaultMetricCard({
    super.key,
    required this.label,
    required this.value,
  });

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Container(
      constraints: const BoxConstraints(minWidth: 92),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(ToolboxUiTokens.shellCardRadius),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Text(label, style: theme.textTheme.labelMedium),
          const SizedBox(height: 4),
          Text(
            value,
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
        ],
      ),
    );
  }
}
