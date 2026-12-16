import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../pages/toolbox_tool_shell.dart';
import 'secure_communication_destination.dart';
import 'secure_communication_guide.dart';

/// Navigation stays outside the content scroll, including on small screens.
final class SecureCommunicationShell extends StatefulWidget {
  const SecureCommunicationShell({
    required this.title,
    required this.selected,
    required this.onSelected,
    required this.child,
    super.key,
  });

  final String title;
  final SecureCommunicationDestination selected;
  final ValueChanged<SecureCommunicationDestination> onSelected;
  final Widget child;

  @override
  State<SecureCommunicationShell> createState() => _ShellState();
}

final class _ShellState extends State<SecureCommunicationShell> {
  final _scroll = ScrollController();

  @override
  void didUpdateWidget(SecureCommunicationShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.selected != widget.selected && _scroll.hasClients) {
      _scroll.jumpTo(0);
    }
  }

  @override
  Widget build(BuildContext context) {
    final embedded = CipherVaultEmbeddedNavigation.maybeOf(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(widget.title),
        leading: embedded == null
            ? null
            : BackButton(onPressed: embedded.onBack),
        actions: [
          IconButton(
            key: const ValueKey('communication_help'),
            tooltip: AppI18n(Localizations.localeOf(context).languageCode)
                .t('toolbox.crypto.secure_communication.shell.user_guide'),
            onPressed: () => showSecureCommunicationGuide(context),
            icon: const Icon(Icons.help_outline),
          ),
        ],
      ),
      body: SafeArea(
        top: false,
        child: LayoutBuilder(
          builder: (context, constraints) {
            final wide = constraints.maxWidth >= 1000;
            return Column(
              children: [
                if (!wide) _compactNavigation(),
                Expanded(
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      if (wide) _sideNavigation(),
                      Expanded(
                        // This subtree stays at the same slot across breakpoints.
                        key: const ValueKey('communication_content'),
                        child: SingleChildScrollView(
                          controller: _scroll,
                          padding: EdgeInsets.all(wide ? 24 : 16),
                          child: Align(
                            alignment: Alignment.topCenter,
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(maxWidth: 1040),
                              child: _content(),
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }

  Widget _content() => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      Text(
        widget.selected.label(context),
        style: Theme.of(context).textTheme.headlineSmall,
      ),
      const SizedBox(height: 6),
      Text(
        widget.selected.description(context),
        style: Theme.of(context).textTheme.bodyMedium
            ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
      ),
      const SizedBox(height: 20),
      widget.child,
    ],
  );

  Widget _compactNavigation() => Padding(
    padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
    child: DropdownButtonFormField<SecureCommunicationDestination>(
      key: ValueKey('communication_navigation_${widget.selected.name}'),
      initialValue: widget.selected,
      isExpanded: true,
      decoration: InputDecoration(
        labelText: AppI18n(
          Localizations.localeOf(context).languageCode,
        ).t('toolbox.crypto.secure_communication.shell.workspace_navigation'),
        border: const OutlineInputBorder(),
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 10,
        ),
      ),
      items: [
        for (final destination in SecureCommunicationDestination.values)
          DropdownMenuItem(
            value: destination,
            child: Row(
              children: [
                Icon(destination.icon, size: 20),
                const SizedBox(width: 10),
                Expanded(child: Text(destination.label(context))),
              ],
            ),
          ),
      ],
      onChanged: (value) {
        if (value != null) widget.onSelected(value);
      },
    ),
  );

  Widget _sideNavigation() => SizedBox(
    width: 220,
    child: ListView(
      padding: const EdgeInsets.fromLTRB(12, 24, 8, 12),
      children: [
        for (final destination in SecureCommunicationDestination.values)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: ListTile(
              key: ValueKey('communication_nav_${destination.name}'),
              selected: widget.selected == destination,
              selectedTileColor: Theme.of(context)
                  .colorScheme
                  .secondaryContainer,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
              ),
              leading: Icon(destination.icon),
              title: Text(destination.label(context)),
              onTap: () => widget.onSelected(destination),
            ),
          ),
      ],
    ),
  );

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }
}
