import 'package:flutter/material.dart';

/// A visual fold keeps its child mounted, including active channel ownership,
/// input drafts and pending progress. Selecting a channel reveals its controls.
final class SecureCommunicationSection extends StatefulWidget {
  const SecureCommunicationSection({
    required this.title,
    required this.child,
    this.subtitle,
    this.reveal = false,
    this.lockOpen = false,
    super.key,
  });

  final String title;
  final String? subtitle;
  final Widget child;
  final bool reveal;
  final bool lockOpen;

  @override
  State<SecureCommunicationSection> createState() => _SectionState();
}

final class _SectionState extends State<SecureCommunicationSection> {
  final _controller = ExpansibleController();

  @override
  void didUpdateWidget(SecureCommunicationSection oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.reveal && !oldWidget.reveal) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _controller.expand();
      });
    } else if (!widget.reveal && oldWidget.reveal) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _controller.collapse();
      });
    }
  }

  @override
  Widget build(BuildContext context) => ExpansionTile(
    controller: _controller,
    initiallyExpanded: widget.reveal,
    maintainState: true,
    tilePadding: const EdgeInsets.symmetric(horizontal: 8),
    childrenPadding: const EdgeInsets.fromLTRB(8, 0, 8, 12),
    title: Text(widget.title, style: Theme.of(context).textTheme.titleSmall),
    subtitle: widget.subtitle == null ? null : Text(widget.subtitle!),
    onExpansionChanged: widget.lockOpen
        ? (expanded) {
            if (!expanded) {
              WidgetsBinding.instance.addPostFrameCallback((_) {
                if (mounted) _controller.expand();
              });
            }
          }
        : null,
    children: [widget.child],
  );

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }
}
