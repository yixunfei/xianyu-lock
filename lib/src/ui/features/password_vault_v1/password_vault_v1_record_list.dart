import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../../services/password_vault_v1/password_vault_v1_models.dart';

/// Bounds card creation on narrow and wide workspaces without introducing a
/// second scrollable region inside the page's primary scroll view.
final class PasswordVaultV1RecordList extends StatefulWidget {
  const PasswordVaultV1RecordList({
    required this.records,
    required this.buildCard,
    super.key,
  });
  final List<PasswordVaultV1RecordMetadata> records;
  final Widget Function(BuildContext, PasswordVaultV1RecordMetadata) buildCard;
  @override
  State<PasswordVaultV1RecordList> createState() => _RecordListState();
}

class _RecordListState extends State<PasswordVaultV1RecordList> {
  static const _pageSize = 25;
  int _page = 0;
  @override
  void didUpdateWidget(covariant PasswordVaultV1RecordList oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!listEquals(oldWidget.records, widget.records)) _page = 0;
  }

  @override
  Widget build(BuildContext context) {
    final start = _page * _pageSize;
    final end = (start + _pageSize).clamp(0, widget.records.length);
    return Column(
      children: [
        for (var index = start; index < end; index++)
          Padding(
            padding: const EdgeInsets.only(bottom: 10),
            child: widget.buildCard(context, widget.records[index]),
          ),
        if (widget.records.length > _pageSize)
          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              IconButton(
                tooltip: MaterialLocalizations.of(context).previousPageTooltip,
                onPressed: _page == 0 ? null : () => setState(() => _page--),
                icon: const Icon(Icons.chevron_left),
              ),
              Text('${start + 1}–$end / ${widget.records.length}'),
              IconButton(
                tooltip: MaterialLocalizations.of(context).nextPageTooltip,
                onPressed: end == widget.records.length
                    ? null
                    : () => setState(() => _page++),
                icon: const Icon(Icons.chevron_right),
              ),
            ],
          ),
      ],
    );
  }
}
