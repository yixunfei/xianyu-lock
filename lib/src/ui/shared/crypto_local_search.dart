import 'package:flutter/material.dart';

import 'crypto_tool_widgets.dart';

/// A session-local filter. The owner clears [value] when its protected data
/// is discarded. Do not save queries in restoration data or preferences.
class CryptoLocalSearch extends StatefulWidget {
  const CryptoLocalSearch({
    required this.value,
    required this.onChanged,
    required this.fieldKey,
    this.labelKey = 'toolbox.crypto.outputs.search',
    this.enabled = true,
    super.key,
  });
  final String value;
  final String labelKey;
  final ValueChanged<String> onChanged;
  final Key fieldKey;
  final bool enabled;

  @override
  State<CryptoLocalSearch> createState() => _CryptoLocalSearchState();
}

class _CryptoLocalSearchState extends State<CryptoLocalSearch> {
  late final _controller = TextEditingController(text: widget.value);
  @override
  void didUpdateWidget(CryptoLocalSearch oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.value != _controller.text) _controller.text = widget.value;
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => TextField(
    key: widget.fieldKey,
    controller: _controller,
    enabled: widget.enabled,
    enableIMEPersonalizedLearning: false,
    autocorrect: false,
    enableSuggestions: false,
    onChanged: widget.onChanged,
    textInputAction: TextInputAction.search,
    decoration: InputDecoration(
      prefixIcon: const Icon(Icons.search_rounded),
      labelText: cryptoToolText(context, widget.labelKey),
      suffixIcon: widget.value.isEmpty
          ? null
          : IconButton(
              onPressed: widget.enabled
                  ? () {
                      _controller.clear();
                      widget.onChanged('');
                    }
                  : null,
              tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
              icon: const Icon(Icons.clear_rounded),
            ),
    ),
  );
}
