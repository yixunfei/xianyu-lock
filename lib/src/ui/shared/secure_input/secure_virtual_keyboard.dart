import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../../services/secure_input/secure_keyboard_models.dart';
import '../../../services/secure_input/secure_keyboard_policy.dart';

final class SecureVirtualKeyboard extends StatefulWidget {
  const SecureVirtualKeyboard({
    required this.enabled,
    required this.mapping,
    this.activeLayer = 1,
    this.layerColors = secureKeyboardClassicPalette,
    this.actionAllowed,
    this.shouldRefreshAfterInsert,
    this.onPageChanged,
    this.onReChallenge,
    this.reChallengeEnabled = true,
    this.reChallengeLabel,
    this.reChallengeIcon = Icons.vibration_rounded,
    this.privacyHardened = true,
    required this.onChanged,
    required this.onError,
    required this.onBackspace,
    required this.onClear,
    required this.onCursorLeft,
    required this.onCursorRight,
    this.onPaste,
    super.key,
  });

  final bool enabled;
  final SecureKeyboardMapping mapping;
  final int activeLayer;
  final List<int> layerColors;

  /// Rechecks the owning session immediately before a mapping mutation. This
  /// closes the frame between a state-machine lock and the disabled rebuild.
  final bool Function()? actionAllowed;

  /// Consulted after a successful insert: when true for the current page
  /// family the mapping is refreshed (per-character randomization).
  final bool Function(SecureKeyboardPageFamily family)?
  shouldRefreshAfterInsert;
  final void Function(SecureKeyboardPageFamily family)? onPageChanged;
  final VoidCallback? onReChallenge;
  final bool reChallengeEnabled;
  final String? reChallengeLabel;
  final IconData reChallengeIcon;

  final bool privacyHardened;
  final VoidCallback onChanged;
  final VoidCallback onError;
  final VoidCallback onBackspace;
  final VoidCallback onClear;
  final VoidCallback onCursorLeft;
  final VoidCallback onCursorRight;
  final VoidCallback? onPaste;

  @override
  State<SecureVirtualKeyboard> createState() => _SecureVirtualKeyboardState();
}

final class _SecureVirtualKeyboardState extends State<SecureVirtualKeyboard> {
  static const double _gap = 4;
  static const double _minimumCommandExtent = 48;

  late SecureKeyboardPage _page;

  @override
  void initState() {
    super.initState();
    _page = widget.mapping.currentPage;
  }

  @override
  void didUpdateWidget(SecureVirtualKeyboard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!identical(oldWidget.mapping, widget.mapping)) {
      _page = widget.mapping.currentPage;
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final keys = widget.mapping.keys;
    final layerCount = _layerCountFor(keys);
    final layered = layerCount > 1;
    final bottomKey = layered
        ? (keys.isEmpty ? null : keys.last)
        : keys.where((key) => key.isSpace).firstOrNull;
    final contentKeys = layered
        ? keys
              .take(keys.length - (bottomKey == null ? 0 : 1))
              .toList(growable: false)
        : keys.where((key) => !key.isSpace).toList(growable: false);
    return LayoutBuilder(
      builder: (context, constraints) {
        final usableWidth = math.max(0.0, constraints.maxWidth - 12);
        final scaledGlyphSize = MediaQuery.textScalerOf(context)
            .scale(layered ? 12 : 16);
        final columnLimit = _columnLimit(usableWidth, scaledGlyphSize);
        final rows = _balancedRows(contentKeys, columnLimit);
        return Material(
          color: scheme.surfaceContainerLow,
          shape: RoundedRectangleBorder(
            side: BorderSide(color: scheme.outlineVariant),
            borderRadius: BorderRadius.circular(8),
          ),
          clipBehavior: Clip.antiAlias,
          child: Padding(
            padding: const EdgeInsets.all(6),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: <Widget>[
                for (
                  var index = 0;
                  index < rows.length;
                  index += 1
                ) ...<Widget>[
                  _contentRow(
                    rows[index],
                    leading: _hasShift && index == rows.length - 1
                        ? _shiftKey()
                        : null,
                  ),
                  if (index != rows.length - 1) const SizedBox(height: _gap),
                ],
                if (layered) ...<Widget>[
                  const SizedBox(height: 6),
                  _layerLegendRow(layerCount),
                ],
                if (rows.isNotEmpty) const SizedBox(height: 6),
                _categoryRow(),
                const SizedBox(height: 6),
                _bottomRow(bottomKey, layered: layered),
              ],
            ),
          ),
        );
      },
    );
  }

  bool get _hasShift =>
      _page == SecureKeyboardPage.lowercase ||
      _page == SecureKeyboardPage.uppercase;

  int _layerCountFor(List<SecureKeyboardKey> keys) {
    for (final key in keys) {
      if (key.layers.isNotEmpty) {
        return key.layers.length;
      }
    }
    return 1;
  }

  int _columnLimit(double availableWidth, double scaledGlyphSize) {
    final pageLimit = switch (_page) {
      SecureKeyboardPage.digits => 5,
      SecureKeyboardPage.lowercase || SecureKeyboardPage.uppercase => 10,
      SecureKeyboardPage.symbols => 11,
    };
    if (!availableWidth.isFinite || availableWidth <= 0) {
      return pageLimit;
    }
    final desiredWidth = math.max(_minimumCommandExtent, scaledGlyphSize + 16);
    final fitting = ((availableWidth + _gap) / (desiredWidth + _gap)).floor();
    return fitting.clamp(1, pageLimit);
  }

  List<List<SecureKeyboardKey>> _balancedRows(
    List<SecureKeyboardKey> keys,
    int columnLimit,
  ) {
    if (keys.isEmpty) {
      return const <List<SecureKeyboardKey>>[];
    }
    final reservedColumns = _hasShift ? 1 : 0;
    final rowCount =
        ((keys.length + reservedColumns + columnLimit - 1) ~/ columnLimit)
            .clamp(1, keys.length);
    final baseSize = keys.length ~/ rowCount;
    final largerRows = keys.length % rowCount;
    final rows = <List<SecureKeyboardKey>>[];
    var offset = 0;
    for (var index = 0; index < rowCount; index += 1) {
      final size = baseSize + (index < largerRows ? 1 : 0);
      rows.add(keys.sublist(offset, offset + size));
      offset += size;
    }
    return rows;
  }

  Widget _contentRow(List<SecureKeyboardKey> keys, {Widget? leading}) {
    return Row(
      children: <Widget>[
        if (leading != null) ...<Widget>[
          Expanded(child: leading),
          const SizedBox(width: _gap),
        ],
        for (var index = 0; index < keys.length; index += 1) ...<Widget>[
          Expanded(child: _characterKey(keys[index])),
          if (index != keys.length - 1) const SizedBox(width: _gap),
        ],
      ],
    );
  }

  Widget _characterKey(SecureKeyboardKey key) {
    final layered = key.layers.isNotEmpty;
    final button = FilledButton.tonal(
      key: ObjectKey(key),
      onPressed: widget.enabled ? () => _insert(key) : null,
      style: _keyStyle(),
      child: FittedBox(
        fit: BoxFit.scaleDown,
        child: layered
            ? _layeredGlyphs(key)
            : Text(
                key.label,
                maxLines: 1,
                softWrap: false,
                style: const TextStyle(fontSize: 16),
              ),
      ),
    );
    if (!widget.privacyHardened) {
      return button;
    }
    return _excludeCharacterFromAccessibility(button);
  }

  Widget _layeredGlyphs(SecureKeyboardKey key) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        for (var index = 0; index < key.layers.length; index += 1)
          Text(
            key.layers[index].label == ' ' ? '\u2420' : key.layers[index].label,
            maxLines: 1,
            softWrap: false,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              height: 1.15,
              color: Color(_layerColor(index)),
            ),
          ),
      ],
    );
  }

  int _layerColor(int index) => widget.layerColors.length > index
      ? widget.layerColors[index]
      : secureKeyboardClassicPalette[index %
            secureKeyboardClassicPalette.length];

  Widget _layerLegendRow(int layerCount) {
    return SizedBox(
      height: _minimumCommandExtent,
      child: Row(
        children: <Widget>[
          for (var index = 0; index < layerCount; index += 1) ...<Widget>[
            Container(
              width: 20,
              height: 20,
              alignment: Alignment.center,
              decoration: BoxDecoration(
                color: Color(_layerColor(index)),
                shape: BoxShape.circle,
              ),
              child: Text(
                '${index + 1}',
                style: const TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w800,
                  color: Colors.white,
                ),
              ),
            ),
            if (index != layerCount - 1) const SizedBox(width: 8),
          ],
          if (widget.onReChallenge != null) ...<Widget>[
            const Spacer(),
            IconButton(
              key: const ValueKey<String>('secure_keyboard_rechallenge'),
              tooltip: widget.reChallengeLabel ?? '',
              icon: Icon(widget.reChallengeIcon),
              onPressed: widget.reChallengeEnabled
                  ? widget.onReChallenge
                  : null,
              style: IconButton.styleFrom(
                minimumSize: const Size.square(_minimumCommandExtent),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _excludeCharacterFromAccessibility(Widget child) {
    return ExcludeFocus(excluding: true, child: ExcludeSemantics(child: child));
  }

  Widget _shiftKey() => _iconKey(
    keyName: 'secure_keyboard_shift',
    tooltip: _page == SecureKeyboardPage.uppercase ? 'abc' : 'ABC',
    icon: _page == SecureKeyboardPage.uppercase
        ? Icons.keyboard_capslock_rounded
        : Icons.arrow_upward_rounded,
    selected: _page == SecureKeyboardPage.uppercase,
    onPressed: () => _activatePage(
      _page == SecureKeyboardPage.uppercase
          ? SecureKeyboardPage.lowercase
          : SecureKeyboardPage.uppercase,
    ),
  );

  Widget _categoryRow() => Row(
    children: <Widget>[
      Expanded(
        child: _textKey(
          keyName: 'secure_keyboard_digits_page',
          label: '123',
          selected: _page == SecureKeyboardPage.digits,
          onPressed: () => _activatePage(SecureKeyboardPage.digits),
        ),
      ),
      const SizedBox(width: _gap),
      Expanded(
        child: _textKey(
          keyName: 'secure_keyboard_letters_page',
          label: 'ABC',
          selected:
              _page == SecureKeyboardPage.lowercase ||
              _page == SecureKeyboardPage.uppercase,
          onPressed: () => _activatePage(SecureKeyboardPage.lowercase),
        ),
      ),
      const SizedBox(width: _gap),
      Expanded(
        child: _textKey(
          keyName: 'secure_keyboard_symbols_page',
          label: '#+=',
          selected: _page == SecureKeyboardPage.symbols,
          onPressed: () => _activatePage(SecureKeyboardPage.symbols),
        ),
      ),
    ],
  );

  Widget _bottomRow(SecureKeyboardKey? bottomKey, {required bool layered}) {
    final localizations = MaterialLocalizations.of(context);
    final Widget space;
    if (layered && bottomKey != null) {
      space = _characterKey(bottomKey);
    } else {
      final spaceButton = _iconKey(
        keyName: 'secure_keyboard_space',
        tooltip: localizations.keyboardKeySpace,
        icon: Icons.space_bar_rounded,
        onPressed: bottomKey == null
            ? widget.onError
            : () => _insert(bottomKey),
      );
      space = widget.privacyHardened
          ? _excludeCharacterFromAccessibility(spaceButton)
          : spaceButton;
    }
    final commands = <Widget>[
      if (!widget.privacyHardened)
        _iconKey(
          keyName: 'secure_keyboard_left',
          tooltip: '←',
          icon: Icons.chevron_left_rounded,
          onPressed: widget.onCursorLeft,
        ),
      if (!widget.privacyHardened)
        _iconKey(
          keyName: 'secure_keyboard_right',
          tooltip: '→',
          icon: Icons.chevron_right_rounded,
          onPressed: widget.onCursorRight,
        ),
      _iconKey(
        keyName: 'secure_keyboard_backspace',
        tooltip: localizations.deleteButtonTooltip,
        icon: Icons.backspace_outlined,
        onPressed: widget.onBackspace,
      ),
      _iconKey(
        keyName: 'secure_keyboard_clear',
        tooltip: localizations.clearButtonTooltip,
        icon: Icons.clear_all_rounded,
        onPressed: widget.onClear,
      ),
      if (widget.onPaste != null)
        _iconKey(
          keyName: 'secure_keyboard_paste',
          tooltip: localizations.pasteButtonLabel,
          icon: Icons.content_paste_rounded,
          onPressed: widget.onPaste!,
        ),
    ];
    return LayoutBuilder(
      builder: (context, constraints) {
        final minimumRowWidth =
            96 +
            commands.length * _minimumCommandExtent +
            commands.length * _gap;
        if (constraints.maxWidth >= minimumRowWidth) {
          return Row(
            children: <Widget>[
              Expanded(child: space),
              for (final command in commands) ...<Widget>[
                const SizedBox(width: _gap),
                SizedBox(width: _minimumCommandExtent, child: command),
              ],
            ],
          );
        }
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            SizedBox(width: double.infinity, child: space),
            const SizedBox(height: _gap),
            Row(
              children: <Widget>[
                for (
                  var index = 0;
                  index < commands.length;
                  index += 1
                ) ...<Widget>[
                  Expanded(child: commands[index]),
                  if (index != commands.length - 1) const SizedBox(width: _gap),
                ],
              ],
            ),
          ],
        );
      },
    );
  }

  ButtonStyle _keyStyle({bool selected = false}) => FilledButton.styleFrom(
    minimumSize: const Size(0, _minimumCommandExtent),
    padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 8),
    backgroundColor: selected
        ? Theme.of(context).colorScheme.primaryContainer
        : null,
    foregroundColor: selected
        ? Theme.of(context).colorScheme.onPrimaryContainer
        : null,
    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
  );

  Widget _iconKey({
    required String keyName,
    required String tooltip,
    required IconData icon,
    required VoidCallback onPressed,
    bool selected = false,
  }) => IconButton.filledTonal(
    key: ValueKey<String>(keyName),
    tooltip: tooltip,
    isSelected: selected,
    onPressed: widget.enabled ? onPressed : null,
    style: IconButton.styleFrom(
      minimumSize: const Size.square(_minimumCommandExtent),
      padding: const EdgeInsets.all(8),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
    ),
    icon: Icon(icon, size: 20),
  );

  Widget _textKey({
    required String keyName,
    required String label,
    required VoidCallback onPressed,
    bool selected = false,
  }) => Semantics(
    selected: selected,
    child: FilledButton.tonal(
      key: ValueKey<String>(keyName),
      onPressed: widget.enabled ? onPressed : null,
      style: _keyStyle(selected: selected),
      child: Text(label, maxLines: 1, softWrap: false),
    ),
  );

  void _insert(SecureKeyboardKey key) {
    try {
      if (!widget.enabled || !(widget.actionAllowed?.call() ?? true)) {
        return;
      }
      widget.mapping.insertToken(_tokenFor(key));
      final family = _page.family;
      if (widget.shouldRefreshAfterInsert?.call(family) ?? false) {
        widget.mapping.refreshCurrentPage();
      }
      if (mounted) {
        setState(() {});
      }
      widget.onChanged();
    } on Object {
      widget.onError();
    }
  }

  void _activatePage(SecureKeyboardPage page) {
    try {
      if (!widget.enabled || !(widget.actionAllowed?.call() ?? true)) {
        return;
      }
      widget.mapping.activatePage(page);
      setState(() => _page = page);
      widget.onPageChanged?.call(page.family);
    } on Object {
      widget.onError();
    }
  }

  int _tokenFor(SecureKeyboardKey key) {
    if (key.layers.isEmpty) {
      return key.token;
    }
    if (widget.activeLayer < 1 || widget.activeLayer > key.layers.length) {
      throw StateError('The active secure-keyboard layer is invalid.');
    }
    return key.layers[widget.activeLayer - 1].token;
  }
}
