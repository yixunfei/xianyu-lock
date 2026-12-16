import 'crypto_tool_widgets.dart';

import 'dart:ui' as ui;

import 'package:flutter/cupertino.dart'
    show
        cupertinoDesktopTextSelectionHandleControls,
        cupertinoTextSelectionHandleControls;
import 'package:flutter/foundation.dart' show ValueListenable;
import 'package:flutter/material.dart';

import '../../app/cipher_vault_settings_controller.dart';
import '../../services/toolbox_secure_clipboard.dart';
import '../../services/secure_input/secure_input_runtime.dart';
import '../pages/toolbox/toolbox_ui_components.dart';

/// Application-provided paste only. IME commits are outside this policy.
class ContentPasteBoundary extends StatefulWidget {
  const ContentPasteBoundary({
    super.key,
    required this.child,
    this.restrictDisclosure = true,
  }) : _shamirShares = false,
       _lineLimit = null;

  /// These two fields keep Flutter's single-line obscured editor. Only a
  /// checked user paste may import multiple lines without revealing them.
  const ContentPasteBoundary.shamir({
    super.key,
    required this.child,
    required bool shares,
    required int maxCharacters,
  }) : _shamirShares = shares,
       _lineLimit = maxCharacters,
       restrictDisclosure = true;

  final bool _shamirShares;
  final int? _lineLimit;
  final Widget child;
  final bool restrictDisclosure;

  @override
  State<ContentPasteBoundary> createState() => _ContentPasteBoundaryState();

  static final _controls = <TextSelectionControls, _ContentSelectionControls>{};

  static TextSelectionControls controlsOf(BuildContext context) {
    final handles = switch (Theme.of(context).platform) {
      TargetPlatform.android ||
      TargetPlatform.fuchsia => materialTextSelectionHandleControls,
      TargetPlatform.iOS => cupertinoTextSelectionHandleControls,
      TargetPlatform.macOS => cupertinoDesktopTextSelectionHandleControls,
      TargetPlatform.windows ||
      TargetPlatform.linux => desktopTextSelectionHandleControls,
    };
    return _controls.putIfAbsent(
      handles,
      () => _ContentSelectionControls(handles),
    );
  }

  static Widget menu(BuildContext context, EditableTextState editable) {
    // Flutter builds this toolbar in an overlay outside the field subtree.
    final owner = _PasteScope.ownerOf(editable);
    return AdaptiveTextSelectionToolbar.buttonItems(
      anchors: editable.contextMenuAnchors,
      buttonItems: editable.contextMenuButtonItems
          .where(
            (item) => item.type == ContextMenuButtonType.paste
                ? owner?._allowed == true
                : item.type == ContextMenuButtonType.selectAll ||
                      owner?.widget.restrictDisclosure == false &&
                          !editable.textEditingValue.selection.isCollapsed,
          )
          .map(
            (item) => item.type == ContextMenuButtonType.paste
                ? ContextMenuButtonItem(
                    type: item.type,
                    onPressed: () {
                      editable.hideToolbar();
                      owner?._paste(editable, SelectionChangedCause.toolbar);
                    },
                  )
                : item,
          )
          .toList(),
    );
  }
}

class _ContentPasteBoundaryState extends State<ContentPasteBoundary>
    with WidgetsBindingObserver {
  CipherVaultSettingsController? _settings;
  int _revision = 0;
  bool _active = true;
  bool _focused = true;
  bool _fieldFocused = false;
  // Recovery shares have always had a separate paste policy.
  bool get _allowed =>
      widget._shamirShares || (_settings?.allowContentPaste ?? true);

  @override
  void initState() {
    super.initState();
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    _active = lifecycle == null || lifecycle == AppLifecycleState.resumed;
    WidgetsBinding.instance.addObserver(this);
    FocusManager.instance.addListener(_invalidate);
  }

  void _invalidate() {
    _revision++;
  }

  void _pasteFocused(SelectionChangedCause cause) {
    final editable = FocusManager.instance.primaryFocus?.context
        ?.findAncestorStateOfType<EditableTextState>();
    if (editable != null) _paste(editable, cause);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final settings = CipherVaultSettingsScope.maybeOf(context);
    if (identical(settings, _settings)) return;
    _settings?.removeListener(_invalidate);
    _settings = settings;
    _settings?.addListener(_invalidate);
    _invalidate();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _active = state == AppLifecycleState.resumed;
    _invalidate();
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (event.viewId != View.of(context).viewId) return;
    _focused = event.state == ui.ViewFocusState.focused;
    _invalidate();
  }

  Future<void> _paste(
    EditableTextState editable,
    SelectionChangedCause cause,
  ) async {
    if (!mounted ||
        !_allowed ||
        !_active ||
        !_focused ||
        !editable.mounted ||
        !SecureInputRuntime.nativeSensitiveSurfaceAvailable ||
        SecureInputRuntime.blocked ||
        !editable.widget.focusNode.hasFocus ||
        editable.widget.readOnly) {
      return;
    }
    bool ownsField() => identical(_PasteScope.ownerOf(editable), this);
    if (!ownsField()) return;
    final route = ModalRoute.of(editable.context);
    if (route?.isCurrent == false) return;
    final revision = ++_revision;
    final securityGeneration = SecureInputRuntime.sessionInvalidationGeneration;
    final value = editable.textEditingValue;
    final controller = editable.widget.controller;
    var editedDuringRead = false;
    void markEdited() => editedDuringRead = true;
    bool isCurrent() =>
        mounted &&
        revision == _revision &&
        securityGeneration ==
            SecureInputRuntime.sessionInvalidationGeneration &&
        _allowed &&
        _active &&
        _focused &&
        !editedDuringRead &&
        route?.isCurrent != false &&
        editable.mounted &&
        ownsField() &&
        identical(editable.widget.controller, controller) &&
        SecureInputRuntime.nativeSensitiveSurfaceAvailable &&
        !SecureInputRuntime.blocked &&
        editable.widget.focusNode.hasFocus &&
        !editable.widget.readOnly &&
        editable.textEditingValue == value;

    controller.addListener(markEdited);
    String? data;
    try {
      data = await toolboxSecureClipboardClient.readContentPaste(
        isCurrent: isCurrent,
      );
    } on Object {
      return;
    } finally {
      controller.removeListener(markEdited);
    }
    if (!isCurrent() ||
        data == null ||
        !value.selection.isValid ||
        value.selection.end > value.text.length) {
      return;
    }
    _insertPaste(editable, value, data, cause);
  }

  void _insertPaste(
    EditableTextState editable,
    TextEditingValue value,
    String text,
    SelectionChangedCause cause,
  ) {
    final controller = editable.widget.controller;
    final selection = value.selection;
    final maxCharacters = widget._lineLimit;
    if (maxCharacters != null &&
        value.text.length - (selection.end - selection.start) + text.length >
            maxCharacters) {
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        SnackBar(
          content: Text(
            cryptoToolText(context, 'toolbox.crypto.shamir.paste_too_large'),
          ),
        ),
      );
      return;
    }
    if (maxCharacters != null &&
        editable.widget.obscureText &&
        (text.contains('\n') || value.text.contains('\n'))) {
      // EditableText applies singleLineFormatter before custom formatters.
      // Assign only after the same route, focus and security checks as above.
      final next = value.text.replaceRange(
        selection.start,
        selection.end,
        text,
      );
      controller.value = TextEditingValue(
        text: next,
        selection: TextSelection.collapsed(
          offset: selection.start + text.length,
        ),
      );
      editable.widget.onChanged?.call(next);
      return;
    }
    editable.userUpdateTextEditingValue(
      TextEditingValue(
        text: value.text.replaceRange(selection.start, selection.end, text),
        selection: TextSelection.collapsed(
          offset: selection.start + text.length,
        ),
      ),
      cause,
    );
  }

  @override
  void dispose() {
    _invalidate();
    _settings?.removeListener(_invalidate);
    FocusManager.instance.removeListener(_invalidate);
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => _PasteScope(
    owner: this,
    child: Focus(
      canRequestFocus: false,
      includeSemantics: false,
      onFocusChange: (focused) {
        if (mounted && focused != _fieldFocused) {
          setState(() => _fieldFocused = focused);
        }
      },
      child: Semantics(
        onPaste: _fieldFocused && _allowed
            ? () => _pasteFocused(SelectionChangedCause.toolbar)
            : null,
        child: Actions(
          actions: <Type, Action<Intent>>{
            PasteTextIntent: CallbackAction<PasteTextIntent>(
              onInvoke: (intent) {
                _pasteFocused(intent.cause);
                return null;
              },
            ),
          },
          child: widget.restrictDisclosure
              ? CipherVaultSensitiveTextInputBoundary(child: widget.child)
              : widget.child,
        ),
      ),
    ),
  );
}

class _PasteScope extends InheritedWidget {
  const _PasteScope({required this.owner, required super.child});
  final _ContentPasteBoundaryState owner;
  static _ContentPasteBoundaryState? ownerOf(EditableTextState editable) =>
      editable.context.getInheritedWidgetOfExactType<_PasteScope>()?.owner;
  @override
  bool updateShouldNotify(_PasteScope oldWidget) => true;
}

/// EditableText dispatches accessibility clipboard actions directly, outside
/// its keyboard Actions and context menu. Supply selection controls so those
/// built-in callbacks cannot read or disclose content outside the field policy.
class _ContentSelectionControls extends TextSelectionControls {
  _ContentSelectionControls(this.handles);
  final TextSelectionControls handles;

  bool _canDisclose(TextSelectionDelegate delegate) =>
      delegate is EditableTextState &&
      _PasteScope.ownerOf(delegate)?.widget.restrictDisclosure == false &&
      !delegate.textEditingValue.selection.isCollapsed;

  @override
  bool canCopy(TextSelectionDelegate delegate) =>
      delegate.copyEnabled && _canDisclose(delegate);
  @override
  bool canCut(TextSelectionDelegate delegate) =>
      delegate.cutEnabled && _canDisclose(delegate);
  @override
  bool canPaste(TextSelectionDelegate delegate) => false;

  // EditableText itself performs each admitted semantics copy or cut.
  @override
  void handleCopy(TextSelectionDelegate delegate) {}
  @override
  void handleCut(TextSelectionDelegate delegate) {}

  @override
  Widget buildToolbar(
    BuildContext context,
    Rect globalEditableRegion,
    double textLineHeight,
    Offset selectionMidpoint,
    List<TextSelectionPoint> endpoints,
    TextSelectionDelegate delegate,
    ValueListenable<ClipboardStatus>? clipboardStatus,
    Offset? lastSecondaryTapDownPosition,
  ) => ContentPasteBoundary.menu(context, delegate as EditableTextState);
  @override
  Widget buildHandle(
    BuildContext context,
    TextSelectionHandleType type,
    double textLineHeight, [
    VoidCallback? onTap,
  ]) => handles.buildHandle(context, type, textLineHeight, onTap);
  @override
  Offset getHandleAnchor(TextSelectionHandleType type, double textLineHeight) =>
      handles.getHandleAnchor(type, textLineHeight);
  @override
  Size getHandleSize(double textLineHeight) =>
      handles.getHandleSize(textLineHeight);
}
