import 'package:flutter/widgets.dart';

import '../services/secure_input/controlled_external_operation.dart';

/// Only reviewed tool pages may retain navigation. A vault/communication route
/// anywhere in the stack keeps the existing workspace exit semantics.
class NonSensitiveNavigationObserver extends NavigatorObserver {
  final List<Route<dynamic>> _routes = [];
  static const _retainedTools = {
    '/tool/text_crypto',
    '/tool/file_crypto',
    '/tool/steganography',
    '/tool/text_steganography',
    '/tool/dense_text',
    '/tool/content_media',
    '/tool/asymmetric',
    '/tool/shamir',
    '/tool/hash',
    '/tool/hmac',
    '/tool/image_capacity',
  };

  bool get canRetainContext =>
      _routes.isNotEmpty &&
      _routes.every(
        (route) =>
            (route.isFirst && route.settings.name == '/') ||
            _retainedTools.contains(route.settings.name),
      );

  bool clearRetainedTools() {
    if (!canRetainContext) return false;
    for (final route in _routes.toList()) {
      if (route.isFirst && route.settings.name == '/') continue;
      final owners = RetainedToolCleanup._owners[route];
      if (owners == null || owners.isEmpty) return false;
      for (final owner in owners.toList()) {
        if (!owner.mounted) return false;
        owner.clearForBoundary();
      }
    }
    return true;
  }

  @override
  void didChangeTop(Route<dynamic> topRoute, Route<dynamic>? previousTopRoute) {
    if (previousTopRoute != null) {
      ControlledExternalOperationRegistry.revokePickers();
    }
  }

  @override
  void didPush(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _routes.add(route);
  }

  @override
  void didPop(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _routes.remove(route);
  }

  @override
  void didRemove(Route<dynamic> route, Route<dynamic>? previousRoute) {
    _routes.remove(route);
  }

  @override
  void didReplace({Route<dynamic>? newRoute, Route<dynamic>? oldRoute}) {
    final index = oldRoute == null ? -1 : _routes.indexOf(oldRoute);
    if (index < 0) return;
    if (newRoute == null) {
      _routes.removeAt(index);
    } else {
      _routes[index] = newRoute;
    }
  }
}

/// Binds cleanup to the mounted page, including pages below the top route.
class RetainedToolCleanup extends StatefulWidget {
  const RetainedToolCleanup({
    super.key,
    required this.clear,
    required this.child,
  });
  final VoidCallback clear;
  final Widget child;
  static final _owners = Expando<Set<_RetainedToolCleanupState>>();

  /// Flutter can report focus loss without a matching native route boundary.
  /// Drop field-owned undo state whenever a page actually clears its inputs.
  static void discardEditorHistory(BuildContext context) {
    final route = ModalRoute.of(context);
    if (route == null) return;
    for (final owner in _owners[route] ?? const <_RetainedToolCleanupState>{}) {
      owner.discardEditorHistory();
    }
  }

  @override
  State<RetainedToolCleanup> createState() => _RetainedToolCleanupState();
}

class _RetainedToolCleanupState extends State<RetainedToolCleanup> {
  ModalRoute<dynamic>? _route;
  int _editorGeneration = 0;

  void clearForBoundary() {
    final generation = _editorGeneration;
    widget.clear();
    if (generation == _editorGeneration) discardEditorHistory();
  }

  void discardEditorHistory() {
    // Discard field-owned undo histories as well as the page's controllers.
    setState(() => _editorGeneration++);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _unregister();
    final route = _route = ModalRoute.of(context);
    if (route != null) {
      (RetainedToolCleanup._owners[route] ??= {}).add(this);
    }
  }

  void _unregister() {
    final route = _route;
    if (route != null) RetainedToolCleanup._owners[route]?.remove(this);
  }

  @override
  void dispose() {
    _unregister();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      KeyedSubtree(key: ValueKey(_editorGeneration), child: widget.child);
}
