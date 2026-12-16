import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_layout.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_models.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_input/secure_virtual_keyboard.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('SecureVirtualKeyboard input', () {
    _registerInputTests();
  });

  group('SecureVirtualKeyboard accessibility and layout', () {
    _registerAccessibilityTests();
    _registerLayoutTests();
  });
}

void _registerInputTests() {
  testWidgets('single-layer key inserts its opaque token', (tester) async {
    final mapping = _FakeMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping));
    final key = mapping.keys.firstWhere((candidate) => !candidate.isSpace);

    await tester.tap(find.byKey(ObjectKey(key)));
    await tester.pump();

    expect(mapping.insertedTokens, <int>[key.token]);
    expect(
      find.byKey(const ValueKey<String>('secure_keyboard_rechallenge')),
      findsNothing,
    );
  });

  testWidgets('live action gate blocks a stale enabled callback', (
    tester,
  ) async {
    final mapping = _FakeMapping();
    var actionAllowed = true;
    await tester.pumpWidget(
      _KeyboardHarness(mapping: mapping, actionAllowed: () => actionAllowed),
    );
    actionAllowed = false;

    await _tapFirstCharacter(tester, mapping);

    expect(mapping.insertedTokens, isEmpty);
  });

  testWidgets('per-character refresh rebuilds once through the owner', (
    tester,
  ) async {
    final mapping = _FakeMapping();
    var ownerRebuilds = 0;
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        shouldRefreshAfterInsert: (_) => true,
        onChanged: () => ownerRebuilds += 1,
      ),
    );

    await _tapFirstCharacter(tester, mapping);

    expect(mapping.refreshCount, 1);
    expect(ownerRebuilds, 1);
    expect(tester.takeException(), isNull);
  });

  testWidgets('page controls activate the requested mapping page', (
    tester,
  ) async {
    final mapping = _FakeMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping));

    await tester.tap(
      find.byKey(const ValueKey<String>('secure_keyboard_digits_page')),
    );
    await tester.pump();

    expect(mapping.currentPage, SecureKeyboardPage.digits);
    expect(mapping.keys.where((key) => !key.isSpace), hasLength(10));
  });

  testWidgets('disabled state blocks character and command buttons', (
    tester,
  ) async {
    final mapping = _FakeMapping();
    var backspaces = 0;
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        enabled: false,
        onBackspace: () => backspaces += 1,
      ),
    );

    await _tapFirstCharacter(tester, mapping);
    await tester.tap(
      find.byKey(const ValueKey<String>('secure_keyboard_backspace')),
    );

    expect(mapping.insertedTokens, isEmpty);
    expect(backspaces, 0);
  });
}

void _registerAccessibilityTests() {
  testWidgets('hardened character keys are excluded from focus and semantics', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    try {
      final mapping = _FakeMapping();
      await tester.pumpWidget(_KeyboardHarness(mapping: mapping));
      final key = mapping.keys.firstWhere((candidate) => !candidate.isSpace);
      final keyFinder = find.byKey(ObjectKey(key));
      final spaceFinder = find.byKey(
        const ValueKey<String>('secure_keyboard_space'),
      );

      for (final finder in <Finder>[keyFinder, spaceFinder]) {
        final focusExclusion = find.ancestor(
          of: finder,
          matching: find.byType(ExcludeFocus),
        );
        final semanticsExclusion = find.ancestor(
          of: finder,
          matching: find.byType(ExcludeSemantics),
        );
        expect(focusExclusion, findsOneWidget);
        expect(tester.widget<ExcludeFocus>(focusExclusion).excluding, isTrue);
        expect(semanticsExclusion, findsOneWidget);
      }
      expect(find.bySemanticsLabel(key.label), findsNothing);
      final spaceLabel = MaterialLocalizations.of(tester.element(spaceFinder))
          .keyboardKeySpace;
      expect(find.bySemanticsLabel(spaceLabel), findsNothing);

      for (var index = 0; index < 12; index += 1) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
        expect(_primaryFocusIsInside(keyFinder), isFalse);
        expect(_primaryFocusIsInside(spaceFinder), isFalse);
      }
    } finally {
      semantics.dispose();
    }
  });
}

void _registerLayoutTests() {
  testWidgets('all interactive keys are at least 48 logical pixels high', (
    tester,
  ) async {
    tester.view
      ..physicalSize = const Size(360, 800)
      ..devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final mapping = _FakeMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping));

    final controls = <Finder>[
      for (final key in mapping.keys)
        if (!key.isSpace) find.byKey(ObjectKey(key)),
      find.byKey(const ValueKey<String>('secure_keyboard_shift')),
      find.byKey(const ValueKey<String>('secure_keyboard_digits_page')),
      find.byKey(const ValueKey<String>('secure_keyboard_letters_page')),
      find.byKey(const ValueKey<String>('secure_keyboard_symbols_page')),
      find.byKey(const ValueKey<String>('secure_keyboard_space')),
      find.byKey(const ValueKey<String>('secure_keyboard_backspace')),
      find.byKey(const ValueKey<String>('secure_keyboard_clear')),
    ];
    for (final control in controls) {
      expect(control, findsOneWidget);
      expect(tester.getSize(control).height, greaterThanOrEqualTo(48));
    }
  });

  for (final scale in <double>[2, 3]) {
    testWidgets('320px layout stays bounded at ${scale}x text', (tester) async {
      tester.view
        ..physicalSize = const Size(320, 640)
        ..devicePixelRatio = 1;
      tester.platformDispatcher.textScaleFactorTestValue = scale;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      final mapping = _FakeMapping(page: SecureKeyboardPage.symbols);

      await tester.pumpWidget(_KeyboardHarness(mapping: mapping));
      await tester.pumpAndSettle(const Duration(milliseconds: 10));

      expect(tester.takeException(), isNull);
      for (final key in mapping.keys.where((candidate) => !candidate.isSpace)) {
        final keyRect = tester.getRect(find.byKey(ObjectKey(key)));
        expect(keyRect.left, greaterThanOrEqualTo(0));
        expect(keyRect.right, lessThanOrEqualTo(320));
        expect(keyRect.height, greaterThanOrEqualTo(48));
      }
    });
  }
}

Future<void> _tapFirstCharacter(
  WidgetTester tester,
  _FakeMapping mapping,
) async {
  final key = mapping.keys.firstWhere((candidate) => !candidate.isSpace);
  await tester.tap(find.byKey(ObjectKey(key)));
  await tester.pump();
}

bool _primaryFocusIsInside(Finder ancestor) {
  final focusContext = FocusManager.instance.primaryFocus?.context;
  if (focusContext is! Element) {
    return false;
  }
  final candidates = ancestor.evaluate().toSet();
  if (candidates.contains(focusContext)) {
    return true;
  }
  var found = false;
  focusContext.visitAncestorElements((element) {
    if (candidates.contains(element)) {
      found = true;
      return false;
    }
    return true;
  });
  return found;
}

final class _KeyboardHarness extends StatefulWidget {
  const _KeyboardHarness({
    required this.mapping,
    this.enabled = true,
    this.actionAllowed,
    this.shouldRefreshAfterInsert,
    this.onChanged,
    this.onBackspace,
  });

  final _FakeMapping mapping;
  final bool enabled;
  final bool Function()? actionAllowed;
  final bool Function(SecureKeyboardPageFamily family)?
  shouldRefreshAfterInsert;
  final VoidCallback? onChanged;
  final VoidCallback? onBackspace;

  @override
  State<_KeyboardHarness> createState() => _KeyboardHarnessState();
}

final class _KeyboardHarnessState extends State<_KeyboardHarness> {
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: SecureVirtualKeyboard(
            enabled: widget.enabled,
            mapping: widget.mapping,
            actionAllowed: widget.actionAllowed,
            shouldRefreshAfterInsert: widget.shouldRefreshAfterInsert,
            onChanged: () {
              widget.onChanged?.call();
              setState(() {});
            },
            onError: () {},
            onBackspace: widget.onBackspace ?? () {},
            onClear: () {},
            onCursorLeft: () {},
            onCursorRight: () {},
          ),
        ),
      ),
    );
  }
}

final class _FakeMapping implements SecureKeyboardMapping {
  _FakeMapping({SecureKeyboardPage page = SecureKeyboardPage.lowercase}) {
    activatePage(page);
  }

  final List<int> insertedTokens = <int>[];
  int refreshCount = 0;
  late SecureKeyboardPage _page;
  List<SecureKeyboardKey> _keys = const <SecureKeyboardKey>[];

  @override
  SecureKeyboardPage get currentPage => _page;

  @override
  List<SecureKeyboardKey> get keys => _keys;

  @override
  void activatePage(SecureKeyboardPage page) {
    _page = page;
    final labels = switch (page) {
      SecureKeyboardPage.digits => digitSecureKeyboardLabels,
      SecureKeyboardPage.lowercase => lowercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.uppercase => uppercaseLetterSecureKeyboardLabels,
      SecureKeyboardPage.symbols => symbolSecureKeyboardLabels,
    };
    _keys = <SecureKeyboardKey>[
      for (var index = 0; index < labels.length; index += 1)
        SecureKeyboardKey(label: labels[index], token: index + 1),
    ];
  }

  @override
  void refreshCurrentPage() {
    refreshCount += 1;
    _keys = _keys.reversed.toList(growable: false);
  }

  @override
  void insertToken(int token) => insertedTokens.add(token);

  @override
  void dispose() {}
}
