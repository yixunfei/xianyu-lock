import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_input/secure_virtual_keyboard.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('SecureVirtualKeyboard layered rendering', () {
    _registerLayerRenderingTests();
    _registerLayerInputTests();
    _registerRefreshAndPageTests();
    _registerChallengeControlTests();
  });
  group('SecureVirtualKeyboard fail-closed controls', () {
    _registerFailClosedWidgetTests();
  });
  _registerSingleLayerTests();
}

void _registerLayerRenderingTests() {
  testWidgets('glyphs use fixed palette colors and legend layer numbers', (
    tester,
  ) async {
    final mapping = _FakeLayeredMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping, activeLayer: 1));

    final first = mapping.keys.first;
    final palette = secureKeyboardPalettePresets.first;
    for (var index = 0; index < first.layers.length; index += 1) {
      final text = tester.widget<Text>(find.text(first.layers[index].label));
      expect(text.style?.color, Color(palette[index]));
    }
    expect(find.text('1'), findsOneWidget);
    expect(find.text('2'), findsOneWidget);
    expect(find.text('3'), findsOneWidget);
    expect(find.byIcon(Icons.space_bar_rounded), findsNothing);
    expect(find.text('␠'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('narrow phone layout remains bounded', (tester) async {
    tester.view.physicalSize = const Size(320, 720);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      _KeyboardHarness(mapping: _FakeLayeredMapping(), activeLayer: 1),
    );

    expect(tester.takeException(), isNull);
  });
}

void _registerLayerInputTests() {
  testWidgets('tap inserts the token from the current active layer', (
    tester,
  ) async {
    final mapping = _FakeLayeredMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping, activeLayer: 2));
    final key = mapping.keys.first;
    final bottomKey = mapping.keys.last;

    await tester.tap(find.byKey(ObjectKey(key)));
    await tester.pump();
    await tester.tap(find.byKey(ObjectKey(bottomKey)));

    expect(mapping.insertedTokens, <int>[
      key.layers[1].token,
      bottomKey.layers[1].token,
    ]);
  });

  testWidgets('a rebuilt active layer changes token selection', (tester) async {
    final mapping = _FakeLayeredMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping, activeLayer: 1));
    final key = mapping.keys.first;
    final finder = find.byKey(ObjectKey(key));
    await tester.tap(finder);
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping, activeLayer: 3));
    await tester.tap(finder);

    expect(mapping.insertedTokens, <int>[
      key.layers[0].token,
      key.layers[2].token,
    ]);
  });
}

void _registerRefreshAndPageTests() {
  testWidgets('refresh policy is consulted independently per family', (
    tester,
  ) async {
    final mapping = _FakeLayeredMapping();
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 1,
        shouldRefreshAfterInsert: (family) =>
            family == SecureKeyboardPageFamily.digits,
      ),
    );
    await _tapFirstCharacter(tester, mapping);
    expect(mapping.refreshCount, 1);

    await tester.tap(
      find.byKey(const ValueKey<String>('secure_keyboard_letters_page')),
    );
    await tester.pump();
    await _tapFirstCharacter(tester, mapping);

    expect(mapping.refreshCount, 1);
  });

  testWidgets('page activation reports the intended family', (tester) async {
    final mapping = _FakeLayeredMapping();
    final families = <SecureKeyboardPageFamily>[];
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 1,
        onPageChanged: families.add,
      ),
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('secure_keyboard_letters_page')),
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('secure_keyboard_symbols_page')),
    );

    expect(families, <SecureKeyboardPageFamily>[
      SecureKeyboardPageFamily.letters,
      SecureKeyboardPageFamily.symbols,
    ]);
  });
}

void _registerChallengeControlTests() {
  testWidgets('re-challenge fires only while enabled', (tester) async {
    final mapping = _FakeLayeredMapping();
    var calls = 0;
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 1,
        onReChallenge: () => calls += 1,
      ),
    );
    final finder = find.byKey(
      const ValueKey<String>('secure_keyboard_rechallenge'),
    );
    await tester.tap(finder);
    expect(calls, 1);

    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 1,
        onReChallenge: () => calls += 1,
        reChallengeEnabled: false,
      ),
    );
    await tester.tap(finder);
    expect(calls, 1);
  });

  testWidgets('re-challenge uses the configured signal channel icon', (
    tester,
  ) async {
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: _FakeLayeredMapping(),
        activeLayer: 1,
        onReChallenge: () {},
        reChallengeIcon: Icons.headphones_rounded,
      ),
    );

    expect(find.byIcon(Icons.headphones_rounded), findsOneWidget);
    expect(find.byIcon(Icons.vibration_rounded), findsNothing);
  });
}

void _registerFailClosedWidgetTests() {
  testWidgets('live action gate blocks a stale enabled button callback', (
    tester,
  ) async {
    final mapping = _FakeLayeredMapping();
    var actionAllowed = true;
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 1,
        actionAllowed: () => actionAllowed,
      ),
    );
    actionAllowed = false;

    await _tapFirstCharacter(tester, mapping);

    expect(mapping.insertedTokens, isEmpty);
  });

  testWidgets('invalid active layer rejects input instead of clamping', (
    tester,
  ) async {
    final mapping = _FakeLayeredMapping();
    var errors = 0;
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 4,
        onError: () => errors += 1,
      ),
    );

    await _tapFirstCharacter(tester, mapping);

    expect(mapping.insertedTokens, isEmpty);
    expect(errors, 1);
  });

  testWidgets('disabled state blocks character and command buttons', (
    tester,
  ) async {
    final mapping = _FakeLayeredMapping();
    var backspaces = 0;
    await tester.pumpWidget(
      _KeyboardHarness(
        mapping: mapping,
        activeLayer: 1,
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

void _registerSingleLayerTests() {
  testWidgets('single-layer keys have no legend and insert base tokens', (
    tester,
  ) async {
    final mapping = _SingleLayerMapping();
    await tester.pumpWidget(_KeyboardHarness(mapping: mapping, activeLayer: 1));

    expect(find.text('q'), findsOneWidget);
    expect(find.text('1'), findsNothing);
    await tester.tap(find.byKey(ObjectKey(mapping.keys.first)));

    expect(mapping.insertedTokens, const <int>[9001]);
    expect(tester.takeException(), isNull);
  });
}

Future<void> _tapFirstCharacter(
  WidgetTester tester,
  _FakeLayeredMapping mapping,
) async {
  final key = mapping.keys.first;
  await tester.tap(find.byKey(ObjectKey(key)));
  await tester.pump();
}

final class _KeyboardHarness extends StatelessWidget {
  const _KeyboardHarness({
    required this.mapping,
    required this.activeLayer,
    this.enabled = true,
    this.reChallengeEnabled = true,
    this.actionAllowed,
    this.shouldRefreshAfterInsert,
    this.onPageChanged,
    this.onReChallenge,
    this.reChallengeIcon = Icons.vibration_rounded,
    this.onError,
    this.onBackspace,
  });

  final SecureKeyboardMapping mapping;
  final int activeLayer;
  final bool enabled;
  final bool reChallengeEnabled;
  final bool Function()? actionAllowed;
  final bool Function(SecureKeyboardPageFamily family)?
  shouldRefreshAfterInsert;
  final void Function(SecureKeyboardPageFamily family)? onPageChanged;
  final VoidCallback? onReChallenge;
  final IconData reChallengeIcon;
  final VoidCallback? onError;
  final VoidCallback? onBackspace;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        body: Center(
          child: SizedBox(
            width: 420,
            child: SecureVirtualKeyboard(
              enabled: enabled,
              mapping: mapping,
              activeLayer: activeLayer,
              actionAllowed: actionAllowed,
              shouldRefreshAfterInsert: shouldRefreshAfterInsert,
              onPageChanged: onPageChanged,
              onReChallenge: onReChallenge,
              reChallengeEnabled: reChallengeEnabled,
              reChallengeLabel: 'Replay signal',
              reChallengeIcon: reChallengeIcon,
              onChanged: () {},
              onError: onError ?? () {},
              onBackspace: onBackspace ?? () {},
              onClear: () {},
              onCursorLeft: () {},
              onCursorRight: () {},
            ),
          ),
        ),
      ),
    );
  }
}

final class _FakeLayeredMapping implements SecureKeyboardMapping {
  _FakeLayeredMapping() {
    activatePage(SecureKeyboardPage.digits);
  }

  int refreshCount = 0;
  final List<int> insertedTokens = <int>[];
  List<SecureKeyboardKey> _keys = const <SecureKeyboardKey>[];
  SecureKeyboardPage _page = SecureKeyboardPage.digits;

  @override
  SecureKeyboardPage get currentPage => _page;

  @override
  List<SecureKeyboardKey> get keys => _keys;

  @override
  void activatePage(SecureKeyboardPage page) {
    _page = page;
    final seed = switch (page) {
      SecureKeyboardPage.digits => 100,
      SecureKeyboardPage.lowercase => 200,
      SecureKeyboardPage.uppercase => 300,
      SecureKeyboardPage.symbols => 400,
    };
    _keys = <SecureKeyboardKey>[
      _layeredKey(seed, <String>['a', 'b', 'c']),
      _layeredKey(seed + 10, <String>['d', 'e', 'f']),
      _layeredKey(seed + 20, <String>['g', 'h', 'i']),
      _layeredKey(seed + 30, const <String>[' ', 'j', 'k']),
    ];
  }

  SecureKeyboardKey _layeredKey(int token, List<String> labels) {
    final glyphs = <SecureKeyboardGlyph>[
      for (var layer = 0; layer < labels.length; layer += 1)
        SecureKeyboardGlyph(label: labels[layer], token: token + layer),
    ];
    return SecureKeyboardKey(
      label: glyphs.first.label,
      token: glyphs.first.token,
      layers: glyphs,
    );
  }

  @override
  void refreshCurrentPage() => refreshCount += 1;

  @override
  void insertToken(int token) => insertedTokens.add(token);

  @override
  void dispose() {}
}

final class _SingleLayerMapping implements SecureKeyboardMapping {
  _SingleLayerMapping() {
    activatePage(SecureKeyboardPage.digits);
  }

  final List<int> insertedTokens = <int>[];
  SecureKeyboardPage _page = SecureKeyboardPage.digits;

  @override
  SecureKeyboardPage get currentPage => _page;

  @override
  List<SecureKeyboardKey> get keys => const <SecureKeyboardKey>[
    SecureKeyboardKey(label: 'q', token: 9001),
    SecureKeyboardKey(label: 'w', token: 9002),
    SecureKeyboardKey(label: ' ', token: 9900),
  ];

  @override
  void activatePage(SecureKeyboardPage page) => _page = page;

  @override
  void refreshCurrentPage() {}

  @override
  void insertToken(int token) => insertedTokens.add(token);

  @override
  void dispose() {}
}
