@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerHMACWaitsThroughInactiveAndAdoptsOnlyAfterResume();

  _registerHMACHiddenBoundaryWipesAndIgnoresALateProviderResult();

  _registerHmacPickerRetryAfterTimeout();

  _registerHMACPickerTimeoutWipesALaterProviderResult();

  _registerDisposingHMACWipesALatePickerResult();

  _registerHashCheckStreamSourceDiscardsRedundantResidentBytes();

  _registerHashCheckRejectsHostileNameBeforeSubscribingAndWipesBytes();
}

void _registerHMACWaitsThroughInactiveAndAdoptsOnlyAfterResume() {
  testWidgets('HMAC waits through inactive and adopts only after resume', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final providerBytes = _bytes(32, 0x21);
    var streamSubscriptions = 0;
    final stream = StreamController<List<int>>.broadcast(
      onListen: () => streamSubscriptions += 1,
    );
    addTearDown(stream.close);
    await _pumpHmac(tester, picker: () => picker.future);

    _invokeButton(tester, 'crypto_hmac_pick_file_button');
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'inactive-hmac.bin',
        size: providerBytes.length,
        bytes: providerBytes,
        readStream: stream.stream,
      ),
    ]);
    await tester.pump();

    expect(providerBytes, isNot(everyElement(0)));
    expect(streamSubscriptions, 0);
    expect(find.textContaining('inactive-hmac.bin'), findsNothing);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await _pumpUntil(
      tester,
      () => find.textContaining('inactive-hmac.bin').evaluate().isNotEmpty,
    );

    expect(providerBytes, everyElement(0));
    expect(streamSubscriptions, 0);
  });
}

void _registerHMACHiddenBoundaryWipesAndIgnoresALateProviderResult() {
  testWidgets('HMAC hidden boundary wipes and ignores a late provider result', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _bytes(32, 0x31);
    await _pumpHmac(tester, picker: () => picker.future);

    _invokeButton(tester, 'crypto_hmac_pick_file_button');
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-hidden-hmac.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await _pumpUntil(tester, () => lateBytes.every((value) => value == 0));

    expect(find.textContaining('late-hidden-hmac.bin'), findsNothing);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
  });
}

void _registerHmacPickerRetryAfterTimeout() {
  testWidgets('HMAC blocks duplicate picks and wipes a late timeout result', (
    tester,
  ) async {
    final first = Completer<List<PlatformFile>?>();
    final second = Completer<List<PlatformFile>?>();
    var calls = 0;
    await _pumpHmac(
      tester,
      picker: () {
        calls += 1;
        return calls == 1 ? first.future : second.future;
      },
    );

    const key = 'crypto_hmac_pick_file_button';
    final button = find.byKey(const ValueKey<String>(key));
    final start = tester.widget<ButtonStyleButton>(button).onPressed!;
    start();
    // A second tap can reach the previous callback before the next frame.
    start();
    await tester.pump();
    expect(calls, 1);
    expect(tester.widget<ButtonStyleButton>(button).onPressed, isNull);

    await tester.pump(const Duration(seconds: 61));
    await tester.pump();
    _invokeButton(tester, key);
    await tester.pump();
    expect(calls, 2);

    final winnerBytes = _bytes(32, 0x41);
    second.complete(<PlatformFile>[
      PlatformFile(
        name: 'winner-hmac.bin',
        size: winnerBytes.length,
        bytes: winnerBytes,
      ),
    ]);
    await _pumpUntil(
      tester,
      () => find.textContaining('winner-hmac.bin').evaluate().isNotEmpty,
    );

    final staleBytes = _bytes(32, 0x51);
    first.complete(<PlatformFile>[
      PlatformFile(
        name: 'stale-hmac.bin',
        size: staleBytes.length,
        bytes: staleBytes,
      ),
    ]);
    await _pumpUntil(tester, () => staleBytes.every((value) => value == 0));

    expect(winnerBytes, everyElement(0));
    expect(find.textContaining('winner-hmac.bin'), findsWidgets);
    expect(find.textContaining('stale-hmac.bin'), findsNothing);
  });
}

void _registerHMACPickerTimeoutWipesALaterProviderResult() {
  testWidgets('HMAC picker timeout wipes a later provider result', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _bytes(32, 0x59);
    await _pumpHmac(
      tester,
      picker: () => picker.future,
      pickerTimeout: const Duration(milliseconds: 10),
    );

    _invokeButton(tester, 'crypto_hmac_pick_file_button');
    await tester.pump(const Duration(milliseconds: 20));
    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-timeout-hmac.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await _pumpUntil(tester, () => lateBytes.every((value) => value == 0));

    expect(find.textContaining('late-timeout-hmac.bin'), findsNothing);
  });
}

void _registerDisposingHMACWipesALatePickerResult() {
  testWidgets('disposing HMAC wipes a late picker result', (tester) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _bytes(32, 0x5d);
    await _pumpHmac(tester, picker: () => picker.future);

    _invokeButton(tester, 'crypto_hmac_pick_file_button');
    await tester.pump();
    await tester.pumpWidget(const MaterialApp(home: SizedBox.shrink()));
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-disposed-hmac.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await _pumpUntil(tester, () => lateBytes.every((value) => value == 0));
  });
}

void _registerHashCheckStreamSourceDiscardsRedundantResidentBytes() {
  testWidgets('Hash Check stream source discards redundant resident bytes', (
    tester,
  ) async {
    final providerBytes = _bytes(64, 0x61);
    var streamSubscriptions = 0;
    final stream = StreamController<List<int>>.broadcast(
      onListen: () => streamSubscriptions += 1,
    );
    addTearDown(stream.close);
    await _pumpHash(
      tester,
      picker: () async => PlatformFile(
        name: 'stream-hash.bin',
        size: providerBytes.length,
        bytes: providerBytes,
        readStream: stream.stream,
      ),
    );

    _invokeButton(tester, 'hash_check_pick_file_button');
    await _pumpUntil(
      tester,
      () => find.textContaining('stream-hash.bin').evaluate().isNotEmpty,
    );

    expect(providerBytes, everyElement(0));
    expect(streamSubscriptions, 0);
  });
}

void _registerHashCheckRejectsHostileNameBeforeSubscribingAndWipesBytes() {
  testWidgets(
    'Hash Check rejects hostile name before subscribing and wipes bytes',
    (tester) async {
      final providerBytes = _bytes(64, 0x71);
      var streamSubscriptions = 0;
      final stream = StreamController<List<int>>.broadcast(
        onListen: () => streamSubscriptions += 1,
      );
      addTearDown(stream.close);
      await _pumpHash(
        tester,
        picker: () async => PlatformFile(
          name: 'bad/\u202Ehash.bin',
          size: providerBytes.length,
          bytes: providerBytes,
          readStream: stream.stream,
        ),
      );

      _invokeButton(tester, 'hash_check_pick_file_button');
      await _pumpUntil(
        tester,
        () => providerBytes.every((value) => value == 0),
      );

      expect(streamSubscriptions, 0);
      expect(find.textContaining('bad/'), findsNothing);
      expect(find.text('HASH_PICKER_ERROR'), findsOneWidget);
    },
  );
}

Future<void> _pumpHmac(
  WidgetTester tester, {
  required ToolboxHmacFilePickerForTesting picker,
  Duration pickerTimeout = const Duration(seconds: 60),
}) async {
  await _useMobileViewport(tester);
  await tester.pumpWidget(
    MaterialApp(
      home: buildHmacToolPageForTesting(
        filePicker: picker,
        filePickerTimeout: pickerTimeout,
      ),
    ),
  );
  await tester.pumpAndSettle();
  await tester.tap(find.text('HMAC_FILE_MODE'));
  await tester.pumpAndSettle();
  final button = find.byKey(
    const ValueKey<String>('crypto_hmac_pick_file_button'),
  );
  expect(tester.getSize(button).height, greaterThanOrEqualTo(48));
}

Future<void> _pumpHash(
  WidgetTester tester, {
  required HashCheckFilePickerForTesting picker,
}) async {
  await _useMobileViewport(tester);
  await tester.pumpWidget(
    MaterialApp(home: buildHashCheckToolPageForTesting(filePicker: picker)),
  );
  await tester.pumpAndSettle();
  await tester.tap(find.text('HASH_FILE_MODE'));
  await tester.pumpAndSettle();
  final button = find.byKey(
    const ValueKey<String>('hash_check_pick_file_button'),
  );
  expect(tester.getSize(button).height, greaterThanOrEqualTo(48));
}

Future<void> _useMobileViewport(WidgetTester tester) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

void _invokeButton(WidgetTester tester, String key) {
  final finder = find.byKey(ValueKey<String>(key));
  final button = tester.widget<ButtonStyleButton>(finder);
  expect(button.onPressed, isNotNull);
  button.onPressed!();
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var frame = 0; frame < 200 && !condition(); frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
  }
  expect(
    condition(),
    isTrue,
    reason: tester
        .widgetList<Text>(find.byType(Text))
        .map((widget) => widget.data ?? widget.textSpan?.toPlainText() ?? '')
        .join('\n'),
  );
}

Uint8List _bytes(int length, int seed) {
  return Uint8List.fromList(
    List<int>.generate(length, (index) => (seed + index) & 0xff),
  );
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.hmac.mode_file': 'HMAC_FILE_MODE',
      'toolbox.crypto.hmac.file_selected': 'HMAC_SELECTED:{name}:{size}',
      'toolbox.crypto.hmac.file_ready': 'HMAC_READY:{name}:{size}',
      'toolbox.crypto.hmac.pick_failed': 'HMAC_PICKER_ERROR',
      'toolbox.crypto.hash.mode_file': 'HASH_FILE_MODE',
      'toolbox.crypto.hash.file_selected': 'HASH_SELECTED:{name}:{size}',
      'toolbox.crypto.hash.file_ready': 'HASH_READY:{name}:{size}',
      'toolbox.crypto.hash.pick_failed': 'HASH_PICKER_ERROR',
    },
  });
}
