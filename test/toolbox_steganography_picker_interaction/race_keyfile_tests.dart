import 'dependencies.dart';
import 'support.dart';

void registerSteganographyRaceKeyfileTests() {
  _registerStegoResetRevokesAndWipesALateMediaPickerResult();
  _registerSecondStegoMediaPickerWinsAndWipesTheStaleResult();
  _registerStegoKeyFilePickerAdoptsMultipleBoundedProviderFiles();
  _registerStegoRejectsHostileMetadataBeforeReadingProviderBytes();
  _registerStegoPickerTimeoutWipesItsEventualLateResult();
}

void _registerStegoResetRevokesAndWipesALateMediaPickerResult() {
  testWidgets('Stego reset revokes and wipes a late media picker result', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = steganographyPickerTestSamplePng(width: 32, height: 32);
    await steganographyPickerTestPumpPage(tester, picker: () => picker.future);

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await tester.pump();
    steganographyPickerTestInvokeButton(tester, 'life_stego_clear_button')();
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-reset.png',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-reset.png'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerSecondStegoMediaPickerWinsAndWipesTheStaleResult() {
  testWidgets('second Stego media picker wins and wipes the stale result', (
    tester,
  ) async {
    final firstPicker = Completer<List<PlatformFile>?>();
    final secondPicker = Completer<List<PlatformFile>?>();
    final winnerBytes = steganographyPickerTestSamplePng(width: 32, height: 32);
    final staleBytes = steganographyPickerTestSamplePng(width: 33, height: 33);
    var pickerCalls = 0;
    await steganographyPickerTestPumpPage(
      tester,
      picker: () {
        pickerCalls += 1;
        return pickerCalls == 1 ? firstPicker.future : secondPicker.future;
      },
    );

    final invoke = steganographyPickerTestInvokeButton(
      tester,
      'life_stego_pick_button',
    );
    invoke();
    await tester.pump();
    invoke();
    await tester.pump();
    expect(pickerCalls, 2);

    secondPicker.complete(<PlatformFile>[
      PlatformFile(
        name: 'winner.png',
        size: winnerBytes.length,
        bytes: winnerBytes,
      ),
    ]);
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('winner.png').evaluate().isNotEmpty,
    );
    expect(winnerBytes, everyElement(0));

    firstPicker.complete(<PlatformFile>[
      PlatformFile(
        name: 'stale-first.png',
        size: staleBytes.length,
        bytes: staleBytes,
      ),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(staleBytes, everyElement(0));
    expect(find.textContaining('winner.png'), findsWidgets);
    expect(find.textContaining('stale-first.png'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerStegoKeyFilePickerAdoptsMultipleBoundedProviderFiles() {
  testWidgets('Stego key-file picker adopts multiple bounded provider files', (
    tester,
  ) async {
    final firstBytes = Uint8List.fromList(List<int>.filled(32, 0x31));
    final secondBytes = Uint8List.fromList(List<int>.filled(48, 0x72));
    await steganographyPickerTestPumpPage(
      tester,
      initialKeyFileBytes: Uint8List.fromList(List<int>.filled(32, 0x11)),
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'alpha.key',
          size: firstBytes.length,
          bytes: firstBytes,
        ),
        PlatformFile(
          name: 'beta.key',
          size: secondBytes.length,
          bytes: secondBytes,
        ),
      ],
    );

    final button = find.byKey(
      const ValueKey<String>('life_crypto_key_file_button'),
    );
    await tester.ensureVisible(button);
    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_key_file_button',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('KEY_FILES:2:alpha.key').evaluate().isNotEmpty,
    );

    expect(firstBytes, everyElement(0));
    expect(secondBytes, everyElement(0));
    expect(find.textContaining('beta.key'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

void _registerStegoRejectsHostileMetadataBeforeReadingProviderBytes() {
  testWidgets('Stego rejects hostile metadata before reading provider bytes', (
    tester,
  ) async {
    final providerBytes = steganographyPickerTestSamplePng(
      width: 32,
      height: 32,
    );
    var streamListens = 0;
    final stream = StreamController<List<int>>(
      onListen: () => streamListens += 1,
    );
    await steganographyPickerTestPumpPage(
      tester,
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'hostile\u202E.png',
          size: providerBytes.length,
          bytes: providerBytes,
          readStream: stream.stream,
        ),
      ],
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await steganographyPickerTestPumpUntil(
      tester,
      () => providerBytes.every((byte) => byte == 0),
    );

    expect(streamListens, 0);
    expect(find.textContaining('hostile'), findsNothing);
    expect(tester.takeException(), isNull);
    unawaited(stream.close());
  });
}

void _registerStegoPickerTimeoutWipesItsEventualLateResult() {
  testWidgets('Stego picker timeout wipes its eventual late result', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = steganographyPickerTestSamplePng(width: 32, height: 32);
    await steganographyPickerTestPumpPage(
      tester,
      picker: () => picker.future,
      pickerTimeout: const Duration(milliseconds: 10),
    );

    steganographyPickerTestInvokeButton(tester, 'life_stego_pick_button')();
    await tester.pump(const Duration(milliseconds: 20));
    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-timeout.png',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await steganographyPickerTestPumpUntil(
      tester,
      () => lateBytes.every((byte) => byte == 0),
    );

    expect(find.textContaining('late-timeout.png'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}
