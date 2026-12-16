import 'dependencies.dart';
import 'support.dart';

void registerSteganographyFileSelectionTests() {
  _registerDualLayerFileStegoPreservesAllThreePickerInputs();
  _registerFileStegoClearsRetainedInputsWhenASoftPickerBoundaryTimesOut();
  _registerFileStegoKeepsPriorInputWhenASystemPickerIsCancelled();
  _registerFileStegoTreatsHiddenLifecycleAsAHardPickerBoundary();
  _registerFileStegoRejectsAndWipesASecretAboveItsIngressLimit();
  _registerFileModeChangesPurgeHiddenPrimaryAndCoverFileState();
  _registerLeavingTheFileWorkspacePurgesSelectedFileState();
}

void _registerDualLayerFileStegoPreservesAllThreePickerInputs() {
  testWidgets('dual-layer file Stego preserves all three picker inputs', (
    tester,
  ) async {
    final carrierPicker = Completer<List<PlatformFile>?>();
    final secretPicker = Completer<List<PlatformFile>?>();
    final coverPicker = Completer<List<PlatformFile>?>();
    final carrierBytes = steganographyPickerTestSamplePng(
      width: 32,
      height: 32,
    );
    final secretBytes = Uint8List.fromList(<int>[9, 10, 11]);
    final coverBytes = Uint8List.fromList(<int>[12, 13, 14]);
    final pickers = <Completer<List<PlatformFile>?>>[
      carrierPicker,
      secretPicker,
      coverPicker,
    ];
    var pickerCalls = 0;
    await steganographyPickerTestPumpPage(
      tester,
      initialFileWorkspace: true,
      initialDualLayerEnabled: true,
      picker: () => pickers[pickerCalls++].future,
    );

    await steganographyPickerTestCompletePickerAcrossSystemBoundary(
      tester,
      buttonKey: 'life_crypto_pick_carrier_button',
      picker: carrierPicker,
      file: PlatformFile(
        name: 'dual-carrier.png',
        size: carrierBytes.length,
        bytes: carrierBytes,
      ),
    );
    await steganographyPickerTestCompletePickerAcrossSystemBoundary(
      tester,
      buttonKey: 'life_crypto_pick_file_button',
      picker: secretPicker,
      file: PlatformFile(
        name: 'dual-secret.bin',
        size: secretBytes.length,
        bytes: secretBytes,
      ),
    );
    await steganographyPickerTestCompletePickerAcrossSystemBoundary(
      tester,
      buttonKey: 'life_crypto_pick_cover_file_button',
      picker: coverPicker,
      file: PlatformFile(
        name: 'dual-cover.bin',
        size: coverBytes.length,
        bytes: coverBytes,
      ),
    );

    expect(find.textContaining('dual-carrier.png'), findsWidgets);
    expect(find.textContaining('dual-secret.bin'), findsOneWidget);
    expect(find.textContaining('dual-cover.bin'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileStegoClearsRetainedInputsWhenASoftPickerBoundaryTimesOut() {
  testWidgets(
    'file Stego clears retained inputs when a soft picker boundary times out',
    (tester) async {
      final carrierBytes = steganographyPickerTestSamplePng(
        width: 32,
        height: 32,
      );
      final lateSecretBytes = Uint8List.fromList(<int>[21, 22, 23]);
      final lateSecretPicker = Completer<List<PlatformFile>?>();
      var pickerCalls = 0;
      await steganographyPickerTestPumpPage(
        tester,
        initialFileWorkspace: true,
        pickerTimeout: const Duration(milliseconds: 50),
        picker: () {
          pickerCalls += 1;
          if (pickerCalls == 1) {
            return Future<List<PlatformFile>?>.value(<PlatformFile>[
              PlatformFile(
                name: 'timeout-carrier.png',
                size: carrierBytes.length,
                bytes: carrierBytes,
              ),
            ]);
          }
          return lateSecretPicker.future;
        },
      );

      steganographyPickerTestInvokeButton(
        tester,
        'life_crypto_pick_carrier_button',
      )();
      await steganographyPickerTestPumpUntil(
        tester,
        () => find.textContaining('timeout-carrier.png').evaluate().isNotEmpty,
      );
      steganographyPickerTestInvokeButton(
        tester,
        'life_crypto_pick_file_button',
      )();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      steganographyPickerTestSetViewFocus(tester, focused: false);
      await tester.pump(const Duration(milliseconds: 75));
      await tester.pump();

      expect(find.textContaining('timeout-carrier.png'), findsNothing);
      lateSecretPicker.complete(<PlatformFile>[
        PlatformFile(
          name: 'late-timeout-secret.bin',
          size: lateSecretBytes.length,
          bytes: lateSecretBytes,
        ),
      ]);
      await steganographyPickerTestPumpUntil(
        tester,
        () => lateSecretBytes.every((byte) => byte == 0),
      );
      expect(find.textContaining('late-timeout-secret.bin'), findsNothing);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      steganographyPickerTestSetViewFocus(tester, focused: true);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerFileStegoKeepsPriorInputWhenASystemPickerIsCancelled() {
  testWidgets(
    'file Stego keeps prior input when a system picker is cancelled',
    (tester) async {
      final carrierPicker = Completer<List<PlatformFile>?>();
      final cancelledPicker = Completer<List<PlatformFile>?>();
      final carrierBytes = steganographyPickerTestSamplePng(
        width: 32,
        height: 32,
      );
      var pickerCalls = 0;
      await steganographyPickerTestPumpPage(
        tester,
        initialFileWorkspace: true,
        picker: () {
          pickerCalls += 1;
          return pickerCalls == 1
              ? carrierPicker.future
              : cancelledPicker.future;
        },
      );

      await steganographyPickerTestCompletePickerAcrossSystemBoundary(
        tester,
        buttonKey: 'life_crypto_pick_carrier_button',
        picker: carrierPicker,
        file: PlatformFile(
          name: 'cancel-carrier.png',
          size: carrierBytes.length,
          bytes: carrierBytes,
        ),
      );
      steganographyPickerTestInvokeButton(
        tester,
        'life_crypto_pick_file_button',
      )();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      steganographyPickerTestSetViewFocus(tester, focused: false);
      await tester.pump();
      cancelledPicker.complete(null);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      steganographyPickerTestSetViewFocus(tester, focused: true);
      await tester.pumpAndSettle();

      expect(find.textContaining('cancel-carrier.png'), findsWidgets);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerFileStegoTreatsHiddenLifecycleAsAHardPickerBoundary() {
  testWidgets('file Stego treats hidden lifecycle as a hard picker boundary', (
    tester,
  ) async {
    final lateCarrierPicker = Completer<List<PlatformFile>?>();
    final secretBytes = Uint8List.fromList(<int>[31, 32, 33]);
    final lateCarrierBytes = steganographyPickerTestSamplePng(
      width: 32,
      height: 32,
    );
    var pickerCalls = 0;
    await steganographyPickerTestPumpPage(
      tester,
      initialFileWorkspace: true,
      picker: () {
        pickerCalls += 1;
        if (pickerCalls == 1) {
          return Future<List<PlatformFile>?>.value(<PlatformFile>[
            PlatformFile(
              name: 'hard-boundary-secret.bin',
              size: secretBytes.length,
              bytes: secretBytes,
            ),
          ]);
        }
        return lateCarrierPicker.future;
      },
    );
    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_pick_file_button',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () =>
          find.textContaining('hard-boundary-secret.bin').evaluate().isNotEmpty,
    );
    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_pick_carrier_button',
    )();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    steganographyPickerTestSetViewFocus(tester, focused: false);
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    lateCarrierPicker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-hard-boundary.png',
        size: lateCarrierBytes.length,
        bytes: lateCarrierBytes,
      ),
    ]);
    await steganographyPickerTestPumpUntil(
      tester,
      () => lateCarrierBytes.every((byte) => byte == 0),
    );
    expect(find.textContaining('late-hard-boundary.png'), findsNothing);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    steganographyPickerTestSetViewFocus(tester, focused: true);
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('hard-boundary-secret.bin').evaluate().isEmpty,
    );
    expect(find.textContaining('hard-boundary-secret.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileStegoRejectsAndWipesASecretAboveItsIngressLimit() {
  testWidgets('file Stego rejects and wipes a secret above its ingress limit', (
    tester,
  ) async {
    final oversized = Uint8List(
      ToolboxSteganographyService.maxSecretFileBytes + 1,
    )..fillRange(0, ToolboxSteganographyService.maxSecretFileBytes + 1, 0x5a);
    await steganographyPickerTestPumpPage(
      tester,
      initialFileWorkspace: true,
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'oversized-secret.bin',
          size: oversized.length,
          bytes: oversized,
        ),
      ],
    );

    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_pick_file_button',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () => oversized.every((byte) => byte == 0),
    );

    expect(find.textContaining('oversized-secret.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileModeChangesPurgeHiddenPrimaryAndCoverFileState() {
  testWidgets('file mode changes purge hidden primary and cover file state', (
    tester,
  ) async {
    final secretBytes = Uint8List.fromList(<int>[41, 42, 43]);
    final coverBytes = Uint8List.fromList(<int>[44, 45, 46]);
    var pickerCalls = 0;
    await steganographyPickerTestPumpPage(
      tester,
      initialFileWorkspace: true,
      initialDualLayerEnabled: true,
      picker: () async {
        pickerCalls += 1;
        return <PlatformFile>[
          pickerCalls == 1
              ? PlatformFile(
                  name: 'mode-primary.bin',
                  size: secretBytes.length,
                  bytes: secretBytes,
                )
              : PlatformFile(
                  name: 'mode-cover.bin',
                  size: coverBytes.length,
                  bytes: coverBytes,
                ),
        ];
      },
    );

    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_pick_file_button',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('mode-primary.bin').evaluate().isNotEmpty,
    );
    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_pick_cover_file_button',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('mode-cover.bin').evaluate().isNotEmpty,
    );
    final decryptChip = tester.widget<ChoiceChip>(
      find.byKey(const ValueKey<String>('life_crypto_file_mode_decrypt')),
    );
    decryptChip.onSelected!(true);
    await tester.pump();

    expect(find.textContaining('mode-primary.bin'), findsNothing);
    expect(find.textContaining('mode-cover.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerLeavingTheFileWorkspacePurgesSelectedFileState() {
  testWidgets('leaving the file workspace purges selected file state', (
    tester,
  ) async {
    final secretBytes = Uint8List.fromList(<int>[47, 48, 49]);
    await steganographyPickerTestPumpPage(
      tester,
      initialFileWorkspace: true,
      picker: () async => <PlatformFile>[
        PlatformFile(
          name: 'workspace-secret.bin',
          size: secretBytes.length,
          bytes: secretBytes,
        ),
      ],
    );

    steganographyPickerTestInvokeButton(
      tester,
      'life_crypto_pick_file_button',
    )();
    await steganographyPickerTestPumpUntil(
      tester,
      () => find.textContaining('workspace-secret.bin').evaluate().isNotEmpty,
    );
    final workspaceChoices = find.descendant(
      of: find.byKey(const ValueKey<String>('life_stego_workspace_field')),
      matching: find.byType(ChoiceChip),
    );
    expect(workspaceChoices, findsNWidgets(3));
    tester.widget<ChoiceChip>(workspaceChoices.at(0)).onSelected!(true);
    await tester.pump();

    expect(find.textContaining('workspace-secret.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}
