@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

const int _mib = 1024 * 1024;

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerImageCapacityAdoptsInactivePickerOnlyAfterResumeAndRefocus();

  _registerHiddenBoundaryRejectsAndWipesALateImageCapacityResult();

  _registerImageCapacityResetRevokesThePendingPickerIdentity();

  _registerSecondPickerWinsAndResidentBytesSuppressAHostileStreamSource();

  _registerHostileImageMetadataIsRejectedBeforeProviderReads();

  _registerImageCapacityPickerTimeoutIsBoundedAndWipesLateBytes();
}

void _registerImageCapacityAdoptsInactivePickerOnlyAfterResumeAndRefocus() {
  testWidgets(
    'Image Capacity adopts inactive picker only after resume and refocus',
    (tester) async {
      tester.view.physicalSize = const Size(375, 812);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      final providerBytes = _samplePng(width: 2, height: 2);
      final preview = await tester.runAsync(
        () => _decodeUiImage(providerBytes),
      );
      final picker = Completer<List<PlatformFile>?>();
      var previewDecodes = 0;
      await _pumpPage(
        tester,
        picker: () => picker.future,
        previewDecoder: (_) async {
          previewDecodes += 1;
          return preview!;
        },
      );

      for (final key in <String>[
        'crypto_image_capacity_pick_button',
        'crypto_image_capacity_clear_button',
        'crypto_image_capacity_run_button',
        'crypto_image_capacity_save_button',
      ]) {
        expect(
          tester.getSize(find.byKey(ValueKey<String>(key))).height,
          greaterThanOrEqualTo(48),
        );
      }

      _invokeButton(tester, 'crypto_image_capacity_pick_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();
      picker.complete(<PlatformFile>[
        PlatformFile(
          name: 'resumed-source.png',
          path: r'L:\private\account\resumed-source.png',
          size: 1,
          bytes: providerBytes,
        ),
      ]);
      await tester.pump();

      expect(previewDecodes, 0);
      expect(providerBytes.any((byte) => byte != 0), isTrue);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(previewDecodes, 0);
      expect(providerBytes.any((byte) => byte != 0), isTrue);

      _setViewFocus(tester, focused: true);
      await _pumpUntil(tester, () => previewDecodes == 1);

      expect(providerBytes, everyElement(0));
      expect(find.text('resumed-source.png'), findsOneWidget);
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(_runButton(tester).onPressed, isNotNull);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerHiddenBoundaryRejectsAndWipesALateImageCapacityResult() {
  testWidgets(
    'hidden boundary rejects and wipes a late Image Capacity result',
    (tester) async {
      final picker = Completer<List<PlatformFile>?>();
      final lateBytes = _samplePng(width: 2, height: 2);
      var previewDecodes = 0;
      await _pumpPage(
        tester,
        picker: () => picker.future,
        previewDecoder: (_) async {
          previewDecodes += 1;
          throw StateError('hidden result must not decode');
        },
      );

      _invokeButton(tester, 'crypto_image_capacity_pick_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      picker.complete(<PlatformFile>[
        PlatformFile(name: 'late-hidden.png', size: 1, bytes: lateBytes),
      ]);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1));

      expect(lateBytes, everyElement(0));
      expect(previewDecodes, 0);
      expect(find.text('late-hidden.png'), findsNothing);
      expect(_runButton(tester).onPressed, isNull);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerImageCapacityResetRevokesThePendingPickerIdentity() {
  testWidgets('Image Capacity reset revokes the pending picker identity', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _samplePng(width: 2, height: 2);
    var previewDecodes = 0;
    await _pumpPage(
      tester,
      picker: () => picker.future,
      previewDecoder: (_) async {
        previewDecodes += 1;
        throw StateError('reset result must not decode');
      },
    );

    _invokeButton(tester, 'crypto_image_capacity_pick_button')();
    await tester.pump();
    _invokeButton(tester, 'crypto_image_capacity_clear_button')();
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(name: 'late-reset.png', size: 1, bytes: lateBytes),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(previewDecodes, 0);
    expect(find.text('late-reset.png'), findsNothing);
    expect(_runButton(tester).onPressed, isNull);
    expect(tester.takeException(), isNull);
  });
}

void _registerSecondPickerWinsAndResidentBytesSuppressAHostileStreamSource() {
  testWidgets(
    'second picker wins and resident bytes suppress a hostile stream source',
    (tester) async {
      final firstPicker = Completer<List<PlatformFile>?>();
      final secondPicker = Completer<List<PlatformFile>?>();
      final residentBytes = _samplePng(width: 2, height: 2);
      final expectedResidentBytes = Uint8List.fromList(residentBytes);
      final firstLateBytes = _samplePng(width: 3, height: 3);
      final preview = await tester.runAsync(
        () => _decodeUiImage(residentBytes),
      );
      var pickerCalls = 0;
      var streamListens = 0;
      late final StreamController<List<int>> hostileStream;
      hostileStream = StreamController<List<int>>(
        onListen: () {
          streamListens += 1;
          hostileStream.add(<int>[1, 2, 3]);
          unawaited(hostileStream.close());
        },
      );
      var previewDecodes = 0;
      Uint8List? decodedBytes;
      await _pumpPage(
        tester,
        picker: () {
          pickerCalls += 1;
          return pickerCalls == 1 ? firstPicker.future : secondPicker.future;
        },
        previewDecoder: (bytes) async {
          previewDecodes += 1;
          // Production deliberately redacts decoder exceptions. Capture the
          // value here and assert outside that guarded callback so a mismatch
          // remains a real test failure instead of a redacted UI error.
          decodedBytes = Uint8List.fromList(bytes);
          return preview!;
        },
      );

      final invoke = _invokeButton(tester, 'crypto_image_capacity_pick_button');
      invoke();
      await tester.pump();
      invoke();
      await tester.pump();
      expect(pickerCalls, 2);

      secondPicker.complete(<PlatformFile>[
        PlatformFile(
          name: 'resident-winner.png',
          size: 1,
          bytes: residentBytes,
          readStream: hostileStream.stream,
        ),
      ]);
      await _pumpUntil(
        tester,
        () => find.text('resident-winner.png').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(streamListens, 0);
      expect(find.text('resident-winner.png'), findsOneWidget);
      expect(decodedBytes, orderedEquals(expectedResidentBytes));

      firstPicker.complete(<PlatformFile>[
        PlatformFile(
          name: 'stale-first.png',
          size: firstLateBytes.length,
          bytes: firstLateBytes,
        ),
      ]);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1));

      expect(firstLateBytes, everyElement(0));
      expect(previewDecodes, 1);
      expect(find.text('stale-first.png'), findsNothing);
      expect(tester.takeException(), isNull);
      decodedBytes?.fillRange(0, decodedBytes!.length, 0);
      unawaited(hostileStream.close());
    },
  );
}

void _registerHostileImageMetadataIsRejectedBeforeProviderReads() {
  testWidgets('hostile image metadata is rejected before provider reads', (
    tester,
  ) async {
    final cases = <({String name, String? path})>[
      (name: 'bad\u202E.png', path: null),
      (name: 'wrong-extension.txt', path: null),
      (name: 'safe-name.png', path: 'L:\\safe\\bad\u202Etarget.png'),
    ];
    for (final entry in cases) {
      final residentBytes = _samplePng(width: 2, height: 2);
      var streamListens = 0;
      final stream = StreamController<List<int>>(
        onListen: () => streamListens += 1,
      );
      var previewDecodes = 0;
      await _pumpPage(
        tester,
        picker: () async => <PlatformFile>[
          PlatformFile(
            name: entry.name,
            path: entry.path,
            size: residentBytes.length,
            bytes: residentBytes,
            readStream: stream.stream,
          ),
        ],
        previewDecoder: (_) async {
          previewDecodes += 1;
          throw StateError('invalid metadata must not decode');
        },
      );

      _invokeButton(tester, 'crypto_image_capacity_pick_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(streamListens, 0);
      expect(previewDecodes, 0);
      expect(_runButton(tester).onPressed, isNull);
      expect(find.textContaining('REDACTED'), findsOneWidget);
      unawaited(stream.close());
    }
    expect(tester.takeException(), isNull);
  });
}

void _registerImageCapacityPickerTimeoutIsBoundedAndWipesLateBytes() {
  testWidgets('Image Capacity picker timeout is bounded and wipes late bytes', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _samplePng(width: 2, height: 2);
    await _pumpPage(
      tester,
      picker: () => picker.future,
      pickerTimeout: const Duration(milliseconds: 10),
      previewDecoder: (_) async => throw StateError('timeout must not decode'),
    );

    _invokeButton(tester, 'crypto_image_capacity_pick_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
    );
    expect(_runButton(tester).onPressed, isNull);

    picker.complete(<PlatformFile>[
      PlatformFile(name: 'late-timeout.png', size: 1, bytes: lateBytes),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));
    expect(lateBytes, everyElement(0));
    expect(find.text('late-timeout.png'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 384 * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required CryptoPlatformFilesPickerForTesting picker,
  required ImageUpscalePreviewDecoderForTesting previewDecoder,
  Duration pickerTimeout = const Duration(seconds: 60),
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: buildImageCapacityToolPageForTesting(
        admissionController: _controller(),
        platformPicker: picker,
        pickerTimeout: pickerTimeout,
        previewDecoder: previewDecoder,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

VoidCallback _invokeButton(WidgetTester tester, String key) {
  final widget = tester.widget<Widget>(find.byKey(ValueKey<String>(key)));
  final callback = switch (widget) {
    ButtonStyleButton button => button.onPressed,
    IconButton button => button.onPressed,
    _ => null,
  };
  expect(callback, isNotNull);
  return callback!;
}

FilledButton _runButton(WidgetTester tester) {
  return tester.widget<FilledButton>(
    find.byKey(const ValueKey<String>('crypto_image_capacity_run_button')),
  );
}

void _setViewFocus(WidgetTester tester, {required bool focused}) {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: focused ? ui.ViewFocusState.focused : ui.ViewFocusState.unfocused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var frame = 0; frame < 240; frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
    if (condition()) {
      return;
    }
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

Uint8List _samplePng({required int width, required int height}) {
  final image = img.Image(width: width, height: height, numChannels: 4);
  for (var y = 0; y < height; y += 1) {
    for (var x = 0; x < width; x += 1) {
      image.setPixelRgba(
        x,
        y,
        (x * 31 + 17) & 0xff,
        (y * 47 + 29) & 0xff,
        ((x + y) * 23 + 41) & 0xff,
        0xff,
      );
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Future<ui.Image> _decodeUiImage(Uint8List bytes) async {
  final codec = await ui.instantiateImageCodec(bytes);
  try {
    final frame = await codec.getNextFrame();
    return frame.image;
  } finally {
    codec.dispose();
  }
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'cipher_vault.ui.failed_to_pick_image.6e0bad236d': 'PICK_FAILED:{error}',
      'toolbox.crypto.error.operation_failed_redacted': 'REDACTED',
      'cipher_vault.ui.pick_image.9ce43eb388b3': 'Pick image',
      'cipher_vault.ui.upscale.f3c3c4008080': 'Upscale',
      'cipher_vault.ui.export.f7657dd92440': 'Export',
    },
  });
}
