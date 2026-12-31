import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_controller.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_job_runner.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_session.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/text_steganography/text_steganography_page.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_test/flutter_test.dart';

import 'text_steganography_page_test_fakes.dart';

const List<Locale> _locales = <Locale>[
  Locale('zh'),
  Locale('en'),
  Locale('ja'),
  Locale('de'),
  Locale('fr'),
  Locale('es'),
  Locale('ru'),
];

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  _registerTextSteganographyEncodePageTest();
  _registerTextSteganographyDecodePageTest();
  _registerTextSteganographyShortCvc1DecodeTest();
  _registerTextSteganographyCancellationPageTest();
  _registerTextSteganographyCarrierTextPageTest();
  _registerTextSteganographyCarrierBudgetPageTest();
  _registerTextSteganographyThirtyTwoMiBPageTest();
  _registerTextSteganographyProfilePageTest();
  _registerTextSteganographyResponsivePageTests();
}

void _registerTextSteganographyEncodePageTest() {
  testWidgets('encode keeps payload opaque and saves only public carriers', (
    tester,
  ) async {
    final carriers = textSteganographyTestCarriers(
      TextSteganographyBucket.small.requiredCarriers,
    );
    final keyProvider = FakeTextSteganographyKeyProvider();
    final session = FakeTextSteganographySession();
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      session: session,
      importer: FakeTextSteganographyImporter(carriers),
    );
    await loadTextSteganographyTestCarriers(controller);
    final payload = FakeTextSteganographyCredentialHandle(length: 12);
    final secrets = FakeTextSteganographySecretInteractor(
      promptCredential: payload,
    );
    final output = FakeTextSteganographyOutputWriter(savedPath: 'encoded.txt');

    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: secrets,
      output: output,
    );

    expect(find.byType(TextField), findsNothing);
    expect(find.text('Experimentally validated'), findsOneWidget);
    expect(
      find.textContaining(controller.state.profile.resourceMagic),
      findsOneWidget,
    );

    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_run')),
    );
    await tester.pumpAndSettle();

    expect(controller.state.stage, TextSteganographyWorkflowStage.succeeded);
    expect(controller.state.encodedOutputAvailable, isTrue);
    expect(secrets.lastPrompt?.maximumUtf8Bytes, 18);
    expect(secrets.lastPrompt?.allowSystemIme, isTrue);
    expect(secrets.lastPrompt?.payloadPasteLabel, 'Paste');
    expect(payload.disposed, isTrue);
    expect(payload.duplicates, hasLength(1));
    expect(payload.duplicates.single.disposed, isTrue);
    expect(keyProvider.issued.single.disposed, isTrue);

    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_save')),
    );
    await tester.pumpAndSettle();

    expect(output.savedCarriers, hasLength(carriers.length));
    expect(find.text('Saved: encoded.txt'), findsOneWidget);
    controller.setMode(TextSteganographyMode.decode);
    await tester.pumpAndSettle();
    expect(find.text('Saved: encoded.txt'), findsNothing);
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 10)));
}

void _registerTextSteganographyProfilePageTest() {
  test('production page defaults to the Chinese long-form profile', () {
    final page = TextSteganographyPage();
    expect(page.initialProfile, TextSteganographyProfileId.chineseLongform);
  });

  testWidgets('profile switch clears carriers and updates evidence', (
    tester,
  ) async {
    final keyProvider = FakeTextSteganographyKeyProvider();
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      session: FakeTextSteganographySession(),
      importer: FakeTextSteganographyImporter(<String>['carrier']),
    );
    await loadTextSteganographyTestCarriers(controller);
    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: FakeTextSteganographySecretInteractor(),
    );

    expect(
      controller.state.profile,
      TextSteganographyProfileId.technicalStatus,
    );
    expect(find.textContaining('CVTPR201'), findsOneWidget);
    await _selectFirstAdaptiveChoice(
      tester,
      const ValueKey<String>('text_steganography_profile'),
      expectedChoices: TextSteganographyProfileId.values.length,
    );

    expect(
      controller.state.profile,
      TextSteganographyProfileId.chineseLongform,
    );
    expect(controller.state.hasCarriers, isFalse);
    expect(find.textContaining('CVTXR101'), findsOneWidget);
    expect(
      find.text('Functional experiment; S/G/H not evaluated'),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('CVC1 exposes its selected profile and exact capacity metadata', (
    tester,
  ) async {
    const profile = TextSteganographyProfileId.chineseLongformCvc1;
    final carriers = List<String>.generate(
      3000,
      (index) => '　这是用于容量验证的中文段落第$index行。',
    );
    final keyProvider = FakeTextSteganographyKeyProvider();
    final session = FakeTextSteganographySession(profile: profile);
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      session: session,
      initialProfile: profile,
      importer: FakeTextSteganographyImporter(carriers),
    );
    await loadTextSteganographyTestCarriers(controller);
    controller.setBucket(TextSteganographyBucket.large);
    final payload = FakeTextSteganographyCredentialHandle(length: 34);
    final secrets = FakeTextSteganographySecretInteractor(
      promptCredential: payload,
    );
    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: secrets,
    );
    expect(find.text('Chinese long-form · CVC1 experimental'), findsOneWidget);
    expect(find.textContaining('2048'), findsWidgets);
    expect(find.textContaining('17064'), findsWidgets);
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_run')),
    );
    await tester.pumpAndSettle();
    expect(secrets.lastPrompt?.maximumUtf8Bytes, 2048);
    expect(controller.state.stage, TextSteganographyWorkflowStage.succeeded);
    expect(controller.state.requiredCarriers, 952);
    expect(find.text('Actual carriers used'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

void _registerTextSteganographyShortCvc1DecodeTest() {
  testWidgets('short CVC1 document can be decoded from the page', (
    tester,
  ) async {
    const profile = TextSteganographyProfileId.chineseLongformCvc1;
    final payload = FakeTextSteganographyCredentialHandle(length: 1);
    final keyProvider = FakeTextSteganographyKeyProvider();
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      initialProfile: profile,
      session: FakeTextSteganographySession(
        profile: profile,
        decodeJob: ImmediateTextSteganographyDecodeJob(
          result: TextSteganographyDecodeResult(
            payload: payload,
            bucket: TextSteganographyBucket.small,
            requiredCarriers: 688,
            profile: profile,
          ),
        ),
      ),
      importer: FakeTextSteganographyImporter(
        List<String>.generate(688, (index) => '　这是短消息载体第$index行。'),
      ),
    );
    await loadTextSteganographyTestCarriers(controller);
    controller.setMode(TextSteganographyMode.decode);
    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: FakeTextSteganographySecretInteractor(),
    );
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_run')),
    );
    await tester.pumpAndSettle();
    expect(controller.state.stage, TextSteganographyWorkflowStage.succeeded);
    expect(controller.state.decodedPayloadAvailable, isTrue);
    expect(controller.state.requiredCarriers, 688);
    expect(tester.takeException(), isNull);
  });
}

void _registerTextSteganographyThirtyTwoMiBPageTest() {
  testWidgets('32 MiB selection is applied to public text imports', (
    tester,
  ) async {
    final keyProvider = FakeTextSteganographyKeyProvider();
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      session: FakeTextSteganographySession(),
      importer: FakeTextSteganographyImporter(<String>['unused']),
    );
    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: FakeTextSteganographySecretInteractor(),
    );

    await _selectLastAdaptiveChoice(
      tester,
      const ValueKey<String>('text_steganography_carrier_budget'),
      expectedChoices: TextSteganographyCarrierPoolBudget.values.length,
    );
    await _selectCarrierTextInput(tester);
    await tester.enterText(
      find.byKey(const ValueKey<String>('text_steganography_carrier_text')),
      'fix(api): 修复 API边界逻辑',
    );
    await _tapVisible(
      tester,
      find.byKey(
        const ValueKey<String>('text_steganography_apply_carrier_text'),
      ),
    );
    await tester.pumpAndSettle();

    expect(
      controller.state.poolBudget,
      TextSteganographyCarrierPoolBudget.thirtyTwoMiB,
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerTextSteganographyDecodePageTest() {
  testWidgets(
    'decode reveals only a duplicate handle and lifecycle destroys payload',
    (tester) async {
      final carriers = textSteganographyTestCarriers(
        TextSteganographyBucket.medium.requiredCarriers,
      );
      final decoded = FakeTextSteganographyCredentialHandle(length: 8);
      final session = FakeTextSteganographySession(
        decodeJob: ImmediateTextSteganographyDecodeJob(
          result: TextSteganographyDecodeResult(
            payload: decoded,
            bucket: TextSteganographyBucket.medium,
            requiredCarriers: TextSteganographyBucket.medium.requiredCarriers,
          ),
        ),
      );
      final keyProvider = FakeTextSteganographyKeyProvider();
      final controller = createTextSteganographyTestController(
        keyProvider: keyProvider,
        session: session,
        importer: FakeTextSteganographyImporter(carriers),
      );
      await loadTextSteganographyTestCarriers(controller);
      final secrets = FakeTextSteganographySecretInteractor();
      addTearDown(
        () => tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        ),
      );

      await _pumpPage(
        tester,
        controller: controller,
        keyProvider: keyProvider,
        secrets: secrets,
      );
      await _tapVisible(tester, find.text('Authenticated decode'));
      await _tapVisible(
        tester,
        find.byKey(const ValueKey<String>('text_steganography_run')),
      );
      await tester.pumpAndSettle();

      expect(controller.state.decodedPayloadAvailable, isTrue);
      expect(decoded.disposed, isFalse);
      expect(decoded.duplicates, hasLength(1));
      expect(decoded.duplicates.single.disposed, isTrue);
      expect(secrets.revealedCredential, isNull);
      expect(
        find.byKey(const ValueKey('communication_exchange_return')),
        findsNothing,
      );
      await _tapVisible(
        tester,
        find.byKey(const ValueKey<String>('text_steganography_reveal')),
      );
      await tester.pumpAndSettle();

      expect(decoded.duplicates, hasLength(2));
      expect(secrets.revealedCredential, same(decoded.duplicates.last));
      expect(decoded.duplicates.every((handle) => handle.disposed), isTrue);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();

      expect(decoded.disposed, isTrue);
      expect(controller.state.decodedPayloadAvailable, isFalse);
      expect(session.disposeCalls, 1);
      expect(
        find.byKey(const ValueKey<String>('text_steganography_reveal')),
        findsNothing,
      );
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

void _registerTextSteganographyCancellationPageTest() {
  testWidgets('cancel button reaches a running native job', (tester) async {
    final carriers = textSteganographyTestCarriers(
      TextSteganographyBucket.small.requiredCarriers,
    );
    final job = CancellableTextSteganographyEncodeJob(carriers: carriers);
    final session = FakeTextSteganographySession(encodeJob: job);
    final keyProvider = FakeTextSteganographyKeyProvider();
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      session: session,
      importer: FakeTextSteganographyImporter(carriers),
      runner: TextSteganographyJobRunner(
        operationTimeout: const Duration(seconds: 2),
        pollInterval: const Duration(milliseconds: 10),
      ),
    );
    await loadTextSteganographyTestCarriers(controller);
    final payload = FakeTextSteganographyCredentialHandle(length: 8);

    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: FakeTextSteganographySecretInteractor(promptCredential: payload),
    );
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_run')),
    );
    await tester.pump();
    await job.firstPoll.future.timeout(const Duration(seconds: 2));

    expect(
      find.byKey(const ValueKey<String>('text_steganography_cancel')),
      findsOneWidget,
    );
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_cancel')),
    );
    await tester.pump(const Duration(milliseconds: 20));
    await tester.pumpAndSettle();

    expect(job.cancelCalls, 1);
    expect(job.disposeCalls, 1);
    expect(controller.state.stage, TextSteganographyWorkflowStage.cancelled);
    expect(controller.state.encodedOutputAvailable, isFalse);
    expect(tester.takeException(), isNull);
  });
}

void _registerTextSteganographyCarrierTextPageTest() {
  testWidgets(
    'public carrier text is cleaned on demand and reports adjustments',
    (tester) async {
      final keyProvider = FakeTextSteganographyKeyProvider();
      final controller = createTextSteganographyTestController(
        keyProvider: keyProvider,
        session: FakeTextSteganographySession(),
        importer: FakeTextSteganographyImporter(<String>['unused']),
      );
      await _pumpPage(
        tester,
        controller: controller,
        keyProvider: keyProvider,
        secrets: FakeTextSteganographySecretInteractor(),
      );

      expect(find.byType(TextField), findsNothing);
      await _selectCarrierTextInput(tester);
      final carrierText = find.byKey(
        const ValueKey<String>('text_steganography_carrier_text'),
      );
      expect(carrierText, findsOneWidget);
      expect(find.byType(TextField), findsOneWidget);

      await tester.enterText(
        carrierText,
        '\ufeff first  carrier \r\n\t\rsecond\tvalue\nsecond\tvalue',
      );
      await _tapVisible(
        tester,
        find.byKey(
          const ValueKey<String>('text_steganography_apply_carrier_text'),
        ),
      );
      await tester.pumpAndSettle();

      expect(controller.state.sourceName, 'Manual input');
      expect(controller.state.carrierCount, 3);
      expect(controller.state.carrierAdjustments.bomRemoved, isTrue);
      expect(controller.state.carrierAdjustments.blankLinesRemoved, 1);
      final adjustmentSummary = tester.widget<Semantics>(
        find.byKey(
          const ValueKey<String>('text_steganography_carrier_adjustments'),
        ),
      );
      expect(adjustmentSummary.properties.liveRegion, isTrue);
      expect(find.textContaining('BOM 1'), findsOneWidget);
      expect(find.byType(TextField), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 10)),
  );
}

void _registerTextSteganographyCarrierBudgetPageTest() {
  testWidgets('pool change clears saved label while preserving valid save', (
    tester,
  ) async {
    final keyProvider = FakeTextSteganographyKeyProvider();
    final controller = createTextSteganographyTestController(
      keyProvider: keyProvider,
      session: FakeTextSteganographySession(),
      importer: FakeTextSteganographyImporter(
        textSteganographyTestCarriers(
          TextSteganographyBucket.small.requiredCarriers,
        ),
      ),
    );
    await loadTextSteganographyTestCarriers(controller);
    final output = FakeTextSteganographyOutputWriter(savedPath: 'encoded.txt');
    await _pumpPage(
      tester,
      controller: controller,
      keyProvider: keyProvider,
      secrets: FakeTextSteganographySecretInteractor(
        promptCredential: FakeTextSteganographyCredentialHandle(length: 12),
      ),
      output: output,
    );
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_run')),
    );
    await tester.pumpAndSettle();
    await _tapVisible(
      tester,
      find.byKey(const ValueKey<String>('text_steganography_save')),
    );
    await tester.pumpAndSettle();
    expect(output.savedCarriers, isNotEmpty);
    expect(find.text('Saved: encoded.txt'), findsOneWidget);
    expect(controller.state.isBusy, isFalse);
    await tester.pump();

    await _selectLastAdaptiveChoice(
      tester,
      const ValueKey<String>('text_steganography_carrier_budget'),
      expectedChoices: TextSteganographyCarrierPoolBudget.values.length,
    );

    final budgetControl = find.byKey(
      const ValueKey<String>('text_steganography_carrier_budget'),
    );
    final segments = tester
        .widget<SegmentedButton<TextSteganographyCarrierPoolBudget>>(
          find.descendant(
            of: budgetControl,
            matching: find.byType(
              SegmentedButton<TextSteganographyCarrierPoolBudget>,
            ),
          ),
        );
    expect(segments.selected, <TextSteganographyCarrierPoolBudget>{
      TextSteganographyCarrierPoolBudget.thirtyTwoMiB,
    });
    expect(controller.state.encodedOutputAvailable, isFalse);
    expect(find.text('Saved: encoded.txt'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerTextSteganographyResponsivePageTests() {
  for (final locale in _locales) {
    testWidgets(
      '${locale.languageCode} fits a 320dp screen at 200% text scale',
      (tester) async {
        tester.view.physicalSize = const Size(320, 720);
        tester.view.devicePixelRatio = 1;
        addTearDown(tester.view.resetPhysicalSize);
        addTearDown(tester.view.resetDevicePixelRatio);
        final keyProvider = FakeTextSteganographyKeyProvider();
        final controller = createTextSteganographyTestController(
          keyProvider: keyProvider,
          session: FakeTextSteganographySession(),
          importer: FakeTextSteganographyImporter(<String>['carrier']),
        );
        final semanticsHandle = tester.ensureSemantics();
        try {
          await _pumpPage(
            tester,
            locale: locale,
            textScaler: const TextScaler.linear(2),
            controller: controller,
            keyProvider: keyProvider,
            secrets: FakeTextSteganographySecretInteractor(),
          );

          final status = tester.widget<Semantics>(
            find.byKey(const ValueKey<String>('text_steganography_status')),
          );
          expect(status.properties.liveRegion, isTrue);
          expect(find.byType(TextField), findsNothing);
          await _selectCarrierTextInput(tester);
          expect(
            find.byKey(
              const ValueKey<String>('text_steganography_carrier_text'),
            ),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
        } finally {
          semanticsHandle.dispose();
        }
      },
    );
  }
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required TextSteganographyController controller,
  required FakeTextSteganographyKeyProvider keyProvider,
  required FakeTextSteganographySecretInteractor secrets,
  FakeTextSteganographyOutputWriter? output,
  Future<List<PlatformFile>?> Function()? openPicker,
  Locale locale = const Locale('en'),
  TextScaler textScaler = TextScaler.noScaling,
}) async {
  tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  await tester.pumpWidget(
    MaterialApp(
      locale: locale,
      supportedLocales: _locales,
      localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
      ],
      builder: (context, child) => MediaQuery(
        data: MediaQuery.of(context).copyWith(textScaler: textScaler),
        child: child!,
      ),
      home: TextSteganographyPage(
        keyProvider: keyProvider,
        controllerForTesting: controller,
        secretInteractorForTesting: secrets,
        outputWriterForTesting: output,
        openPickerForTesting: openPicker,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _selectCarrierTextInput(WidgetTester tester) async {
  await _selectLastAdaptiveChoice(
    tester,
    const ValueKey<String>('text_steganography_carrier_input_mode'),
    expectedChoices: 2,
  );
}

Future<void> _selectLastAdaptiveChoice(
  WidgetTester tester,
  Key key, {
  required int expectedChoices,
}) async {
  final control = find.byKey(key);
  final compactChoices = find.descendant(
    of: control,
    matching: find.byType(ChoiceChip),
  );
  if (compactChoices.evaluate().isNotEmpty) {
    expect(compactChoices, findsNWidgets(expectedChoices));
    await _tapVisible(tester, compactChoices.last);
    await tester.pumpAndSettle();
    return;
  }
  final labels = find.descendant(of: control, matching: find.byType(Text));
  expect(labels, findsNWidgets(expectedChoices));
  await _tapVisible(tester, labels.last);
  await tester.pumpAndSettle();
}

Future<void> _selectFirstAdaptiveChoice(
  WidgetTester tester,
  Key key, {
  required int expectedChoices,
}) async {
  final control = find.byKey(key);
  final compactChoices = find.descendant(
    of: control,
    matching: find.byType(ChoiceChip),
  );
  if (compactChoices.evaluate().isNotEmpty) {
    expect(compactChoices, findsNWidgets(expectedChoices));
    await _tapVisible(tester, compactChoices.first);
    await tester.pumpAndSettle();
    return;
  }
  final labels = find.descendant(of: control, matching: find.byType(Text));
  expect(labels, findsNWidgets(expectedChoices));
  await _tapVisible(tester, labels.first);
  await tester.pumpAndSettle();
}

Future<void> _tapVisible(WidgetTester tester, Finder finder) async {
  await Scrollable.ensureVisible(
    tester.element(finder),
    alignment: 0.5,
    duration: Duration.zero,
  );
  await tester.pump();
  await tester.tap(finder);
  await tester.pump();
}
