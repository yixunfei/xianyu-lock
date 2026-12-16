import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_repository.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/complex_cascade_notice_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

const String _noticeBody =
    '级联加密的安全性等于最强单级密码的安全性（IND-CCA2 下）。多级联提供纵深防御，但增加计算和内存开销。';

void main() {
  _registerComplexCascadeNoticeSetupAndBasicTests();
  _registerComplexCascadeNoticePersistenceTest();
}

void _registerComplexCascadeNoticeSetupAndBasicTests() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() {
    AppI18nCatalog.installForTesting(<String, Map<String, String>>{
      'zh': <String, String>{
        'toolbox.crypto.cascade.notice.title': '复杂级联提示',
        'toolbox.crypto.cascade.notice.body': _noticeBody,
        'toolbox.crypto.cascade.notice.do_not_show': '不再显示',
        'toolbox.crypto.cascade.notice.cancel': '取消',
        'toolbox.crypto.cascade.notice.continue': '继续',
        'cipher_vault.settings.display.cascade_notice': '显示复杂级联安全提示',
      },
    });
  });
  tearDownAll(AppI18nCatalog.resetForTesting);

  testWidgets('single-stage operations proceed without a notice', (
    tester,
  ) async {
    final settings = _createSettingsController();
    bool? accepted;
    await _pumpConfirmationHarness(
      tester,
      settings: settings,
      stageCount: 1,
      onResult: (value) => accepted = value,
    );

    await tester.tap(find.byKey(const ValueKey<String>('confirm-cascade')));
    await tester.pump();

    expect(find.byType(AlertDialog), findsNothing);
    expect(accepted, isTrue);
  });

  testWidgets('multi-stage notice contains the required text and can cancel', (
    tester,
  ) async {
    final settings = _createSettingsController();
    bool? accepted;
    await _pumpConfirmationHarness(
      tester,
      settings: settings,
      stageCount: 2,
      onResult: (value) => accepted = value,
    );

    await tester.tap(find.byKey(const ValueKey<String>('confirm-cascade')));
    await tester.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.text(_noticeBody), findsOneWidget);
    await tester.tap(find.text('取消'));
    await tester.pumpAndSettle();

    expect(accepted, isFalse);
    expect(settings.suppressComplexCascadeNotice, isFalse);
  });
}

void _registerComplexCascadeNoticePersistenceTest() {
  testWidgets('do-not-show persists and the display setting restores notice', (
    tester,
  ) async {
    final repository = _MemorySettingsRepository();
    final settings = _createSettingsController(repository);
    bool? accepted;
    await _pumpConfirmationHarness(
      tester,
      settings: settings,
      stageCount: 3,
      onResult: (value) => accepted = value,
    );
    await tester.tap(find.byKey(const ValueKey<String>('confirm-cascade')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('不再显示'));
    await tester.pump();
    await tester.tap(find.text('继续'));
    await _pumpUntil(
      tester,
      () => accepted == true,
      diagnostic: () =>
          'accepted=$accepted, '
          'suppressed=${settings.suppressComplexCascadeNotice}, '
          'persisted=${repository.payload?['suppressComplexCascadeNotice']}, '
          'dialogs=${find.byType(AlertDialog).evaluate().length}',
    );
    await tester.pumpAndSettle();

    expect(settings.suppressComplexCascadeNotice, isTrue);
    expect(repository.payload?['suppressComplexCascadeNotice'], isTrue);

    accepted = null;
    await tester.tap(find.byKey(const ValueKey<String>('confirm-cascade')));
    await tester.pump();
    expect(find.byType(AlertDialog), findsNothing);
    expect(accepted, isTrue);

    await settings.setSuppressComplexCascadeNotice(false);
    await tester.pump();
    expect(settings.suppressComplexCascadeNotice, isFalse);
    expect(repository.payload?['suppressComplexCascadeNotice'], isFalse);

    accepted = null;
    await _pumpConfirmationHarness(
      tester,
      settings: settings,
      stageCount: 3,
      onResult: (value) => accepted = value,
    );
    await tester.tap(find.byKey(const ValueKey<String>('confirm-cascade')));
    await tester.pumpAndSettle();
    expect(find.text(_noticeBody), findsOneWidget);
    await tester.tap(find.text('取消'));
    await tester.pumpAndSettle();
  });
}

CipherVaultSettingsController _createSettingsController([
  _MemorySettingsRepository? repository,
]) {
  final controller = CipherVaultSettingsController(
    settingsStore: repository ?? _MemorySettingsRepository(),
  );
  addTearDown(controller.dispose);
  return controller;
}

Future<void> _pumpConfirmationHarness(
  WidgetTester tester, {
  required CipherVaultSettingsController settings,
  required int stageCount,
  required ValueChanged<bool> onResult,
}) async {
  await tester.pumpWidget(
    CipherVaultSettingsScope(
      controller: settings,
      child: MaterialApp(
        locale: const Locale('zh'),
        home: Scaffold(
          body: Builder(
            builder: (context) => FilledButton(
              key: const ValueKey<String>('confirm-cascade'),
              onPressed: () async {
                onResult(
                  await ComplexCascadeNoticeCoordinator.confirmForStageCount(
                    context,
                    stageCount: stageCount,
                  ),
                );
              },
              child: const Text('Start'),
            ),
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _pumpUntil(
  WidgetTester tester,
  bool Function() condition, {
  Duration timeout = const Duration(seconds: 2),
  String Function()? diagnostic,
}) async {
  const interval = Duration(milliseconds: 10);
  final attempts = timeout.inMilliseconds ~/ interval.inMilliseconds;
  for (var attempt = 0; attempt < attempts; attempt += 1) {
    if (condition()) {
      return;
    }
    await tester.pump(interval);
  }
  final details = diagnostic?.call();
  expect(
    condition(),
    isTrue,
    reason: <String>[
      'Timed out waiting for the dialog action.',
      ?details,
    ].join(' '),
  );
}

final class _MemorySettingsRepository implements CipherVaultSettingsRepository {
  Map<String, Object?>? payload;

  @override
  Future<Map<String, Object?>?> read() async =>
      payload == null ? null : Map<String, Object?>.unmodifiable(payload!);

  @override
  Future<void> write(Map<String, Object?> nextPayload) async {
    payload = Map<String, Object?>.of(nextPayload);
  }
}
