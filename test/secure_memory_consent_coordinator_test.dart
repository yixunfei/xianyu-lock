import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/secure_memory_consent_coordinator.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  setUp(() => installSecureInputModeForTesting(SecureInputMode.platformNative));
  tearDown(resetSecureInputRuntimeForTesting);
  _registerProtectionFailureTests();
  _registerAuthorizedConsentTests();
  _registerHighRiskProtectionTests();
  _registerWindowsDiagnosticTests();
  _registerSessionTests();
}

void _registerHighRiskProtectionTests() {
  testWidgets('high-risk mode refuses degraded memory authorization', (
    tester,
  ) async {
    resetSecureInputRuntimeForTesting();
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    final service = _FakeSecureMemoryService();
    final controller = SecureMemoryConsentController(service: service);
    bool? outcome;
    await tester.pumpWidget(
      _ConsentHarness(
        onRun: (context) async {
          outcome = await controller.ensureCredentialProtection(
            context: context,
            credentialBytes: 4096,
          );
        },
      ),
    );

    await tester.tap(find.byKey(const ValueKey<String>('run_consent')));
    await tester.pumpAndSettle();

    expect(outcome, isFalse);
    expect(service.authorizeCalls, 0);
    expect(find.byKey(const ValueKey('secure_memory_blocked')), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('secure_memory_lock_failure_dialog')),
      findsNothing,
    );
  });

  testWidgets('blocked high-risk mode still refuses degraded authorization', (
    tester,
  ) async {
    resetSecureInputRuntimeForTesting();
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    SecureInputRuntime.blockAndInvalidate();
    final service = _FakeSecureMemoryService();
    final controller = SecureMemoryConsentController(service: service);
    bool? outcome;
    await tester.pumpWidget(
      _ConsentHarness(
        onRun: (context) async {
          outcome = await controller.ensureCredentialProtection(
            context: context,
            credentialBytes: 4096,
          );
        },
      ),
    );

    await tester.tap(find.byKey(const ValueKey<String>('run_consent')));
    await tester.pumpAndSettle();

    expect(outcome, isFalse);
    expect(service.authorizeCalls, 0);
    expect(find.byKey(const ValueKey('secure_memory_blocked')), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('secure_memory_lock_failure_dialog')),
      findsNothing,
    );
  });
}

void _registerProtectionFailureTests() {
  testWidgets('zero Argon2 memory performs credential-only admission', (
    tester,
  ) async {
    final service = _FakeSecureMemoryService()..authorized = true;
    final controller = SecureMemoryConsentController(service: service);
    bool? outcome;
    await tester.pumpWidget(
      _ConsentHarness(
        onRun: (context) async {
          outcome = await controller.ensureCredentialAndOptionalKdfProtection(
            context: context,
            credentialBytes: 4096,
            argon2MemoryKib: 0,
          );
        },
      ),
    );

    await tester.tap(find.byKey(const ValueKey<String>('run_consent')));
    await tester.pumpAndSettle();

    expect(outcome, isTrue);
    expect(service.credentialProbeCalls, 1);
    expect(service.argon2ProbeCalls, 0);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets('lock-page failure defaults to cancel without native consent', (
    tester,
  ) async {
    final service = _FakeSecureMemoryService();
    final controller = SecureMemoryConsentController(service: service);
    bool? outcome;
    await tester.pumpWidget(
      _ConsentHarness(
        onRun: (context) async {
          outcome = await controller.ensureProtection(
            context: context,
            credentialBytes: 4096,
            argon2MemoryKib: 1024,
          );
        },
      ),
    );

    await tester.tap(find.byKey(const ValueKey<String>('run_consent')));
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey<String>('secure_memory_lock_failure_dialog')),
      findsOneWidget,
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('secure_memory_lock_cancel')),
    );
    await tester.pumpAndSettle();

    expect(outcome, isFalse);
    expect(service.authorizeCalls, 0);
    expect(controller.degradedProtectionAuthorized.value, isFalse);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));
}

void _registerAuthorizedConsentTests() {
  testWidgets('explicit continue authorizes only this process controller', (
    tester,
  ) async {
    final service = _FakeSecureMemoryService();
    final controller = SecureMemoryConsentController(service: service);
    bool? outcome;
    await tester.pumpWidget(
      _ConsentHarness(
        onRun: (context) async {
          outcome = await controller.ensureCredentialProtection(
            context: context,
            credentialBytes: 4096,
          );
        },
      ),
    );

    await tester.tap(find.byKey(const ValueKey<String>('run_consent')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey<String>('secure_memory_lock_continue')),
    );
    await tester.pumpAndSettle();

    expect(outcome, isTrue);
    expect(service.authorizeCalls, 1);
    expect(controller.degradedProtectionAuthorized.value, isTrue);
    expect(controller.revoke(), isTrue);
    expect(service.revokeCalls, 1);
    expect(controller.degradedProtectionAuthorized.value, isFalse);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets(
    'Android no-dump workspace proceeds without process-wide consent',
    (tester) async {
      final service = _FakeSecureMemoryService(workspaceBestEffort: true);
      final controller = SecureMemoryConsentController(service: service);
      await tester.pumpWidget(
        _ConsentHarness(bannerController: controller, onRun: (_) async {}),
      );

      final outcome = await controller.ensureProtection(
        context: tester.element(
          find.byKey(const ValueKey<String>('run_consent')),
        ),
        credentialBytes: 4096,
        argon2MemoryKib: 64 * 1024,
      );
      await tester.pumpAndSettle();

      expect(outcome, isTrue);
      expect(service.authorizeCalls, 0);
      expect(controller.degradedProtectionAuthorized.value, isFalse);
      expect(controller.bestEffortWorkspaceProtection.value, isTrue);
      expect(
        find.byKey(const ValueKey<String>('secure_memory_lock_failure_dialog')),
        findsNothing,
      );
      expect(find.textContaining('Argon2id workspace'), findsOneWidget);
    },
  );
}

void _registerWindowsDiagnosticTests() {
  testWidgets('Windows lock failure reports native cause and remediation', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.windows;
    try {
      final service = _FakeSecureMemoryService(detailed: true);
      final controller = SecureMemoryConsentController(service: service);
      bool? outcome;
      await tester.pumpWidget(
        _ConsentHarness(
          onRun: (context) async {
            outcome = await controller.ensureCredentialProtection(
              context: context,
              credentialBytes: 4096,
            );
          },
        ),
      );

      await tester.tap(find.byKey(const ValueKey<String>('run_consent')));
      await tester.pumpAndSettle();

      expect(
        find.text('Windows rejected the process working-set adjustment.'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Operating-system error code: 5'),
        findsOneWidget,
      );
      expect(find.textContaining('Current working set:'), findsOneWidget);
      expect(
        find.textContaining('Attempted minimum working set:'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Resolution: cancel; close memory-heavy programs'),
        findsOneWidget,
      );

      await tester.tap(
        find.byKey(const ValueKey<String>('secure_memory_lock_continue')),
      );
      await tester.pumpAndSettle();
      expect(outcome, isTrue);
      expect(service.authorizeCalls, 1);
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });
}

final class _ConsentHarness extends StatelessWidget {
  const _ConsentHarness({required this.onRun, this.bannerController});

  final Future<void> Function(BuildContext context) onRun;
  final SecureMemoryConsentController? bannerController;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        body: Column(
          children: <Widget>[
            Builder(
              builder: (context) => TextButton(
                key: const ValueKey<String>('run_consent'),
                onPressed: () => onRun(context),
                child: const Text('run'),
              ),
            ),
            if (bannerController case final controller?)
              SecureMemoryDegradedBanner(
                controller: controller,
                onRevoke: controller.revoke,
              ),
          ],
        ),
      ),
    );
  }
}

final class _FakeSecureMemoryService implements ToolboxSecureMemoryService {
  _FakeSecureMemoryService({
    this.detailed = false,
    this.badCredential = false,
    this.workspaceBestEffort = false,
  });

  final bool detailed;
  final bool badCredential;
  int? lastProbeBytes;
  final bool workspaceBestEffort;
  bool authorized = false;
  int authorizeCalls = 0;
  int revokeCalls = 0;
  int credentialProbeCalls = 0;
  int argon2ProbeCalls = 0;

  CryptoNativeMemoryProtection get _protection {
    if (workspaceBestEffort) {
      return CryptoNativeMemoryProtection.locked;
    }
    return authorized
        ? CryptoNativeMemoryProtection.unlockedWithSessionConsent
        : CryptoNativeMemoryProtection.lockUnavailable;
  }

  @override
  void authorizeDegradedProtectionForCurrentSession() {
    authorizeCalls += 1;
    authorized = true;
  }

  @override
  ToolboxSecureMemoryRisk probeArgon2Workspace({required int memoryKib}) {
    argon2ProbeCalls += 1;
    return ToolboxSecureMemoryRisk(
      category: ToolboxSecureMemoryCategory.argon2Workspace,
      protection: workspaceBestEffort
          ? CryptoNativeMemoryProtection.unlockedNoDump
          : _protection,
      requestedBytes: memoryKib * 1024,
    );
  }

  @override
  ToolboxSecureMemoryRisk probeCredentialMemory({int bytes = 4096}) {
    credentialProbeCalls += 1;
    lastProbeBytes = bytes;
    return ToolboxSecureMemoryRisk(
      category: ToolboxSecureMemoryCategory.credentialOrKey,
      protection: badCredential
          ? CryptoNativeMemoryProtection.unlockedNoDump
          : _protection,
      requestedBytes: bytes,
      failureReason: detailed && !authorized
          ? CryptoNativeMemoryLockFailureReason.workingSetAdjustmentFailed
          : CryptoNativeMemoryLockFailureReason.none,
      osErrorCode: detailed && !authorized ? 5 : 0,
      workingSetMinimumBytes: detailed && !authorized ? 64 * 1024 * 1024 : 0,
      workingSetMaximumBytes: detailed && !authorized ? 128 * 1024 * 1024 : 0,
      attemptedMinimumBytes: detailed && !authorized ? 80 * 1024 * 1024 : 0,
    );
  }

  @override
  void revokeDegradedProtectionForCurrentSession() {
    revokeCalls += 1;
    authorized = false;
  }
}

void _registerSessionTests() {
  const banner = ValueKey('secure_memory_degraded_banner');
  testWidgets(
    'workspace is scoped to an adopted session and never grants admission',
    (tester) async {
      final service = _FakeSecureMemoryService(workspaceBestEffort: true);
      final controller = SecureMemoryConsentController(
        service: service,
        sessionScoped: true,
      );
      final other = SecureMemoryConsentController(service: service);
      await tester.pumpWidget(
        _ConsentHarness(bannerController: controller, onRun: (_) async {}),
      );
      final context = tester.element(find.byKey(const ValueKey('run_consent')));
      expect(
        await controller.ensureProtection(
          context: context,
          credentialBytes: 65536,
          argon2MemoryKib: 65536,
        ),
        isTrue,
      );
      await tester.pumpAndSettle();
      expect(find.byKey(banner), findsNothing);
      controller.reportWorkspace(CryptoNativeMemoryProtection.unlockedNoDump);
      await tester.pumpAndSettle();
      expect(find.byKey(banner), findsOneWidget);
      expect(other.bestEffortWorkspaceProtection.value, isFalse);
      expect(
        await controller.ensureCredentialProtection(
          context: context,
          credentialBytes: 65536,
          knownCredentialBytes: 27,
        ),
        isTrue,
      );
      expect(service.lastProbeBytes, 27);
      expect(service.argon2ProbeCalls, 1);
      expect(service.credentialProbeCalls, 2);
      expect(controller.bestEffortWorkspaceProtection.value, isTrue);
      controller.reportWorkspace(CryptoNativeMemoryProtection.locked);
      await tester.pumpAndSettle();
      expect(find.byKey(banner), findsNothing);
      controller.reportWorkspace(CryptoNativeMemoryProtection.unlockedNoDump);
      controller.revoke();
      expect(controller.bestEffortWorkspaceProtection.value, isFalse);
      expect(service.authorizeCalls, 0);
    },
  );

  for (final bad in [false, true]) {
    testWidgets(
      'Android refuses an unprotected credential even in normal mode (no-dump = $bad)',
      (tester) async {
        final service = _FakeSecureMemoryService(badCredential: bad);
        final controller = SecureMemoryConsentController(service: service);
        await tester.pumpWidget(
          _ConsentHarness(bannerController: controller, onRun: (_) async {}),
        );
        expect(
          await controller.ensureProtection(
            context: tester.element(find.byKey(const ValueKey('run_consent'))),
            credentialBytes: 4096,
            argon2MemoryKib: 65536,
          ),
          isFalse,
        );
        await tester.pumpAndSettle();
        expect(
          find.byKey(const ValueKey('secure_memory_blocked')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('secure_memory_lock_continue')),
          findsNothing,
        );
        expect(service.argon2ProbeCalls, 0);
        expect(service.authorizeCalls, 0);
      },
      variant: TargetPlatformVariant.only(TargetPlatform.android),
    );
  }
}
