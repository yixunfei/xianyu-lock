import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_identity_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_session_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_workflow_controller.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_workflow_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_runtime_probe.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_page.dart';
import 'package:flutter/material.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_durable_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_lan_panel.dart';

import 'secure_communication/navigation_test_support.dart';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  _navigationTests();
  _mobilePickerLifecycleTests();
  _identityEntryTests();
  _identityCreationTest();
  _identityRecoveryLifecycleTests();
  _unavailablePlatformTests();
  _nativeDisplayLifecycleTests();
  _desktopSavePickerTest();
}

void _navigationTests() {
  testWidgets('workspace navigation retains the identity and channel owner', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 900);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final fixture = _Fixture(exists: true);
    await tester.pumpWidget(fixture.app());
    await tester.pumpAndSettle();
    final durable = tester.state(find.byType(SecureCommunicationDurablePanel));
    final lan = tester.state(
      find.byType(SecureCommunicationLanPanel, skipOffstage: false),
    );
    final probes = fixture.probes;
    expect(find.byKey(const ValueKey('secure_durable_pair')), findsNothing);
    for (final destination in SecureCommunicationDestination.values) {
      await navigateCommunication(tester, destination);
      expect(fixture.opened, isTrue);
      expect(fixture.recovers, 1);
      expect(fixture.probes, probes);
      expect(
        tester.state(find.byType(SecureCommunicationDurablePanel)),
        same(durable),
      );
      expect(
        tester.state(
          find.byType(SecureCommunicationLanPanel, skipOffstage: false),
        ),
        same(lan),
      );
      expect(tester.takeException(), isNull);
    }
    tester.view.physicalSize = const Size(375, 812);
    await tester.pumpAndSettle();
    await navigateCommunication(tester, SecureCommunicationDestination.pairing);
    expect(find.byKey(const ValueKey('secure_durable_pair')), findsOneWidget);
    expect(
      find.byKey(const ValueKey('communication_channel_send')),
      findsOneWidget,
    );
    expect(
      tester.state(find.byType(SecureCommunicationDurablePanel)),
      same(durable),
    );
    expect(fixture.recovers, 1);
    expect(fixture.probes, probes);
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 40)));
}

void _identityEntryTests() {
  testWidgets(
    'module entry restores an existing identity before strict admission',
    (tester) async {
      final fixture = _Fixture(exists: true);
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      expect(fixture.recovers, 1);
      expect(fixture.creates, 0);
      expect(_strictEnabled(tester), isTrue);
      expect(_button(tester, 'pair').onPressed, isNotNull);
      expect(_button(tester, 'export_recovery').onPressed, isNotNull);
      expect(_button(tester, 'import_recovery').onPressed, isNull);
      await tester.pumpWidget(const SizedBox());
      expect(fixture.opened, isFalse);
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      expect(fixture.recovers, 2);
      expect(fixture.creates, 0);
      expect(_strictEnabled(tester), isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets(
    'first use offers creation without treating missing identity as platform failure',
    (tester) async {
      final fixture = _Fixture(exists: false);
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      expect(fixture.recovers, 1);
      expect(fixture.creates, 0);
      expect(_strictEnabled(tester), isFalse);
      expect(
        find.text('Local communication identity required'),
        findsOneWidget,
      );
      expect(
        find.byKey(
          const ValueKey('secure_communication_missing_gates'),
          skipOffstage: false,
        ),
        findsNothing,
      );
      expect(_button(tester, 'identity').onPressed, isNotNull);
      expect(_button(tester, 'pair').onPressed, isNull);
      expect(_button(tester, 'import_recovery').onPressed, isNotNull);
      expect(_button(tester, 'export_recovery').onPressed, isNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets('corrupt identity cannot become a new identity through startup', (
    tester,
  ) async {
    final fixture = _Fixture(exists: true)..recoveryError = 16;
    await tester.pumpWidget(fixture.app());
    await tester.pumpAndSettle();
    expect(fixture.recovers, 1);
    expect(fixture.creates, 0);
    expect(_strictEnabled(tester), isFalse);
    expect(_button(tester, 'identity').onPressed, isNull);
    expect(_button(tester, 'import_recovery').onPressed, isNull);
    expect(_button(tester, 'restore').onPressed, isNotNull);
    expect(
      find.textContaining('Storage requires original command recovery'),
      findsOneWidget,
    );
  }, timeout: const Timeout(Duration(seconds: 30)));
}

void _identityCreationTest() {
  testWidgets(
    'explicit first-use creation enables strict communication and survives reopening',
    (tester) async {
      final directory = Directory.systemTemp.createTempSync('cvt-startup-');
      addTearDown(() => directory.deleteSync(recursive: true));
      final fixture = _Fixture(exists: false)
        ..supportDirectory = () async => directory;
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      expect(fixture.creates, 0);
      await navigateCommunication(
        tester,
        SecureCommunicationDestination.pairing,
      );
      await tester.ensureVisible(
        find.byKey(const ValueKey('secure_durable_identity')),
      );
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const ValueKey('secure_durable_identity')));
        final clock = Stopwatch()..start();
        while (!fixture.creation.isCompleted &&
            clock.elapsed < const Duration(seconds: 5)) {
          await tester.pump();
          await Future<void>.delayed(const Duration(milliseconds: 10));
        }
      });
      await tester.pumpAndSettle();
      expect(fixture.creates, 1);
      expect(_strictEnabled(tester), isTrue);
      expect(_button(tester, 'pair').onPressed, isNotNull);
      await tester.pumpWidget(const SizedBox());
      expect(fixture.opened, isFalse);
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      expect(fixture.creates, 1);
      expect(fixture.recovers, 2);
      expect(_strictEnabled(tester), isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _identityRecoveryLifecycleTests() {
  testWidgets(
    'leaving the module during restore closes the identity and discards late evidence',
    (tester) async {
      final barrier = Completer<void>();
      final fixture = _Fixture(exists: true)..openingBarrier = barrier;
      await tester.pumpWidget(fixture.app());
      await tester.pump();
      await tester.pump();
      expect(fixture.opened, isTrue);
      await tester.pumpWidget(const SizedBox());
      barrier.complete();
      await tester.pumpAndSettle();
      expect(fixture.opened, isFalse);
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets(
    'interrupted startup retries recovery after returning to the foreground',
    (tester) async {
      final barrier = Completer<void>();
      final fixture = _Fixture(exists: true)..openingBarrier = barrier;
      addTearDown(
        () => tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        ),
      );
      await tester.pumpWidget(fixture.app());
      await tester.pump();
      await tester.pump();
      expect(fixture.opened, isTrue);
      _pauseChannelHost(tester);
      barrier.complete();
      await tester.pumpAndSettle();
      expect(fixture.opened, isFalse);
      expect(_strictEnabled(tester), isFalse);
      _resumeChannelHost(tester);
      await tester.pumpAndSettle();
      expect(fixture.recovers, 2);
      expect(fixture.creates, 0);
      expect(_strictEnabled(tester), isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _unavailablePlatformTests() {
  testWidgets(
    'missing identity never conceals an unavailable protected display',
    (tester) async {
      final fixture = _Fixture(exists: false)..displayAvailable = false;
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      expect(fixture.recovers, 1);
      expect(_strictEnabled(tester), isFalse);
      expect(
        find.byKey(
          const ValueKey('secure_communication_missing_gates'),
          skipOffstage: false,
        ),
        findsOneWidget,
      );
      expect(_button(tester, 'identity').onPressed, isNotNull);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets('unavailable platform never attempts identity recovery', (
    tester,
  ) async {
    final fixture = _Fixture(exists: true)..platformAvailable = false;
    await tester.pumpWidget(fixture.app());
    await tester.pumpAndSettle();
    expect(fixture.recovers, 0);
    expect(_strictEnabled(tester), isFalse);
    expect(_button(tester, 'identity').onPressed, isNull);
    expect(
      find.byKey(
        const ValueKey('secure_communication_missing_gates'),
        skipOffstage: false,
      ),
      findsOneWidget,
    );
  }, timeout: const Timeout(Duration(seconds: 30)));
}

void _nativeDisplayLifecycleTests() {
  testWidgets(
    'owned native display preserves evidence and waits for Flutter focus before adoption',
    (tester) async {
      final prompts = ToolboxNativePromptInteractionCoordinator();
      addTearDown(prompts.dispose);
      var cancellations = 0;
      const channel = MethodChannel(toolboxSecureSecretChannelName);
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
        call,
      ) async {
        if (call.method == 'cancelActiveSensitiveAction') cancellations++;
        return {
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'status': 'completed',
          'nativeCode': null,
        };
      });
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          channel,
          null,
        ),
      );
      final fixture = _Fixture(exists: true)..nativePrompts = prompts;
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      final probesBefore = fixture.probes;
      final interaction = prompts.tryBegin(purpose: 'credential-reveal')!;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pumpAndSettle();
      expect(cancellations, 0);
      expect(fixture.probes, probesBefore);
      expect(find.text('Verifying security capabilities'), findsNothing);
      expect(
        find.byKey(
          const ValueKey('secure_communication_missing_gates'),
          skipOffstage: false,
        ),
        findsNothing,
      );
      expect(_button(tester, 'pair').onPressed, isNull);
      expect(prompts.markPromptReturned(interaction), isTrue);
      expect(prompts.complete(interaction), isFalse);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      _setViewFocus(tester, focused: true);
      await tester.pumpAndSettle();
      expect(prompts.complete(interaction), isTrue);
      expect(_strictEnabled(tester), isTrue);
      expect(_button(tester, 'pair').onPressed, isNotNull);
      expect(fixture.probes, probesBefore);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );

  testWidgets(
    'hidden host cancels an owned native display and revalidates on return',
    (tester) async {
      final prompts = ToolboxNativePromptInteractionCoordinator();
      addTearDown(prompts.dispose);
      final fixture = _Fixture(exists: true)..nativePrompts = prompts;
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      final probesBefore = fixture.probes;
      final interaction = prompts.tryBegin(purpose: 'credential-reveal')!;
      _pauseChannelHost(tester);
      await tester.pumpAndSettle();
      expect(interaction.phase, ToolboxNativePromptInteractionPhase.cancelled);
      expect(prompts.complete(interaction), isFalse);
      final revalidation = Completer<void>();
      fixture.openingBarrier = revalidation;
      _resumeChannelHost(tester);
      await tester.pump();
      expect(_strictEnabled(tester), isFalse);
      revalidation.complete();
      await tester.pumpAndSettle();
      expect(fixture.probes, greaterThan(probesBefore));
      expect(_strictEnabled(tester), isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _desktopSavePickerTest() {
  testWidgets(
    'save dialog focus notifications cannot trigger a platform probe before it returns',
    (tester) async {
      final picker = ToolboxPickerInteractionCoordinator();
      addTearDown(picker.dispose);
      final fixture = _Fixture(exists: true)..picker = picker;
      await tester.pumpWidget(fixture.app());
      await tester.pumpAndSettle();
      final probesBefore = fixture.probes;
      final interaction = picker.begin(
        purpose: 'communication-artifact-export',
      );
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pumpAndSettle();
      expect(_button(tester, 'pair').onPressed, isNull);
      expect(find.text('Verifying security capabilities'), findsNothing);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      _setViewFocus(tester, focused: true);
      await tester.pumpAndSettle();
      expect(fixture.probes, probesBefore);
      expect(picker.markPickerReturned(interaction), isTrue);
      expect(await picker.waitUntilAdoptable(interaction), isTrue);
      expect(picker.beginProviderMaterialization(interaction), isTrue);
      expect(picker.complete(interaction), isTrue);
      expect(_strictEnabled(tester), isTrue);
    },
    timeout: const Timeout(Duration(seconds: 30)),
  );
}

void _mobilePickerLifecycleTests() {
  for (final abandoned in [false, true]) {
    testWidgets(
      'mobile save picker ${abandoned ? 'timeout revokes' : 'return preserves'} the controlled host',
      (tester) async {
        final picker = ToolboxPickerInteractionCoordinator(
          allowHostSuspensionWhilePickerOwnsUi: true,
        );
        addTearDown(picker.dispose);
        final fixture = _Fixture(exists: true)..picker = picker;
        await tester.pumpWidget(fixture.app());
        await tester.pumpAndSettle();
        final probesBefore = fixture.probes;
        final interaction = picker.begin(
          purpose: 'communication-artifact-export',
        );
        _pauseChannelHost(tester);
        await tester.pumpAndSettle();
        expect(interaction.isCancelled, isFalse);
        expect(_button(tester, 'pair').onPressed, isNull);
        if (abandoned) {
          picker.cancel(
            interaction,
            reason: ToolboxPickerCancellationReason.pickerTimedOut,
          );
          await tester.pumpAndSettle();
        }
        _resumeChannelHost(tester);
        await tester.pumpAndSettle();
        if (abandoned) {
          expect(fixture.probes, greaterThan(probesBefore));
          expect(interaction.isCancelled, isTrue);
        } else {
          expect(fixture.probes, probesBefore);
          expect(picker.markPickerReturned(interaction), isTrue);
          expect(await picker.waitUntilAdoptable(interaction), isTrue);
          expect(picker.beginProviderMaterialization(interaction), isTrue);
          expect(picker.complete(interaction), isTrue);
        }
        expect(_strictEnabled(tester), isTrue);
      },
      timeout: const Timeout(Duration(seconds: 30)),
    );
  }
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

OutlinedButton _button(WidgetTester tester, String name) =>
    tester.widget<OutlinedButton>(
      find.byKey(ValueKey('secure_durable_$name'), skipOffstage: false),
    );

bool _strictEnabled(WidgetTester tester) => tester
    .widget<SegmentedButton<SecureCommunicationProfile>>(
      find.byType(
        SegmentedButton<SecureCommunicationProfile>,
        skipOffstage: false,
      ),
    )
    .segments
    .singleWhere(
      (segment) => segment.value == SecureCommunicationProfile.strictV1,
    )
    .enabled;

final class _Fixture
    implements
        SecureCommunicationRuntimeProbePort,
        SecureCommunicationDurableIdentityGateway,
        SecureCommunicationDurablePairingGateway,
        SecureCommunicationDurableJobGateway,
        SecureCommunicationDurableWorkflowGateway {
  _Fixture({required this.exists});
  bool exists;
  bool opened = false;
  bool platformAvailable = true;
  ToolboxNativePromptInteractionCoordinator? nativePrompts;
  ToolboxPickerInteractionCoordinator? picker;
  int probes = 0;
  bool displayAvailable = true;
  Completer<void>? openingBarrier;
  final creation = Completer<void>();
  Future<Directory> Function() supportDirectory = () async =>
      Directory.systemTemp;
  int? recoveryError;
  int recovers = 0;
  int creates = 0;

  Widget app() => MaterialApp(
    locale: const Locale('en'),
    home: SecureCommunicationPage(
      runtimeProbe: this,
      nativePromptCoordinator: nativePrompts,
      pickerCoordinator: picker,
      supportDirectory: supportDirectory,
      workflowFactory: ({required runtimeAdmitted, required revalidate}) =>
          SecureCommunicationDurableWorkflowController(
            identities: SecureCommunicationDurableIdentityUseCases(this),
            pairing: SecureCommunicationDurablePairingUseCases(this),
            sessions: SecureCommunicationDurableSessionUseCases(
              this,
              revalidate: revalidate,
            ),
            catalog: this,
            runtimeAdmitted: runtimeAdmitted,
          ),
    ),
  );

  @override
  Future<SecureCommunicationRuntimeProbeResult> probe() async {
    probes++;
    if (opened) await openingBarrier?.future;
    const supported = SecurePlatformPrimitiveCapability.supported();
    final platform = platformAvailable
        ? SecurePlatformSecuritySnapshot(
            platform: SecureCommunicationPlatform.windows,
            protectedDisplay: displayAvailable
                ? supported
                : const SecurePlatformPrimitiveCapability(
                    state: SecurePlatformCapabilityState.unavailable,
                    reason: SecurePlatformCapabilityReason
                        .hostCapabilityUnavailable,
                  ),
            nativeSecretHandles: supported,
            deviceKeyWrapping: supported,
            encryptedRecordStore: supported,
            exactRollbackCheckpoint: supported,
            nativePairingConfirmation: supported,
          )
        : SecurePlatformSecuritySnapshot.unavailable(
            platform: SecureCommunicationPlatform.android,
            reason: SecurePlatformCapabilityReason.hostCapabilityUnavailable,
          );
    final native = SecureCommunicationNativeCapabilities(
      abiVersion: 1,
      bits: platformAvailable ? (opened ? 123007 : 41015) : 7,
      probeSucceeded: true,
    );
    return SecureCommunicationRuntimeProbeResult(
      nativeCapabilities: native,
      platformSecurity: platform,
      admission: SecureCommunicationRuntimeAdmission(
        nativeAbiCompatible: true,
        identityAvailable: true,
        identityRecoveryAvailable: native.identityRecovery,
        nativeDeviceKeyBindingAvailable: native.deviceKeyBinding,
        mlsProviderAvailable: native.mlsSession,
        protectedMessageIoAvailable: native.protectedMessageIo,
        nativeEncryptedStorageAvailable: native.encryptedStorage,
        nativeDurableTransactionsAvailable: native.durablePersistence,
        nativeRollbackProtectionAvailable: native.rollbackProtection,
        platform: platform,
      ),
    );
  }

  @override
  bool get durableIdentitySupported => true;
  @override
  bool get durableWorkflowSupported => true;
  @override
  Future<List<SecureCommunicationDurableWorkflowEntry>> readWorkflows({
    required CommunicationIdentityHandle identity,
  }) async => [];
  @override
  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  }) {
    recovers++;
    if (!exists || recoveryError != null) {
      throw SecureCommunicationNativeException(
        operation: 'durable_identity_recover',
        code: recoveryError ?? 14,
      );
    }
    opened = true;
    return _Identity(() => opened = false);
  }

  @override
  SecureCommunicationDurableIdentityHandle createDurableIdentity({
    required String directoryPath,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    creates++;
    exists = true;
    opened = true;
    creation.complete();
    return _Identity(() => opened = false);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnimplementedError();
}

void _pauseChannelHost(WidgetTester tester) {
  for (final state in [
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.paused,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
}

void _resumeChannelHost(WidgetTester tester) {
  for (final state in [
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
}

final class _Identity implements SecureCommunicationDurableIdentityHandle {
  _Identity(this.close);
  final void Function() close;

  @override
  SecureCommunicationDurableIdentityFacts get facts =>
      SecureCommunicationDurableIdentityFacts.fromNative(
        recoveryGeneration: 1,
        certificateSerial: 1,
        rootPublicKey: Uint8List.fromList(List<int>.filled(32, 1)),
        mlsLeafSignaturePublicKey: Uint8List.fromList(List<int>.filled(32, 2)),
        certificateHash: Uint8List.fromList(List<int>.filled(32, 3)),
      );

  @override
  void dispose() => close();
  @override
  dynamic noSuchMethod(Invocation invocation) => throw UnimplementedError();
}
