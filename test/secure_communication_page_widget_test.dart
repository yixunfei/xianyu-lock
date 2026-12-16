import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/runtime_capability_admission.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/platform_security_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_runtime_probe.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_page.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_durable_panel.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_ephemeral_panel.dart';
import 'package:flutter/material.dart';

import 'secure_communication/navigation_test_support.dart';

import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  _registerProbeGateTest();
  _registerRefreshTest();
  _registerRaceTest();
  _registerEphemeralDialogTest();
  _registerRelaySelectionTest();
}

void _registerRelaySelectionTest() {
  testWidgets(
    'explicit relay fallback updates selection and reveals configuration',
    (tester) async {
      _setCompactViewport(tester);
      final probe = _SequenceRuntimeProbe([
        Future.value(_fullyAdmittedResult()),
      ]);
      await tester.pumpWidget(_app(probe));
      await tester.pumpAndSettle();
      await navigateCommunication(
        tester,
        SecureCommunicationDestination.channels,
      );
      final panel = find.byType(SecureCommunicationDurablePanel);
      final before = tester.widget<SecureCommunicationDurablePanel>(panel);
      expect(before.selectedTransport, SecureTransportKind.automatic);
      expect(before.explicitTransportChoice, isFalse);
      // The direct panel invokes this callback only after the explicit click.
      before.onSelectRelay!();
      await tester.pumpAndSettle();
      final after = tester.widget<SecureCommunicationDurablePanel>(panel);
      expect(after.selectedTransport, SecureTransportKind.relay);
      expect(after.explicitTransportChoice, isTrue);
      expect(
        find.byKey(const ValueKey('communication_relay_configure')),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 20)),
  );
}

void _registerEphemeralDialogTest() {
  testWidgets('risk dialog cannot reauthorize after a background round trip', (
    tester,
  ) async {
    final result = _result(
      nativeBits:
          SecureCommunicationNativeCapability.identity |
          SecureCommunicationNativeCapability.invitation |
          SecureCommunicationNativeCapability.capsuleInspection,
      platform: _platformSnapshot(persistenceAvailable: false),
      ephemeralAvailable: true,
    );
    final probe = _SequenceRuntimeProbe([
      Future.value(result),
      Future.value(result),
    ]);
    await tester.pumpWidget(_app(probe));
    await tester.pumpAndSettle();
    void selectEphemeral() => tester
        .widget<SegmentedButton<SecureCommunicationProfile>>(
          find.byType(
            SegmentedButton<SecureCommunicationProfile>,
            skipOffstage: false,
          ),
        )
        .onSelectionChanged!({SecureCommunicationProfile.softwareEphemeralV1});
    selectEphemeral();
    await tester.pumpAndSettle();
    for (final state in [
      AppLifecycleState.inactive,
      AppLifecycleState.hidden,
      AppLifecycleState.paused,
      AppLifecycleState.hidden,
      AppLifecycleState.inactive,
      AppLifecycleState.resumed,
    ]) {
      tester.binding.handleAppLifecycleStateChanged(state);
    }
    await tester.pumpAndSettle();
    final consent = find.text('I understand the risks and want to continue');
    await tester.tap(consent);
    await tester.pumpAndSettle();
    expect(find.byType(SecureCommunicationEphemeralPanel), findsNothing);
    selectEphemeral();
    await tester.pumpAndSettle();
    await tester.tap(consent);
    await tester.pumpAndSettle();
    expect(find.byType(SecureCommunicationEphemeralPanel), findsOneWidget);
    expect(find.textContaining('Communication is unavailable'), findsNothing);
    expect(find.textContaining('通信不可用'), findsNothing);
    final close = find.byKey(const ValueKey('secure_ephemeral_close'));
    tester.widget<OutlinedButton>(close).onPressed!();
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey('secure_ephemeral_acknowledge')),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 20)));
}

void _registerProbeGateTest() {
  testWidgets('stays closed while probing and names missing strict gates', (
    tester,
  ) async {
    _setCompactViewport(tester);
    final response = Completer<SecureCommunicationRuntimeProbeResult>();
    final probe = _SequenceRuntimeProbe(
      <Future<SecureCommunicationRuntimeProbeResult>>[response.future],
    );

    await tester.pumpWidget(_app(probe));
    await tester.pump();

    expect(find.text('Verifying security capabilities'), findsWidgets);
    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isFalse,
    );
    expect(_refreshButton(tester).onPressed, isNull);

    response.complete(_missingPersistenceResult());
    await tester.pumpAndSettle();
    await _openDetails(tester);

    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isFalse,
    );
    expect(
      _segment(tester, SecureCommunicationProfile.balancedV1).enabled,
      isFalse,
    );
    expect(find.text('Platform device-key wrapping'), findsOneWidget);
    expect(find.text('Not integrated'), findsNWidgets(2));
    expect(
      find.byKey(const ValueKey<String>('secure_communication_missing_gates')),
      findsOneWidget,
    );
    expect(_refreshButton(tester).onPressed, isNotNull);

    final identityButton = tester.widget<FilledButton>(
      find.byKey(
        const ValueKey<String>('secure_communication_identity_self_test'),
      ),
    );
    final invitationButton = tester.widget<FilledButton>(
      find.byKey(
        const ValueKey<String>('secure_communication_create_invitation'),
      ),
    );
    expect(identityButton.onPressed, isNotNull);
    expect(invitationButton.onPressed, isNull);
    for (final name in [
      'identity',
      'restore',
      'pair',
      'import',
      'invitation',
      'confirm',
    ]) {
      final button = tester.widget<OutlinedButton>(
        find.byKey(ValueKey('secure_durable_$name'), skipOffstage: false),
      );
      expect(
        button.onPressed,
        isNull,
        reason: 'durable $name must remain gated',
      );
    }
    expect(tester.takeException(), isNull);
  });
}

void _registerRefreshTest() {
  testWidgets('refresh revalidates admission before enabling profiles', (
    tester,
  ) async {
    _setCompactViewport(tester);
    final refreshed = Completer<SecureCommunicationRuntimeProbeResult>();
    final probe = _SequenceRuntimeProbe(
      <Future<SecureCommunicationRuntimeProbeResult>>[
        Future<SecureCommunicationRuntimeProbeResult>.value(
          _missingPersistenceResult(),
        ),
        refreshed.future,
      ],
    );

    await tester.pumpWidget(_app(probe));
    await tester.pumpAndSettle();
    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isFalse,
    );

    await navigateCommunication(
      tester,
      SecureCommunicationDestination.channels,
    );
    final refreshFinder = find.byKey(
      const ValueKey<String>('secure_communication_refresh_capabilities'),
    );
    await tester.ensureVisible(refreshFinder);
    await tester.pumpAndSettle();
    await tester.tap(refreshFinder);
    await tester.pump();
    expect(_refreshButton(tester).onPressed, isNull);
    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isFalse,
    );

    refreshed.complete(_fullyAdmittedResult());
    await tester.pumpAndSettle();

    expect(probe.calls, 2);
    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isTrue,
    );
    expect(
      _segment(tester, SecureCommunicationProfile.balancedV1).enabled,
      isTrue,
    );
    expect(find.text('Available'), findsWidgets);
  });
}

void _registerRaceTest() {
  testWidgets('an obsolete probe cannot overwrite a newer result', (
    tester,
  ) async {
    _setCompactViewport(tester);
    final obsolete = Completer<SecureCommunicationRuntimeProbeResult>();
    final current = Completer<SecureCommunicationRuntimeProbeResult>();
    final firstProbe = _SequenceRuntimeProbe(
      <Future<SecureCommunicationRuntimeProbeResult>>[obsolete.future],
    );
    final secondProbe = _SequenceRuntimeProbe(
      <Future<SecureCommunicationRuntimeProbeResult>>[current.future],
    );

    await tester.pumpWidget(_app(firstProbe));
    await tester.pump();
    await tester.pumpWidget(_app(secondProbe));
    await tester.pump();

    current.complete(_fullyAdmittedResult());
    await tester.pumpAndSettle();
    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isTrue,
    );

    obsolete.complete(_missingPersistenceResult());
    await tester.pump();
    expect(
      _segment(tester, SecureCommunicationProfile.strictV1).enabled,
      isTrue,
    );
    expect(firstProbe.calls, 1);
    expect(secondProbe.calls, 1);
  });
}

Widget _app(SecureCommunicationRuntimeProbePort probe) => MaterialApp(
  locale: const Locale('en'),
  home: SecureCommunicationPage(runtimeProbe: probe),
);

void _setCompactViewport(WidgetTester tester) {
  tester.view.physicalSize = const Size(375, 900);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

ButtonSegment<SecureCommunicationProfile> _segment(
  WidgetTester tester,
  SecureCommunicationProfile profile,
) => tester
    .widget<SegmentedButton<SecureCommunicationProfile>>(
      find.byType(
        SegmentedButton<SecureCommunicationProfile>,
        skipOffstage: false,
      ),
    )
    .segments
    .singleWhere((segment) => segment.value == profile);

Future<void> _openDetails(WidgetTester tester) async {
  await navigateCommunication(tester, SecureCommunicationDestination.security);
  for (final key in ['communication_capability_details']) {
    final tile = find.descendant(
      of: find.byKey(ValueKey(key)),
      matching: find.byType(ExpansionTile),
    );
    await tester.ensureVisible(tile);
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(of: tile, matching: find.byType(ListTile)).first,
    );
    await tester.pumpAndSettle();
  }
}

IconButton _refreshButton(WidgetTester tester) => tester.widget<IconButton>(
  find.byKey(
    const ValueKey<String>('secure_communication_refresh_capabilities'),
    skipOffstage: false,
  ),
);

SecureCommunicationRuntimeProbeResult _missingPersistenceResult() {
  const nativeBits =
      SecureCommunicationNativeCapability.identity |
      SecureCommunicationNativeCapability.invitation |
      SecureCommunicationNativeCapability.capsuleInspection |
      SecureCommunicationNativeCapability.mlsSession |
      SecureCommunicationNativeCapability.protectedMessageIo;
  final platform = _platformSnapshot(persistenceAvailable: false);
  return _result(nativeBits: nativeBits, platform: platform);
}

SecureCommunicationRuntimeProbeResult _fullyAdmittedResult() {
  const nativeBits =
      SecureCommunicationNativeCapability.identity |
      SecureCommunicationNativeCapability.invitation |
      SecureCommunicationNativeCapability.capsuleInspection |
      SecureCommunicationNativeCapability.mlsSession |
      SecureCommunicationNativeCapability.durablePersistence |
      SecureCommunicationNativeCapability.rollbackProtection |
      SecureCommunicationNativeCapability.encryptedStorage |
      SecureCommunicationNativeCapability.identityRecovery |
      SecureCommunicationNativeCapability.deviceKeyBinding |
      SecureCommunicationNativeCapability.protectedMessageIo;
  return _result(
    nativeBits: nativeBits,
    platform: _platformSnapshot(persistenceAvailable: true),
  );
}

SecureCommunicationRuntimeProbeResult _result({
  required int nativeBits,
  required SecurePlatformSecuritySnapshot platform,
  bool ephemeralAvailable = false,
}) {
  final native = SecureCommunicationNativeCapabilities(
    abiVersion: 1,
    bits: nativeBits,
    probeSucceeded: true,
  );
  final admission = SecureCommunicationRuntimeAdmission(
    nativeAbiCompatible: native.abiCompatible && native.structurallyValid,
    identityAvailable: native.identity,
    identityRecoveryAvailable: native.identityRecovery,
    nativeDeviceKeyBindingAvailable: native.deviceKeyBinding,
    mlsProviderAvailable: native.mlsSession,
    protectedMessageIoAvailable: native.protectedMessageIo,
    nativeEncryptedStorageAvailable: native.encryptedStorage,
    nativeDurableTransactionsAvailable: native.durablePersistence,
    nativeRollbackProtectionAvailable: native.rollbackProtection,
    softwareEphemeralProviderAvailable: ephemeralAvailable,
    platform: platform,
  );
  return SecureCommunicationRuntimeProbeResult(
    nativeCapabilities: native,
    platformSecurity: platform,
    admission: admission,
  );
}

SecurePlatformSecuritySnapshot _platformSnapshot({
  required bool persistenceAvailable,
}) {
  const supported = SecurePlatformPrimitiveCapability.supported();
  const missing = SecurePlatformPrimitiveCapability(
    state: SecurePlatformCapabilityState.unavailable,
    reason: SecurePlatformCapabilityReason.notIntegrated,
  );
  return SecurePlatformSecuritySnapshot(
    platform: SecureCommunicationPlatform.android,
    protectedDisplay: supported,
    nativeSecretHandles: supported,
    deviceKeyWrapping: persistenceAvailable ? supported : missing,
    encryptedRecordStore: persistenceAvailable ? supported : missing,
    exactRollbackCheckpoint: supported,
    nativePairingConfirmation: supported,
  );
}

final class _SequenceRuntimeProbe
    implements SecureCommunicationRuntimeProbePort {
  _SequenceRuntimeProbe(this._responses);

  final List<Future<SecureCommunicationRuntimeProbeResult>> _responses;
  int calls = 0;

  @override
  Future<SecureCommunicationRuntimeProbeResult> probe() {
    if (calls >= _responses.length) {
      throw StateError('No fake runtime probe response remains.');
    }
    return _responses[calls++];
  }
}
