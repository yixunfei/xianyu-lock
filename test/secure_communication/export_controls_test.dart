import 'dart:async';
import 'dart:convert';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_export_controls.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('communication-export-test');

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (_) async => null);
  });
  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, null);
  });

  testWidgets('copy exports exact envelope and expires owned clipboard', (
    tester,
  ) async {
    final fixture = _Fixture();
    await tester.pumpWidget(fixture.app());
    await tester.tap(find.byKey(const ValueKey('secure_durable_copy')));
    await tester.pumpAndSettle();
    expect(fixture.copied, utf8.decode(fixture.artifact.encode()));
    expect(find.textContaining('ciphertext copied'), findsOneWidget);
    expect(
      SecureCommunicationArtifact.decode(
        Uint8List.fromList(utf8.encode(fixture.copied!)),
      ).bytes,
      fixture.artifact.bytes,
    );
    await tester.pump(const Duration(seconds: 31));
    expect(fixture.copied, isEmpty);
    await fixture.clipboard.dispose();
  });

  testWidgets('clipboard capacity rejection preserves file export', (
    tester,
  ) async {
    final fixture = _Fixture(payloadBytes: 256 * 1024);
    await tester.pumpWidget(fixture.app());
    await tester.tap(find.byKey(const ValueKey('secure_durable_copy')));
    await tester.pumpAndSettle();
    expect(fixture.copied, isNull);
    expect(find.textContaining('exceeds clipboard capacity'), findsOneWidget);
    expect(fixture.failure, CommunicationOperationIssue.clipboardCapacity);
    await tester.tap(find.byKey(const ValueKey('secure_durable_export')));
    await tester.pumpAndSettle();
    expect(fixture.saves, 1);
    await fixture.clipboard.dispose();
  });

  _registerExportBoundaries();
  _registerPlatformFailureTests();
  _registerCompactLayoutTest();
}

void _registerPlatformFailureTests() {
  for (final status in ['knownNotWritten', 'indeterminate']) {
    testWidgets('native $status is reported without an ordinary retry', (
      tester,
    ) async {
      var writes = 0;
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (
        call,
      ) async {
        if (call.method == 'getCapabilities') {
          return {
            'protocolVersion': 1,
            'sensitiveWriteAvailable': true,
            'ordinaryOwnedWriteAvailable': true,
            'maximumTtlSeconds': 600,
            'maximumUtf8Bytes': 256 * 1024,
          };
        }
        if (call.method == 'copySensitive') {
          writes++;
          return {
            'protocolVersion': 1,
            'status': status,
            'ownershipId': null,
            'cleanupScheduled': false,
          };
        }
        return null;
      });
      final fixture = _Fixture();
      await tester.pumpWidget(fixture.app());
      await tester.tap(find.byKey(const ValueKey('secure_durable_copy')));
      await tester.pumpAndSettle();
      expect(writes, 1);
      expect(fixture.copied, isNull);
      expect(
        fixture.failure,
        status == 'knownNotWritten'
            ? CommunicationOperationIssue.copyFailed
            : CommunicationOperationIssue.copyIndeterminate,
      );
      expect(
        find.textContaining(
          status == 'knownNotWritten' ? 'Copy failed' : 'Copy outcome unknown',
        ),
        findsOneWidget,
      );
      await fixture.clipboard.dispose();
    });
  }
}

void _registerCompactLayoutTest() {
  testWidgets('export actions fit a narrow mobile viewport', (tester) async {
    tester.view.physicalSize = const Size(320, 720);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final fixture = _Fixture();
    await tester.pumpWidget(fixture.app());
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    for (final id in ['export', 'copy']) {
      final bounds = tester.getRect(find.byKey(ValueKey('secure_durable_$id')));
      expect(bounds.left, greaterThanOrEqualTo(0));
      expect(bounds.right, lessThanOrEqualTo(320));
    }
    await fixture.clipboard.dispose();
  });
}

final class _Fixture {
  _Fixture({int payloadBytes = 4})
    : artifact = SecureCommunicationArtifact(
        kind: 'invitation',
        generation: Uint8List.fromList(List.filled(16, 3)),
        senderRole: 1,
        slot: 15,
        bytes: Uint8List.fromList(List.filled(payloadBytes, 7)),
      );

  final SecureCommunicationArtifact artifact;
  bool current = true;
  int saves = 0;
  String? copied;
  Object? failure;
  late final clipboard = ToolboxSecureClipboardClient(
    channel: _channel,
    ordinaryWriter: (text) async => copied = text,
    ordinaryReader: () async => copied,
  );

  Widget app({bool enabled = true}) => MaterialApp(
    home: Scaffold(
      body: SecureCommunicationExportControls(
        artifact: artifact,
        enabled: enabled,
        run: (action) async {
          try {
            if (current) await action();
          } on Object catch (error) {
            failure = error;
          }
        },
        isCurrent: () => current,
        save: () async => saves++,
        clipboard: clipboard,
      ),
    ),
  );
}

void _registerExportBoundaries() {
  testWidgets('revoked admission while probing prevents clipboard write', (
    tester,
  ) async {
    final pending = Completer<Object?>();
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(_channel, (_) => pending.future);
    final fixture = _Fixture();
    await tester.pumpWidget(fixture.app());
    await tester.tap(find.byKey(const ValueKey('secure_durable_copy')));
    await tester.pump();
    fixture.current = false;
    pending.complete(null);
    await tester.pumpAndSettle();
    expect(fixture.copied, isNull);
    messenger.setMockMethodCallHandler(_channel, null);
    await fixture.clipboard.dispose();
  });

  testWidgets('disabled export controls cannot copy or navigate', (
    tester,
  ) async {
    final fixture = _Fixture();
    await tester.pumpWidget(fixture.app(enabled: false));
    expect(
      tester.widget<IconButton>(find.byType(IconButton)).onPressed,
      isNull,
    );
    for (final button in tester.widgetList<OutlinedButton>(
      find.byType(OutlinedButton),
    )) {
      expect(button.onPressed, isNull);
    }
    await fixture.clipboard.dispose();
  });

  testWidgets('communication ciphertext has no secondary crypto handoff', (
    tester,
  ) async {
    final fixture = _Fixture();
    await tester.pumpWidget(fixture.app());
    expect(
      find.byKey(const ValueKey('secure_durable_text_crypto')),
      findsNothing,
    );
    expect(
      find.byKey(const ValueKey('secure_durable_steganography')),
      findsNothing,
    );
    await fixture.clipboard.dispose();
  });
}
