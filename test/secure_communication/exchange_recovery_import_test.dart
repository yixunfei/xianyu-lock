import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_identity_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_identity_recovery.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_protected_identity_recovery.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_strategy.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_exchange_actions.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_public_card_actions.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_recovery_actions.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/secure_input_runtime_test_support.dart';
import 'product_flow_support.dart';

void main() {
  tearDown(resetSecureInputRuntimeForTesting);
  testWidgets(
    'recovery payload uses a protected key and adopts caller-owned identity',
    (tester) async {
      final state = await _pump(tester);
      final config = state.widget as _RecoveryHarness;
      final local = FlowInvitation(3);
      final peer = FlowInvitation(4);
      final admission = FlowAdmission();
      state
        ..localInvitation = local
        ..peerInvitation = peer
        ..admission = admission
        ..generation = flowBytes(16, 9)
        ..phase = 3
        ..epoch = 2;

      await state.receiveExchangePayload(_payload());

      expect(config.strategy.calls, 1);
      expect(config.strategy.lastPrompt?.maximumUtf8Bytes, 64);
      expect(config.gateway.artifact?.bytes, [1, 2, 3]);
      expect(config.gateway.key?.credential, same(config.strategy.key));
      expect(config.strategy.key.disposed, isTrue);
      expect(state.identity, same(config.gateway.imported));
      expect(state.workflow.restoredIdentity, same(state.identity));
      expect(state.ownsIdentity, isTrue);
      expect(state.workflow.sessionKeys, isEmpty);
      expect(local.disposed && peer.disposed && admission.disposed, isTrue);
      expect(state.generation, isNull);
      expect(state.phase, 0);
      expect(state.epoch, 0);
      expect(config.gateway.imported.disposed, isFalse);
      await tester.pumpWidget(const SizedBox.shrink());
      expect(config.gateway.imported.disposed, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 15)),
  );
  _registerRevocationTests();
}

void _registerRevocationTests() {
  for (final change in ['identity', 'session', 'workflow']) {
    testWidgets('recovery rejects $change change during protected import', (
      tester,
    ) async {
      final state = await _pump(tester);
      final config = state.widget as _RecoveryHarness;
      final owner = state.workflow;
      config.gateway.onImport = () async {
        switch (change) {
          case 'identity':
            state.identity = config.fixture.identity;
          case 'session':
            await state.attach(9);
          case 'workflow':
            state.workflow = config.fixture.controller(() => state.available);
            owner.dispose();
        }
      };

      await expectLater(
        state.receiveExchangePayload(_payload()),
        throwsA(CommunicationOperationIssue.sessionMismatch),
      );

      expect(config.strategy.key.disposed, isTrue);
      expect(config.gateway.imported.disposed, isTrue);
      expect(state.ownsIdentity, isFalse);
      expect(state.workflow.restoredIdentity, isNull);
      expect(state.identity, isNot(same(config.gateway.imported)));
      await tester.pumpWidget(const SizedBox.shrink());
    }, timeout: const Timeout(Duration(seconds: 15)));
  }
}

SecureCommunicationExchangePayload _payload() =>
    SecureCommunicationExchangePayload.identityRecovery(
      IdentityRecoveryFileCodec.encode(
        IdentityRecoveryArtifact(Uint8List.fromList([1, 2, 3])),
      ),
    );

Future<_RecoveryState> _pump(WidgetTester tester) async {
  final strategy = _RecoveryKeyStrategy();
  SecureInputRuntime.install(
    mode: SecureInputMode.flutterSecure,
    flutterStrategy: strategy,
    platformStrategy: _RecoveryKeyStrategy(SecureInputMode.platformNative),
  );
  await tester.pumpWidget(
    MaterialApp(home: _RecoveryHarness(ProductFlowFixture(), strategy)),
  );
  return tester.state<_RecoveryState>(find.byType(_RecoveryHarness));
}

class _RecoveryHarness extends ProductFlowHarness {
  _RecoveryHarness(super.fixture, this.strategy);
  final _RecoveryKeyStrategy strategy;
  final gateway = _RecoveryGateway();

  @override
  State<ProductFlowHarness> createState() => _RecoveryState();
}

class _RecoveryState extends ProductFlowState
    with
        SecureCommunicationPublicCardActions<ProductFlowHarness>,
        SecureCommunicationRecoveryActions<ProductFlowHarness>,
        SecureCommunicationExchangeActions<ProductFlowHarness> {
  @override
  SecureCommunicationProtectedIdentityRecoveryGateway get protectedRecovery =>
      (widget as _RecoveryHarness).gateway;

  @override
  SecureCommunicationChannelSession get publicCardChannels =>
      throw StateError('Recovery must not access contact card channels.');

  @override
  void initState() {
    super.initState();
    identity = null;
    secrets = ToolboxSecureSecretService();
  }
}

class _RecoveryGateway
    implements SecureCommunicationProtectedIdentityRecoveryGateway {
  final imported = FlowIdentity();
  IdentityRecoveryArtifact? artifact;
  NativeIdentityRecoveryKey? key;
  Future<void> Function()? onImport;

  @override
  Future<SecureCommunicationDurableIdentityHandle> importProtected({
    required String directoryPath,
    required IdentityRecoveryArtifact artifact,
    required ProtectedIdentityRecoveryKey recoveryKey,
  }) async {
    this.artifact = artifact;
    key = recoveryKey as NativeIdentityRecoveryKey;
    expect((key!.credential as _RecoveryCredential).disposed, isFalse);
    await onImport?.call();
    return imported;
  }

  @override
  Future<ProtectedIdentityRecoveryExport> exportProtected({
    required SecureCommunicationDurableIdentityHandle identity,
  }) => throw StateError('Import must not export recovery material.');
}

class _RecoveryKeyStrategy implements SecureInputStrategy {
  _RecoveryKeyStrategy([this.mode = SecureInputMode.flutterSecure]);

  final key = _RecoveryCredential();
  int calls = 0;
  ToolboxSecureSecretPrompt? lastPrompt;

  @override
  final SecureInputMode mode;

  @override
  void invalidate() {}

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) async {
    calls++;
    lastPrompt = prompt;
    return ToolboxSecureSecretResult.accepted(key);
  }
}

class _RecoveryCredential implements CryptoNativeCredentialHandle {
  bool disposed = false;

  @override
  void dispose() => disposed = true;

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw StateError('Recovery key must remain opaque.');
}
