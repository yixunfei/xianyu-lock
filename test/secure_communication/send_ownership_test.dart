import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/conversation_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/message_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/persistence_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support.dart';

void main() {
  group('secure send plaintext ownership', _sendOwnershipTests);
  group('secure send profile admission', _profileAdmissionTests);
  group('secure send transport policy', _transportPolicyTests);
  group('protected display ownership', _protectedDisplayTests);
}

void _sendOwnershipTests() {
  test(
    'strict sends from native source and disposes it after preparation',
    () async {
      final core = TestConversationCore();
      final transport = TestTransport();
      final source = TestNativePlaintextSource(5);
      final receipt =
          await SendConversationMessageUseCase(
            core: core,
            transport: transport,
          )(
            draft: SecureMessageDraft.native(
              conversationId: ConversationId('strict-conversation'),
              kind: SecureMessageKind.text,
              source: source,
            ),
            profile: SecureCommunicationProfile.strictV1,
            selection: const SecureTransportSelection(
              kind: SecureTransportKind.relay,
              explicitUserChoice: true,
            ),
          );
      expect(receipt.accepted, isTrue);
      expect(core.nativeSourceWasActive, isTrue);
      expect(source.disposed, isTrue);
      expect(transport.lastBytes, core.committedBytes);
      expect(core.preparedProfile, SecureCommunicationProfile.strictV1);
    },
  );

  test('strict rejects Dart plaintext before core state creation', () async {
    final core = TestConversationCore();
    final useCase = SendConversationMessageUseCase(
      core: core,
      transport: TestTransport(),
    );
    await expectLater(
      useCase(
        draft: SecureMessageDraft.balancedText(
          conversationId: ConversationId('strict-conversation'),
          text: 'must not cross strict boundary',
        ),
        profile: SecureCommunicationProfile.strictV1,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
      ),
      throwsStateError,
    );
    expect(core.prepareCalls, 0);
  });

  test(
    'provider and preparation failures still dispose native sources',
    () async {
      for (final core in <TestConversationCore>[
        TestConversationCore()..mlsProviderAvailable = false,
        TestConversationCore()..throwDuringPrepare = true,
      ]) {
        final source = TestNativePlaintextSource(3);
        await expectLater(
          SendConversationMessageUseCase(
            core: core,
            transport: TestTransport(),
          )(
            draft: SecureMessageDraft.native(
              conversationId: ConversationId('failure'),
              kind: SecureMessageKind.text,
              source: source,
            ),
            profile: SecureCommunicationProfile.strictV1,
            selection: const SecureTransportSelection(
              kind: SecureTransportKind.relay,
              explicitUserChoice: true,
            ),
          ),
          throwsStateError,
        );
        expect(source.disposed, isTrue);
      }
    },
  );
}

void _profileAdmissionTests() {
  test(
    'storage-unavailable profiles fail before core state creation',
    () async {
      final core = TestConversationCore()
        ..persistenceCapabilities = SecurePersistenceCapabilities.unavailable;
      final source = TestNativePlaintextSource(5);
      await expectLater(
        SendConversationMessageUseCase(core: core, transport: TestTransport())(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('storage-unavailable'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(core.prepareCalls, 0);
      expect(source.disposed, isTrue);
    },
  );

  test(
    'profile admission is repeated after asynchronous capability probing',
    () async {
      final core = TestConversationCore();
      final transport = TestTransport()
        ..onCapabilities = () => core.protectedSurfaceAvailable = false;
      final source = TestNativePlaintextSource(5);
      await expectLater(
        SendConversationMessageUseCase(core: core, transport: transport)(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('profile-race'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(core.prepareCalls, 0);
      expect(source.disposed, isTrue);
    },
  );

  test(
    'persistence admission is repeated after asynchronous capability probing',
    () async {
      final core = TestConversationCore();
      final transport = TestTransport()
        ..onCapabilities = () {
          core.persistenceCapabilities = const SecurePersistenceCapabilities(
            encryptedStorageAvailable: true,
            durableTransactionsAvailable: false,
            rollbackProtectionAvailable: true,
          );
        };
      final source = TestNativePlaintextSource(5);
      await expectLater(
        SendConversationMessageUseCase(core: core, transport: transport)(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('persistence-race'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(core.prepareCalls, 0);
      expect(source.disposed, isTrue);
    },
  );
}

void _transportPolicyTests() {
  _registerStrictDirectDeliveryTest();
  _registerPublicCarrierChoiceTest();
  _registerAirGapChoiceTest();
  _registerUnavailableTransportTest();
  _registerCapacityRollbackTest();
  _registerTamperedReceiptTest();
  _registerAutomaticPriorityTest();
  _registerAmbiguousCapabilityTest();
  _registerInvalidCapabilityTest();
  _registerCapabilityCountLimitTest();
  _registerMalformedPreparedSendTest();
}

void _registerStrictDirectDeliveryTest() {
  test(
    'strict direct delivery requires current-operation confirmation',
    () async {
      final core = TestConversationCore();
      final source = TestNativePlaintextSource(7);
      await expectLater(
        SendConversationMessageUseCase(core: core, transport: TestTransport())(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('strict-direct'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.direct,
            explicitUserChoice: false,
          ),
        ),
        throwsStateError,
      );
      expect(core.prepareCalls, 0);
      expect(source.disposed, isTrue);
    },
  );
}

void _registerPublicCarrierChoiceTest() {
  test('public carrier requires an explicit operation choice', () async {
    final core = TestConversationCore();
    await expectLater(
      SendConversationMessageUseCase(core: core, transport: TestTransport())(
        draft: SecureMessageDraft.balancedText(
          conversationId: ConversationId('balanced'),
          text: 'hello',
        ),
        profile: SecureCommunicationProfile.balancedV1,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.publicCarrier,
          explicitUserChoice: false,
        ),
      ),
      throwsStateError,
    );
    expect(core.prepareCalls, 0);
  });
}

void _registerAirGapChoiceTest() {
  test('air-gap delivery requires an explicit operation choice', () async {
    final core = TestConversationCore();
    final source = TestNativePlaintextSource(3);
    await expectLater(
      SendConversationMessageUseCase(core: core, transport: TestTransport())(
        draft: SecureMessageDraft.native(
          conversationId: ConversationId('air-gap'),
          kind: SecureMessageKind.text,
          source: source,
        ),
        profile: SecureCommunicationProfile.balancedV1,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.airGap,
          explicitUserChoice: false,
        ),
      ),
      throwsStateError,
    );
    expect(core.prepareCalls, 0);
    expect(source.disposed, isTrue);
  });
}

void _registerUnavailableTransportTest() {
  test('unavailable transport disposes the draft before preparation', () async {
    final core = TestConversationCore();
    final source = TestNativePlaintextSource(7);
    await expectLater(
      SendConversationMessageUseCase(
        core: core,
        transport: TestTransport(
          capabilities: const <SecureTransportCapability>[],
        ),
      )(
        draft: SecureMessageDraft.native(
          conversationId: ConversationId('unavailable'),
          kind: SecureMessageKind.text,
          source: source,
        ),
        profile: SecureCommunicationProfile.strictV1,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
      ),
      throwsA(CommunicationOperationIssue.transportUnavailable),
    );
    expect(source.disposed, isTrue);
    expect(core.prepareCalls, 0);
    expect(core.discardCalls, 0);
  });
}

void _registerCapacityRollbackTest() {
  test(
    'a capability that cannot carry the prepared capsule rolls it back',
    () async {
      final core = TestConversationCore();
      final source = TestNativePlaintextSource(7);
      await expectLater(
        SendConversationMessageUseCase(
          core: core,
          transport: TestTransport(
            capabilities: const <SecureTransportCapability>[
              SecureTransportCapability(
                kind: SecureTransportKind.relay,
                state: SecureCapabilityState.supported,
                reasonCode: 'too-small',
                maxBytes: 2,
              ),
            ],
          ),
        )(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('capacity'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(source.disposed, isTrue);
      expect(core.prepareCalls, 1);
      expect(core.discardCalls, 1);
      expect(core.discardedMessageIds, contains('local-message'));
      expect(core.transportAccepted, isFalse);
    },
  );
}

void _registerTamperedReceiptTest() {
  test('tampered transport receipts never mark the outbox accepted', () async {
    for (final tamper in <void Function(TestTransport)>[
      (transport) => transport.receiptDigestOverride = Uint8List(32),
      (transport) => transport.receiptLengthOverride = 2,
      (transport) => transport.receiptStatus =
          SecureTransportReceiptStatus.sessionCommitted,
      (transport) =>
          transport.receiptTransportOverride = SecureTransportKind.direct,
    ]) {
      final core = TestConversationCore();
      final transport = TestTransport();
      tamper(transport);
      await expectLater(
        SendConversationMessageUseCase(core: core, transport: transport)(
          draft: SecureMessageDraft.balancedText(
            conversationId: ConversationId('receipt'),
            text: 'receipt binding',
          ),
          profile: SecureCommunicationProfile.balancedV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(core.transportAccepted, isFalse);
      expect(core.discardCalls, 1);
    }
  });
}

void _registerAutomaticPriorityTest() {
  test('automatic selection uses stable privacy-aware priority', () async {
    final core = TestConversationCore();
    final transport = TestTransport(
      capabilities: const <SecureTransportCapability>[
        SecureTransportCapability(
          kind: SecureTransportKind.relay,
          state: SecureCapabilityState.supported,
          reasonCode: 'relay',
          maxBytes: 2 * 1024 * 1024,
        ),
        SecureTransportCapability(
          kind: SecureTransportKind.lan,
          state: SecureCapabilityState.supported,
          reasonCode: 'lan',
          maxBytes: 2 * 1024 * 1024,
        ),
      ],
    )..receiptTransportOverride = SecureTransportKind.lan;
    final receipt =
        await SendConversationMessageUseCase(core: core, transport: transport)(
          draft: SecureMessageDraft.balancedText(
            conversationId: ConversationId('automatic'),
            text: 'priority',
          ),
          profile: SecureCommunicationProfile.balancedV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.automatic,
            explicitUserChoice: false,
          ),
        );
    expect(receipt.transport, SecureTransportKind.lan);
  });
}

void _registerAmbiguousCapabilityTest() {
  test(
    'duplicate capabilities fail closed instead of using adapter order',
    () async {
      final core = TestConversationCore();
      await expectLater(
        SendConversationMessageUseCase(
          core: core,
          transport: TestTransport(
            capabilities: const <SecureTransportCapability>[
              SecureTransportCapability(
                kind: SecureTransportKind.relay,
                state: SecureCapabilityState.supported,
                reasonCode: 'one',
                maxBytes: 1024,
              ),
              SecureTransportCapability(
                kind: SecureTransportKind.relay,
                state: SecureCapabilityState.supported,
                reasonCode: 'two',
                maxBytes: 1024,
              ),
            ],
          ),
        )(
          draft: SecureMessageDraft.balancedText(
            conversationId: ConversationId('ambiguous'),
            text: 'reject',
          ),
          profile: SecureCommunicationProfile.balancedV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsA(CommunicationOperationIssue.transportAmbiguous),
      );
      expect(core.prepareCalls, 0);
    },
  );
}

void _registerInvalidCapabilityTest() {
  test('malformed capability diagnostics are treated as unavailable', () async {
    final core = TestConversationCore();
    await expectLater(
      SendConversationMessageUseCase(
        core: core,
        transport: TestTransport(
          capabilities: const <SecureTransportCapability>[
            SecureTransportCapability(
              kind: SecureTransportKind.relay,
              state: SecureCapabilityState.supported,
              reasonCode: '',
              maxBytes: 1024,
            ),
          ],
        ),
      )(
        draft: SecureMessageDraft.balancedText(
          conversationId: ConversationId('invalid-capability'),
          text: 'reject',
        ),
        profile: SecureCommunicationProfile.balancedV1,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
      ),
      throwsA(CommunicationOperationIssue.transportAmbiguous),
    );
    expect(core.prepareCalls, 0);
  });
}

void _registerCapabilityCountLimitTest() {
  test(
    'oversized capability responses fail closed before preparation',
    () async {
      final core = TestConversationCore();
      final capabilities = List<SecureTransportCapability>.filled(
        SecureCommunicationLimits.maxTransportCapabilityCount + 1,
        const SecureTransportCapability(
          kind: SecureTransportKind.relay,
          state: SecureCapabilityState.supported,
          reasonCode: 'bounded',
          maxBytes: 1024,
        ),
        growable: false,
      );
      final source = TestNativePlaintextSource(4);
      await expectLater(
        SendConversationMessageUseCase(
          core: core,
          transport: TestTransport(capabilities: capabilities),
        )(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('capability-count'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(source.disposed, isTrue);
      expect(core.prepareCalls, 0);
    },
  );
}

void _registerMalformedPreparedSendTest() {
  test(
    'malformed core result is rolled back before transport dispatch',
    () async {
      final core = TestConversationCore()
        ..preparedLocalMessageId = 'bad\u202eoperation';
      final source = TestNativePlaintextSource(4);
      await expectLater(
        SendConversationMessageUseCase(core: core, transport: TestTransport())(
          draft: SecureMessageDraft.native(
            conversationId: ConversationId('malformed-result'),
            kind: SecureMessageKind.text,
            source: source,
          ),
          profile: SecureCommunicationProfile.strictV1,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
        ),
        throwsStateError,
      );
      expect(source.disposed, isTrue);
      expect(core.discardCalls, 1);
      expect(core.transportAccepted, isFalse);
    },
  );
}

void _protectedDisplayTests() {
  test(
    'successful display returns ownership and disposes the handle',
    () async {
      final handle = TestProtectedMessageHandle();
      final surface = TestProtectedSurface();
      await ShowProtectedMessageUseCase(surface)(
        profile: SecureCommunicationProfile.strictV1,
        message: handle,
      );
      expect(surface.showCalls, 1);
      expect(handle.disposed, isTrue);
    },
  );

  test('unsupported and failing surfaces both dispose the handle', () async {
    for (final surface in <TestProtectedSurface>[
      TestProtectedSurface(supported: false),
      TestProtectedSurface(throwDuringShow: true),
    ]) {
      final handle = TestProtectedMessageHandle();
      await expectLater(
        ShowProtectedMessageUseCase(surface)(
          profile: SecureCommunicationProfile.strictV1,
          message: handle,
        ),
        throwsStateError,
      );
      expect(handle.disposed, isTrue);
    }
  });
}
