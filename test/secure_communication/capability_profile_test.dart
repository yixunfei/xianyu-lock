import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/contact_trust_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/conversation_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/persistence_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_time_slot.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/secure_communication_input_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support.dart';

void main() {
  group('secure communication capability boundaries', _capabilityTests);
  group('secure communication profile and trust gates', _profileTests);
}

void _capabilityTests() {
  _registerCapabilitySnapshotTest();
  _registerUnknownCapabilityTest();
  _registerPartialCapabilityTest();
  _registerUnsupportedInvitationCapabilityTest();
  _registerEncodedInputTest();
  _registerReceiptValidationTest();
  _registerUint64AdmissionTest();
  _registerSecureTimeSlotTest();
}

void _registerSecureTimeSlotTest() {
  test('secure time slots use floored UTC Unix minutes', () {
    final instant = DateTime.parse('1970-01-01T01:01:59.999+01:00');
    expect(SecureTimeSlot.fromDateTime(instant), 1);
    expect(
      SecureTimeSlot.start(1),
      DateTime.utc(1970, DateTime.january, 1, 0, 1),
    );
    expect(
      () => SecureTimeSlot.fromDateTime(
        DateTime.fromMillisecondsSinceEpoch(-1, isUtc: true),
      ),
      throwsArgumentError,
    );
    expect(
      () => SecureTimeSlot.start(SecureCommunicationLimits.maxUint64),
      throwsArgumentError,
    );
  });
}

void _registerUnsupportedInvitationCapabilityTest() {
  test('unsupported invitation capability bits fail before the gateway', () {
    final gateway = TestIdentityGateway();
    final identity = CreateIdentityUseCase(gateway)(
      notBeforeSlot: 1,
      notAfterSlot: 2,
    );
    expect(
      () => CreateInvitationUseCase(gateway)(
        identity: identity,
        keyPackageReference: Uint8List.fromList(List<int>.filled(32, 1)),
        keyPackage: Uint8List.fromList(<int>[1]),
        createdSlot: 1,
        expiresSlot: 2,
        capabilities: 1,
      ),
      throwsArgumentError,
    );
    expect(gateway.createInvitationCalls, 0);
    identity.dispose();
  });
}

void _registerCapabilitySnapshotTest() {
  test('ABI v1 capability bits remain independently inspectable', () {
    const snapshot = SecureCommunicationNativeCapabilities(
      abiVersion: 1,
      bits:
          SecureCommunicationNativeCapability.identity |
          SecureCommunicationNativeCapability.capsuleInspection,
      probeSucceeded: true,
    );
    expect(snapshot.identity, isTrue);
    expect(snapshot.invitation, isFalse);
    expect(snapshot.capsuleInspection, isTrue);
    expect(snapshot.anyCoreCapability, isTrue);
    expect(snapshot.allCoreCapabilities, isFalse);
    expect(
      SecureCommunicationNativeCapabilities.unavailable.anyCoreCapability,
      isFalse,
    );
  });
}

void _registerUnknownCapabilityTest() {
  test('unknown native capability bits fail closed', () {
    const unknown = SecureCommunicationNativeCapabilities(
      abiVersion: 1,
      bits: SecureCommunicationNativeCapability.all | (1 << 62),
      probeSucceeded: true,
    );
    expect(unknown.structurallyValid, isFalse);
    expect(unknown.unknownBits, 1 << 62);
    expect(unknown.identity, isFalse);
    expect(unknown.allCoreCapabilities, isFalse);

    const negative = SecureCommunicationNativeCapabilities(
      abiVersion: 1,
      bits: -1,
      probeSucceeded: true,
    );
    expect(negative.structurallyValid, isFalse);
    expect(negative.anyCoreCapability, isFalse);
  });
}

void _registerPartialCapabilityTest() {
  test('identity use cases honor partial native capabilities', () {
    final gateway = TestIdentityGateway(invitationSupported: false);
    final identity = CreateIdentityUseCase(gateway)(
      notBeforeSlot: 1,
      notAfterSlot: 2,
    );
    expect(
      () => CreateInvitationUseCase(gateway)(
        identity: identity,
        keyPackageReference: Uint8List.fromList(List<int>.filled(32, 1)),
        keyPackage: Uint8List.fromList(<int>[1]),
        createdSlot: 1,
        expiresSlot: 2,
        capabilities: 0,
      ),
      throwsStateError,
    );
    identity.dispose();
  });
}

void _registerEncodedInputTest() {
  test('encoded input accepts v1 and rejects the retired v2 prefix', () {
    expect(
      SecureCommunicationEncodedInputCodec.decode('0a 0b 0c', maximumBytes: 3),
      orderedEquals(<int>[10, 11, 12]),
    );
    expect(
      SecureCommunicationEncodedInputCodec.decode('cvt1.CgsM', maximumBytes: 3),
      orderedEquals(<int>[10, 11, 12]),
    );
    expect(
      () => SecureCommunicationEncodedInputCodec.decode(
        'cvt2.CgsM',
        maximumBytes: 3,
      ),
      throwsFormatException,
    );
  });
}

void _registerReceiptValidationTest() {
  test(
    'transport receipts reject unbounded or control-bearing operation ids',
    () {
      expect(
        () => TransportDispatchReceipt(
          operationId: 'bad\noperation',
          transport: SecureTransportKind.relay,
          accepted: false,
          capsuleDigest: Uint8List(32),
          capsuleLength: 1,
        ),
        throwsArgumentError,
      );
      expect(
        () => TransportDispatchReceipt(
          operationId: 'x' * 129,
          transport: SecureTransportKind.relay,
          accepted: false,
          capsuleDigest: Uint8List(32),
          capsuleLength: 1,
        ),
        throwsArgumentError,
      );
      expect(
        () => TransportDispatchReceipt(
          operationId: '\u202eoperation',
          transport: SecureTransportKind.relay,
          accepted: false,
          capsuleDigest: Uint8List(32),
          capsuleLength: 1,
        ),
        throwsArgumentError,
      );
      expect(
        () => TransportDispatchReceipt(
          operationId: 'é' * 65,
          transport: SecureTransportKind.relay,
          accepted: false,
          capsuleDigest: Uint8List(32),
          capsuleLength: 1,
        ),
        throwsArgumentError,
      );
    },
  );
}

void _registerUint64AdmissionTest() {
  test('Dart FFI numeric admission is bounded and non-negative', () {
    expect(
      SecureCommunicationLimits.isValidUint64(
        SecureCommunicationLimits.maxUint64,
      ),
      isTrue,
    );
    expect(SecureCommunicationLimits.isValidUint64(-1), isFalse);
    expect(
      () => SecureCommunicationLimits.requireUint64(-1, 'slot'),
      throwsArgumentError,
    );
  });
}

void _profileTests() {
  test('every profile requires all atomic persistence capabilities', () {
    const incomplete = <SecurePersistenceCapabilities>[
      SecurePersistenceCapabilities(
        encryptedStorageAvailable: false,
        durableTransactionsAvailable: true,
        rollbackProtectionAvailable: true,
      ),
      SecurePersistenceCapabilities(
        encryptedStorageAvailable: true,
        durableTransactionsAvailable: false,
        rollbackProtectionAvailable: true,
      ),
      SecurePersistenceCapabilities(
        encryptedStorageAvailable: true,
        durableTransactionsAvailable: true,
        rollbackProtectionAvailable: false,
      ),
    ];
    for (final profile in SecureCommunicationProfile.values) {
      for (final persistence in incomplete) {
        expect(
          isProfileAdmissible(
            profile: profile,
            protectedSurfaceAvailable: true,
            persistence: persistence,
          ),
          isFalse,
        );
      }
    }
  });

  test('strict requires a protected surface while balanced is explicit', () {
    expect(
      isProfileAdmissible(
        profile: SecureCommunicationProfile.strictV1,
        protectedSurfaceAvailable: false,
        persistence: SecurePersistenceCapabilities.fullyAvailable,
      ),
      isFalse,
    );
    expect(
      isProfileAdmissible(
        profile: SecureCommunicationProfile.balancedV1,
        protectedSurfaceAvailable: false,
        persistence: SecurePersistenceCapabilities.fullyAvailable,
      ),
      isTrue,
    );
  });

  test('verified trust cannot silently downgrade or replace identity', () {
    expect(
      ContactTrustState.verified.transitionTo(ContactTrustState.unverified),
      ContactTrustTransitionResult.blocked,
    );
    expect(
      ContactTrustState.verified.transitionTo(ContactTrustState.keyChanged),
      ContactTrustTransitionResult.allowed,
    );
  });
}
