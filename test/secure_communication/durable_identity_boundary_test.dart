import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_identity_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_bindings.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_native_stub.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerTestsPart1();
  _registerTestsPart2();
}

void _registerTestsPart1() {
  test('cached native borrows stay local and respect revocation', () {
    var active = true;
    final reference = CommunicationNativeReference(() => active ? 1 : 0);
    final port = ReceivePort();
    addTearDown(port.close);
    expect(reference.handleForNativePlatformUse, 1);
    expect(() => port.sendPort.send(reference), throwsArgumentError);
    active = false;
    expect(() => reference.handleForNativePlatformUse, throwsStateError);
  });

  test('durable identity ABI structs have stable 64-bit layouts', () {
    expect(sizeOf<CvtSecureCommunicationDurableIdentityCreateRequestV1>(), 48);
    expect(sizeOf<CvtSecureCommunicationDurableIdentityRecoverRequestV1>(), 32);
    expect(sizeOf<CvtSecureCommunicationDurableIdentityRequestV1>(), 24);
    expect(sizeOf<CvtSecureCommunicationDurableIdentityRotateRequestV1>(), 40);
    expect(sizeOf<CvtSecureCommunicationDurableIdentityResultV1>(), 136);
  });

  test(
    'durable identity facts copy public arrays and reject malformed data',
    () {
      final root = _bytes(32, 1);
      final leaf = _bytes(32, 2);
      final hash = _bytes(32, 3);
      final facts = SecureCommunicationDurableIdentityFacts.fromNative(
        recoveryGeneration: 1,
        certificateSerial: 1,
        rootPublicKey: root,
        mlsLeafSignaturePublicKey: leaf,
        certificateHash: hash,
      );
      root[0] = 99;
      leaf[0] = 99;
      hash[0] = 99;
      expect(facts.rootPublicKey[0], 1);
      expect(facts.mlsLeafSignaturePublicKey[0], 2);
      expect(facts.certificateHash[0], 3);

      expect(
        () => SecureCommunicationDurableIdentityFacts.fromNative(
          recoveryGeneration: 0,
          certificateSerial: 1,
          rootPublicKey: _bytes(32, 1),
          mlsLeafSignaturePublicKey: _bytes(32, 2),
          certificateHash: _bytes(32, 3),
        ),
        throwsArgumentError,
      );
      expect(
        () => SecureCommunicationDurableIdentityFacts.fromNative(
          recoveryGeneration: 1,
          certificateSerial: 1,
          rootPublicKey: Uint8List(32),
          mlsLeafSignaturePublicKey: _bytes(32, 2),
          certificateHash: _bytes(32, 3),
        ),
        throwsArgumentError,
      );
    },
  );

  test(
    'durable identity use cases fail closed before an unavailable gateway',
    () {
      final gateway = _FakeDurableIdentityGateway(supported: false);
      final useCases = SecureCommunicationDurableIdentityUseCases(gateway);

      expect(
        () => useCases.create(
          directoryPath: r'C:\vault',
          notBeforeSlot: 1,
          notAfterSlot: 2,
        ),
        throwsStateError,
      );
      expect(gateway.createCalls, 0);
    },
  );
}

void _registerTestsPart2() {
  test('durable identity use cases validate paths and windows', () {
    final gateway = _FakeDurableIdentityGateway(supported: true);
    final useCases = SecureCommunicationDurableIdentityUseCases(gateway);

    expect(
      () => useCases.create(
        directoryPath: 'relative/path',
        notBeforeSlot: 1,
        notAfterSlot: 2,
      ),
      throwsArgumentError,
    );
    expect(
      () => useCases.create(
        directoryPath: r'C:\vault',
        notBeforeSlot: 2,
        notAfterSlot: 2,
      ),
      throwsArgumentError,
    );
    expect(
      () => useCases.create(
        directoryPath: 'C:\u0000vault',
        notBeforeSlot: 1,
        notAfterSlot: 2,
      ),
      throwsArgumentError,
    );
    expect(gateway.createCalls, 0);
  });

  test('durable identity use cases preserve opaque handle ownership', () {
    final gateway = _FakeDurableIdentityGateway(supported: true);
    final useCases = SecureCommunicationDurableIdentityUseCases(gateway);

    final identity = useCases.create(
      directoryPath: r'C:\vault',
      notBeforeSlot: 1,
      notAfterSlot: 2,
    );
    expect(identity, same(gateway.handle));
    expect(gateway.createCalls, 1);
    final rotated = useCases.rotate(
      identity: identity,
      notBeforeSlot: 2,
      notAfterSlot: 3,
    );
    expect(rotated.recoveryGeneration, 2);
    expect(gateway.rotateCalls, 1);
    expect(useCases.inspect(identity: identity).certificateSerial, 1);
    identity.dispose();
    expect(gateway.handle.disposed, isTrue);
  });

  test('platform stub keeps durable identity unavailable', () {
    const gateway = SecureCommunicationNativeGateway();
    expect(gateway.durableIdentitySupported, isFalse);
    expect(
      () =>
          SecureCommunicationDurableIdentityUseCases(gateway)
              .recover(directoryPath: r'C:\vault'),
      throwsStateError,
    );
  });
}

Uint8List _bytes(int length, int seed) =>
    Uint8List.fromList(List<int>.generate(length, (index) => seed + index));

final class _FakeDurableIdentityGateway
    implements SecureCommunicationDurableIdentityGateway {
  _FakeDurableIdentityGateway({required this.supported})
    : handle = _FakeDurableIdentityHandle(_facts(1, 1));

  final bool supported;
  final _FakeDurableIdentityHandle handle;
  int createCalls = 0;
  int rotateCalls = 0;

  @override
  bool get durableIdentitySupported => supported;

  @override
  SecureCommunicationDurableIdentityHandle createDurableIdentity({
    required String directoryPath,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    createCalls += 1;
    return handle;
  }

  @override
  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  }) => handle;

  @override
  SecureCommunicationDurableIdentityFacts inspectDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
  }) => identity.facts;

  @override
  SecureCommunicationDurableIdentityFacts rotateDurableIdentity({
    required SecureCommunicationDurableIdentityHandle identity,
    required int notBeforeSlot,
    required int notAfterSlot,
  }) {
    rotateCalls += 1;
    return _facts(2, 2);
  }
}

SecureCommunicationDurableIdentityFacts _facts(int generation, int serial) =>
    SecureCommunicationDurableIdentityFacts.fromNative(
      recoveryGeneration: generation,
      certificateSerial: serial,
      rootPublicKey: _bytes(32, 1),
      mlsLeafSignaturePublicKey: _bytes(32, 2),
      certificateHash: _bytes(32, 3),
    );

final class _FakeDurableIdentityHandle
    implements SecureCommunicationDurableIdentityHandle {
  _FakeDurableIdentityHandle(this.facts);

  @override
  SecureCommunicationDurableIdentityFacts facts;

  bool disposed = false;

  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() {
        if (disposed) {
          throw StateError('disposed');
        }
        return 1;
      });

  @override
  Uint8List exportCertificate() => _bytes(64, 4);

  @override
  Uint8List exportRootPublicKey() => facts.rootPublicKey;

  @override
  void dispose() {
    disposed = true;
  }
}
