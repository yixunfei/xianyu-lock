import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_rendezvous_controller.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_rendezvous_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerCredentialTests();
  _registerLifecycleTests();
}

void _registerCredentialTests() {
  test('peer credentials round trip without creator capability', () {
    final room = _room();
    final credentials = CommunicationRendezvousPeerCredentials.fromRoom(room);
    final decoded = CommunicationRendezvousPeerCredentials.decode(
      credentials.encode(),
    );
    expect(decoded.endpoint, room.endpoint);
    expect(decoded.route, room.route);
    expect(decoded.peerToken, room.peerToken);
    expect(decoded.bindingDigest, orderedEquals(room.bindingDigest));
    expect(decoded.openRoom().creatorToken, isNull);
    expect(
      () => CommunicationRendezvousPeerCredentials.fromRoom(decoded.openRoom()),
      throwsArgumentError,
    );
  });

  test(
    'credentials reject unknown fields, malformed digest and oversized text',
    () {
      final encoded = CommunicationRendezvousPeerCredentials.fromRoom(_room())
          .encode();
      expect(
        () => CommunicationRendezvousPeerCredentials.decode(
          encoded.replaceFirst('"version":1', '"version":2'),
        ),
        throwsFormatException,
      );
      expect(
        () => CommunicationRendezvousPeerCredentials.decode(
          encoded.replaceFirst(
            RegExp(r'"bindingDigest":"[^"]+"'),
            '"bindingDigest":"bad"',
          ),
        ),
        throwsFormatException,
      );
      expect(
        () => CommunicationRendezvousPeerCredentials.decode('x' * 4097),
        throwsFormatException,
      );
    },
  );
}

void _registerLifecycleTests() {
  _registerRoomLifecycleTests();
  _registerPeerCredentialBindingTests();
}

void _registerRoomLifecycleTests() {
  _oneTimeOfferTests();
  test('late room after disposal is closed and never adopted', () async {
    final roomReady = Completer<CommunicationRendezvousRoom>();
    final port = _Port(roomFuture: roomReady.future);
    final controller = CommunicationRendezvousController(
      port: port,
      revalidate: () async {},
      isCurrent: () => true,
    );
    final create = controller.createRoom(
      admission: _Admission(),
      sessionBinding: _digest(),
    );
    await port.createStarted.future;
    await controller.dispose();
    roomReady.complete(_room());
    await expectLater(create, throwsA(CommunicationOperationIssue.cancelled));
    expect(controller.open, isFalse);
    expect(port.closedRooms, hasLength(1));
  });

  test(
    'wait failure clears the abandoned room and prevents stale reuse',
    () async {
      final port = _Port()..failWait = true;
      final controller = CommunicationRendezvousController(
        port: port,
        revalidate: () async {},
        isCurrent: () => true,
      );
      await controller.createRoom(
        admission: _Admission(),
        sessionBinding: _digest(),
      );
      await expectLater(controller.waitForPeerOffer(), throwsStateError);
      expect(controller.open, isFalse);
      expect(controller.phase, CommunicationRendezvousPhase.idle);
      await expectLater(
        controller.publishOffer(Uint8List(1)),
        throwsA(isA<CommunicationRendezvousControllerException>()),
      );
      await controller.dispose();
    },
  );

  test('closing a waiting room cancels the wait and burns the room', () async {
    final port = _Port(waitFuture: Completer<Uint8List>().future);
    final controller = CommunicationRendezvousController(
      port: port,
      revalidate: () async {},
      isCurrent: () => true,
    );
    await controller.createRoom(
      admission: _Admission(),
      sessionBinding: _digest(),
    );
    final wait = expectLater(
      controller.waitForPeerOffer(),
      throwsA(CommunicationOperationIssue.cancelled),
    );
    await Future<void>.delayed(Duration.zero);
    await controller.closeRoom();
    await wait;
    expect(controller.open, isFalse);
    expect(port.closedRooms, hasLength(1));
    await controller.dispose();
  });
}

void _registerPeerCredentialBindingTests() {
  test(
    'peer credentials retain creator binding across different admissions',
    () async {
      final controller = CommunicationRendezvousController(
        port: _Port(),
        revalidate: () async {},
        isCurrent: () => true,
      );
      final credentials = CommunicationRendezvousPeerCredentials(
        endpoint: Uri.parse('https://rendezvous.example/v1'),
        route: _encoded(16, 5),
        peerToken: _encoded(32, 4),
        bindingDigest: _digest(),
        expiresAt: DateTime.now().add(const Duration(minutes: 1)),
      );
      await controller.adoptPeerCredentials(
        credentials,
        admission: _Admission(),
        sessionBinding: _digest(),
      );
      expect(controller.open, isTrue);
      expect(controller.peerCredentials, isNull);
      await controller.dispose();
    },
  );

  test('peer credentials reject a different native session binding', () async {
    final controller = CommunicationRendezvousController(
      port: _Port(),
      revalidate: () async {},
      isCurrent: () => true,
    );
    final credentials = CommunicationRendezvousPeerCredentials.fromRoom(
      _room(),
    );
    await expectLater(
      controller.adoptPeerCredentials(
        credentials,
        admission: _Admission(),
        sessionBinding: Uint8List.fromList(List.filled(32, 9)),
      ),
      throwsA(
        isA<CommunicationRendezvousControllerException>().having(
          (error) => error.code,
          'code',
          403,
        ),
      ),
    );
    await controller.dispose();
  });
}

CommunicationRendezvousRoom _room() => CommunicationRendezvousRoom(
  endpoint: Uri.parse('https://rendezvous.example/v1'),
  route: _encoded(16, 5),
  creatorToken: _encoded(32, 3),
  peerToken: _encoded(32, 4),
  bindingDigest: _digest(),
  expiresAt: DateTime.now().add(const Duration(minutes: 1)),
  creator: true,
);

String _encoded(int length, int value) => base64Url
    .encode(Uint8List.fromList(List.filled(length, value)))
    .replaceAll('=', '');

Uint8List _digest() => Uint8List.fromList(List<int>.generate(32, (i) => i + 1));

final class _Admission implements SecureCommunicationDurableAdmissionHandle {
  _Admission()
    : _facts = SecureCommunicationDurablePairingFacts.fromNative(
        identityGeneration: 1,
        certificateSerial: 1,
        invitationId: Uint8List.fromList(List.filled(16, 1)),
        invitationDigest: Uint8List.fromList(List.filled(32, 2)),
        admissionId: Uint8List.fromList(List.filled(16, 3)),
        keyPackageReference: Uint8List.fromList(List.filled(32, 4)),
        keyPackageHash: Uint8List.fromList(List.filled(32, 5)),
        rootPublicKey: Uint8List.fromList(List.filled(32, 6)),
        certificateHash: Uint8List.fromList(List.filled(32, 7)),
        mlsLeafSignaturePublicKey: Uint8List.fromList(List.filled(32, 8)),
        bindingDigest: Uint8List.fromList(List.filled(32, 99)),
        suiteId: 0x0003,
        trustMethod: 2,
        handleKind: 2,
        verificationFlags: 63,
      );

  final SecureCommunicationDurablePairingFacts _facts;
  @override
  SecureCommunicationDurablePairingFacts get facts => _facts;
  @override
  void dispose() {}
}

final class _Port implements CommunicationRendezvousPort {
  _Port({this._roomFuture, this.waitFuture});
  final Future<CommunicationRendezvousRoom>? _roomFuture;
  final Future<Uint8List>? waitFuture;
  final createStarted = Completer<void>();
  Uint8List? createdDigest;
  Uint8List? published;
  bool failWait = false;
  bool closed = false;
  final closedRooms = <CommunicationRendezvousRoom>[];

  @override
  Future<CommunicationRendezvousRoom> createRoom({
    required Uint8List bindingDigest,
    Duration lifetime = const Duration(seconds: 120),
  }) async {
    if (!createStarted.isCompleted) createStarted.complete();
    createdDigest = Uint8List.fromList(bindingDigest);
    return _roomFuture ?? _room();
  }

  @override
  Future<void> publishOffer(
    CommunicationRendezvousRoom room,
    Uint8List signedOffer,
  ) async {
    published = Uint8List.fromList(signedOffer);
  }

  @override
  Future<Uint8List?> readPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 15),
    Future<void>? cancellation,
  }) async => published;

  @override
  Future<Uint8List> waitForPeerOffer(
    CommunicationRendezvousRoom room, {
    Duration timeout = const Duration(seconds: 30),
    Future<void>? cancellation,
  }) async {
    if (failWait) throw StateError('timeout');
    if (waitFuture != null) {
      if (cancellation == null) return waitFuture!;
      return Future.any<Uint8List>([
        waitFuture!,
        cancellation.then((_) => Uint8List(0)),
      ]);
    }
    return Uint8List.fromList(published ?? const [7, 8, 9]);
  }

  @override
  Future<void> closeRoom(CommunicationRendezvousRoom room) async {
    closedRooms.add(room);
  }

  @override
  void close() {
    closed = true;
  }

  @override
  void cancelPending() {}
}

void _oneTimeOfferTests() {
  test('receiving first still permits exactly one publication', () async {
    final port = _Port();
    final controller = CommunicationRendezvousController(
      port: port,
      revalidate: () async {},
      isCurrent: () => true,
    );
    addTearDown(controller.dispose);
    await controller.createRoom(
      admission: _Admission(),
      sessionBinding: _digest(),
    );
    await controller.waitForPeerOffer();
    expect(controller.canPublish, isTrue);
    expect(controller.canWait, isFalse);
    await controller.publishOffer(Uint8List.fromList([1, 2]));
    expect(controller.canPublish, isFalse);
    expect(controller.canWait, isFalse);
    expect(port.closedRooms, isEmpty);
  });
  test(
    'controller binds room to admission and retains exact peer offer',
    () async {
      final port = _Port();
      final controller = CommunicationRendezvousController(
        port: port,
        revalidate: () async {},
        isCurrent: () => true,
      );
      await controller.createRoom(
        admission: _Admission(),
        sessionBinding: _digest(),
      );
      expect(controller.phase, CommunicationRendezvousPhase.roomReady);
      expect(port.createdDigest, orderedEquals(_digest()));
      final offer = Uint8List.fromList([7, 8, 9]);
      await controller.publishOffer(offer);
      final returned = await controller.waitForPeerOffer();
      expect(returned, orderedEquals(offer));
      returned[0] = 0;
      expect(controller.peerOffer, orderedEquals(offer));
      expect(controller.phase, CommunicationRendezvousPhase.peerOfferReady);
      expect(controller.canWait, isFalse);
      expect(controller.canPublish, isFalse);
      await expectLater(
        controller.publishOffer(offer),
        throwsA(isA<CommunicationRendezvousControllerException>()),
      );
      await expectLater(
        controller.waitForPeerOffer(),
        throwsA(isA<CommunicationRendezvousControllerException>()),
      );
      expect(controller.open, isTrue);
      expect(port.closed, isFalse);
      expect(controller.peerCredentials, isNotNull);
      await controller.dispose();
      expect(port.closed, isTrue);
    },
  );
}
