import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_card_invitation_reception.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_rate_limit_outcome.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_rate_limiter.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_operation_status.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  _resumeChannelTests();
  _resumeTests();
  _resumeBoundaryTests();
  _orderingTests();
  _rejectionTests();
  _ownershipTests();
  _channelIntegrationTests();
  _rateLimitWiringTests();
}

void _resumeChannelTests() {
  test(
    'resumed reads obey pull throttle before catalog or network access',
    () async {
      final fixture = _Fixture(online: true);
      fixture.catalog.reason = PublicContactCardBurnReason.reserved;
      final limiter = PublicContactCardRateLimiter(
        policies: {
          PublicContactCardRateLimitOperation.pull:
              PublicContactCardRateLimitPolicy(
                window: const Duration(minutes: 1),
                maximumAttempts: 1,
              ),
        },
      );
      limiter.check(PublicContactCardRateLimitOperation.pull);
      final channel = channelSession(
        inbox: inboxStore(),
        publicCardRateLimiter: limiter,
      );
      addTearDown(channel.dispose);
      await expectLater(
        channel.stagePublicCardInvitation(
          card: fixture.catalog.card,
          entry: _entry(),
          currentSlot: 2,
          catalog: fixture.catalog,
          preparePairing: (_, _) async {},
          connect: (_) async => fixture.connection,
          resumeReserved: true,
        ),
        throwsA(
          isA<PublicContactCardRateLimitedException>().having(
            (error) => error.operation,
            'operation',
            'pull',
          ),
        ),
      );
      expect(fixture.events, isEmpty);
    },
  );
  test(
    'pairing changed while fetching cannot retain or delete invitation',
    () async {
      final fixture = _Fixture(online: true);
      fixture.catalog.reason = PublicContactCardBurnReason.reserved;
      var original = true;
      fixture.connection.onRead = () => original = false;
      final channel = channelSession(inbox: inboxStore());
      addTearDown(channel.dispose);
      await expectLater(
        channel.stagePublicCardInvitation(
          card: fixture.catalog.card,
          entry: _entry(),
          currentSlot: 2,
          catalog: fixture.catalog,
          preparePairing: (_, _) async {},
          connect: (_) async => fixture.connection,
          resumeReserved: true,
          revalidatePairing: () async {
            if (!original) throw StateError('Pairing changed');
          },
        ),
        throwsStateError,
      );
      expect(channel.pending, isFalse);
      expect(fixture.events, isNot(contains('delete')));
      expect(fixture.catalog.reason, PublicContactCardBurnReason.reserved);
    },
  );
  test('malformed resumed object retires the original online entry', () async {
    final fixture = _Fixture(online: true);
    fixture.catalog.reason = PublicContactCardBurnReason.reserved;
    fixture.connection.body = fixture.invitation(role: 2);
    await expectLater(
      fixture.newReception().receive(
        card: fixture.catalog.card,
        entry: _entry(),
        currentSlot: 2,
        resumeReserved: true,
      ),
      throwsFormatException,
    );
    expect(fixture.catalog.reason, PublicContactCardBurnReason.malformed);
    expect(fixture.events, containsAllInOrder(['read', 'reject', 'delete']));
    expect(fixture.retained, isNull);
  });
}

void _resumeTests() {
  for (final error in [
    const PublicCardInvitationPending(),
    TimeoutException('wait'),
  ]) {
    test(
      'online empty wait preserves reservation and resumes after reopen: $error',
      () async {
        final fixture = _Fixture(online: true);
        fixture.connection.readError = error;
        await expectLater(
          fixture.receive(),
          throwsA(isA<PublicCardInvitationPending>()),
        );
        expect(fixture.catalog.reason, PublicContactCardBurnReason.reserved);
        expect(fixture.events, isNot(contains('delete')));
        fixture.connection.readError = null;
        fixture.events.clear();
        await fixture.newReception().receive(
          card: fixture.catalog.card,
          entry: _entry(),
          currentSlot: 2,
          resumeReserved: true,
        );
        expect(fixture.events, [
          'catalog-read',
          'prepare',
          'connect',
          'read',
          'retain',
          'delete',
          'close',
        ]);
        expect(fixture.retained, fixture.invitation());
      },
    );
  }
  test(
    'pending local inbox blocks resumed network fetch after reopening',
    () async {
      final fixture = _Fixture(online: true);
      final store = inboxStore();
      final first = channelSession(inbox: store);
      addTearDown(first.dispose);
      await first.stagePublicCardInvitation(
        card: fixture.catalog.card,
        entry: _entry(),
        currentSlot: 2,
        catalog: fixture.catalog,
        preparePairing: (_, _) async {},
        connect: (_) async => fixture.connection,
      );
      final reopened = channelSession(inbox: store);
      addTearDown(reopened.dispose);
      fixture.events.clear();
      await expectLater(
        reopened.stagePublicCardInvitation(
          card: fixture.catalog.card,
          entry: _entry(),
          currentSlot: 2,
          catalog: fixture.catalog,
          preparePairing: (_, _) async {},
          connect: (_) async => fixture.connection,
          resumeReserved: true,
        ),
        throwsStateError,
      );
      expect(fixture.events, isEmpty);
      expect(reopened.pending, isTrue);
      await reopened.receiveMailbox();
      expect(reopened.pending, isFalse);
    },
  );
  test('pending outcome describes explicit original pairing recovery', () {
    expect(
      communicationOperationError(
        const PublicCardInvitationPending(),
        i18n: AppI18n('zh'),
      ),
      contains('原入口已保留'),
    );
    expect(
      communicationOperationError(
        const PublicCardInvitationPending(),
        i18n: AppI18n('en'),
      ),
      contains('restore the pending pairing'),
    );
  });
}

void _resumeBoundaryTests() {
  for (final reason in PublicContactCardBurnReason.values.where(
    (r) => r != PublicContactCardBurnReason.reserved,
  )) {
    test(
      'resume refuses native terminal entry $reason before network',
      () async {
        final fixture = _Fixture(online: true);
        fixture.catalog.reason = reason;
        await expectLater(
          fixture.newReception().receive(
            card: fixture.catalog.card,
            entry: _entry(),
            currentSlot: 2,
            resumeReserved: true,
          ),
          throwsStateError,
        );
        expect(fixture.events, ['catalog-read']);
      },
    );
  }
  for (final change in ['route', 'card', 'expired', 'wrong-pairing']) {
    test('resume rejects changed $change before network', () async {
      final fixture = _Fixture(online: true);
      fixture.catalog.reason = PublicContactCardBurnReason.reserved;
      final original = fixture.catalog.card;
      fixture.catalog.substitute = change == 'route';
      fixture.catalog.rotated = change == 'card';
      final reception = change == 'wrong-pairing'
          ? PublicCardInvitationReception(
              catalog: fixture.catalog,
              connect: (_) async {
                fixture.events.add('connect');
                return fixture.connection;
              },
              preparePairing: (_, _) async =>
                  throw StateError('different saved pairing'),
              retain: (_) async {},
              revalidate: () async {},
            )
          : fixture.newReception();
      await expectLater(
        reception.receive(
          card: original,
          entry: _entry(),
          currentSlot: change == 'expired' ? 30 : 2,
          resumeReserved: true,
        ),
        change == 'expired'
            ? throwsA(CommunicationOperationIssue.publicEntryExpired)
            : throwsStateError,
      );
      expect(fixture.events, isNot(contains('connect')));
    });
  }
  test(
    'expiry during fetch cannot retain or delete remote ciphertext',
    () async {
      final fixture = _Fixture(online: true);
      var reads = 0;
      await expectLater(
        fixture.newReception().receive(
          card: fixture.catalog.card,
          entry: _entry(),
          currentSlot: 2,
          readCurrentSlot: () => ++reads == 1 ? 2 : 30,
        ),
        throwsA(CommunicationOperationIssue.publicEntryExpired),
      );
      expect(fixture.events, contains('read'));
      expect(fixture.events, isNot(contains('retain')));
      expect(fixture.events, isNot(contains('delete')));
    },
  );
}

void _channelIntegrationTests() {
  test('public reception stages an encrypted inbox for explicit resume after reopen', () async {
    final fixture = _Fixture();
    final store = inboxStore();
    var verified = 0;
    final channel = channelSession(
      inbox: store,
      receive: (_) async => verified++,
    );
    addTearDown(channel.dispose);
    await channel.stagePublicCardInvitation(
      card: fixture.catalog.card,
      entry: _entry(),
      currentSlot: 2,
      catalog: fixture.catalog,
      preparePairing: (_, _) async => fixture.events.add('prepare'),
      connect: (_) async => fixture.connection,
    );
    expect(verified, 0);
    expect(channel.pendingMailboxRecord!.capsule, fixture.invitation());
    final restored = channelSession(
      inbox: store,
      receive: (_) async => verified++,
    );
    addTearDown(restored.dispose);
    await restored.restorePendingMailbox();
    expect(restored.pending, isTrue);
    await restored.receiveMailbox();
    expect(verified, 1);
    expect(restored.pending, isFalse);
    expect(fixture.events.where((e) => e == 'read'), hasLength(1));
    expect(fixture.events, contains('delete'));
  });

  test(
    'pending inbox blocks public entry reservation and network work',
    () async {
      final fixture = _Fixture();
      final store = inboxStore();
      final channel = channelSession(inbox: store);
      addTearDown(channel.dispose);
      await channel.stagePublicCardInvitation(
        card: fixture.catalog.card,
        entry: _entry(),
        currentSlot: 2,
        catalog: fixture.catalog,
        preparePairing: (_, _) async {},
        connect: (_) async => fixture.connection,
      );
      final another = _Fixture();
      await expectLater(
        channel.stagePublicCardInvitation(
          card: another.catalog.card,
          entry: _entry(),
          currentSlot: 2,
          catalog: another.catalog,
          preparePairing: (_, _) async {},
          connect: (_) async => another.connection,
        ),
        throwsStateError,
      );
      expect(another.events, isEmpty);
      expect(channel.pendingMailboxRecord!.capsule, fixture.invitation());
    },
  );
}

void _rateLimitWiringTests() {
  test('rate limited reserve surfaces a typed exception before any reservation '
      'or network work (F-012 UI wiring)', () async {
    final fixture = _Fixture();
    var now = DateTime(2026, 10, 6, 12);
    final limiter = PublicContactCardRateLimiter(
      clock: () => now,
      policies: {
        PublicContactCardRateLimitOperation.reserve:
            PublicContactCardRateLimitPolicy(
              window: const Duration(milliseconds: 250),
              maximumAttempts: 1,
            ),
      },
    );
    final channel = channelSession(
      inbox: inboxStore(),
      publicCardRateLimiter: limiter,
    );
    addTearDown(channel.dispose);
    // First attempt consumes the single reserve admission and succeeds.
    await channel.stagePublicCardInvitation(
      card: fixture.catalog.card,
      entry: _entry(),
      currentSlot: 2,
      catalog: fixture.catalog,
      preparePairing: (_, _) async {},
      connect: (_) async => fixture.connection,
    );
    // Drain the pending inbox so the second attempt passes the pending
    // barrier and actually reaches the limiter gate. Discarding is the
    // operator-explicit way out of an uncertain staged object; it does not
    // touch the limiter bucket.
    await channel.discardPending();
    expect(channel.pending, isFalse);
    // Second attempt in the same window is throttled before any state or
    // network change and carries the retry hint for the UI.
    final another = _Fixture();
    await expectLater(
      channel.stagePublicCardInvitation(
        card: another.catalog.card,
        entry: _entry(),
        currentSlot: 2,
        catalog: another.catalog,
        preparePairing: (_, _) async {},
        connect: (_) async => another.connection,
      ),
      throwsA(
        isA<PublicContactCardRateLimitedException>()
            .having((e) => e.operation, 'operation', 'reserve')
            .having(
              (e) => e.retryAfter > Duration.zero,
              'retryAfter positive',
              isTrue,
            ),
      ),
    );
    expect(another.events, isEmpty);
    // The throttle message resolves through the shared operation status hub.
    expect(
      communicationOperationError(
        PublicContactCardRateLimitedException(
          operation: 'reserve',
          retryAfter: const Duration(minutes: 5),
        ),
        i18n: AppI18n('zh'),
      ),
      contains('限流'),
    );
    expect(
      communicationOperationError(
        PublicContactCardRateLimitedException(
          operation: 'reserve',
          retryAfter: const Duration(minutes: 5),
        ),
        i18n: AppI18n('en'),
      ),
      contains('throttled'),
    );
  });
}

void _orderingTests() {
  test(
    'reserve and prepare precede GET; durable ciphertext precedes DELETE',
    () async {
      final fixture = _Fixture();
      await fixture.receive();
      expect(fixture.events, [
        'reserve',
        'prepare',
        'connect',
        'read',
        'retain',
        'delete',
        'close',
      ]);
      expect(fixture.retained, fixture.invitation());
      expect(fixture.catalog.reason, PublicContactCardBurnReason.reserved);
      await expectLater(fixture.receive(), throwsStateError);
      expect(fixture.events.where((e) => e == 'read'), hasLength(1));
    },
  );
  test(
    'uncertain inbox publication preserves remote object and burned entry',
    () async {
      final fixture = _Fixture()..failRetain = true;
      await expectLater(fixture.receive(), throwsStateError);
      expect(
        fixture.events,
        containsAllInOrder(['reserve', 'read', 'retain', 'close']),
      );
      expect(fixture.events, isNot(contains('delete')));
      expect(fixture.catalog.reason, PublicContactCardBurnReason.reserved);
    },
  );
  test(
    'already reserved entry cannot be downloaded again after reopening',
    () async {
      final fixture = _Fixture();
      fixture.catalog.reason = PublicContactCardBurnReason.reserved;
      await expectLater(fixture.receive(), throwsStateError);
      expect(fixture.events, ['reserve']);
    },
  );
}

void _rejectionTests() {
  for (final (kind, role, generation) in [
    ('bootstrap', 1, 1),
    ('invitation', 2, 1),
    ('invitation', 1, 8),
  ]) {
    test('reject substituted public object $kind/$role/$generation', () async {
      final fixture = _Fixture();
      fixture.connection.body = fixture.invitation(
        kind: kind,
        role: role,
        generation: generation,
      );
      await expectLater(fixture.receive(), throwsFormatException);
      expect(fixture.retained, isNull);
      expect(fixture.catalog.reason, PublicContactCardBurnReason.malformed);
      expect(
        fixture.events,
        containsAllInOrder(['read', 'reject', 'delete', 'close']),
      );
    });
  }
  test('404 consumes the entry without claiming it was never used', () async {
    final fixture = _Fixture();
    fixture.connection.body = null;
    await expectLater(fixture.receive(), throwsStateError);
    expect(fixture.catalog.reason, PublicContactCardBurnReason.notFound);
    expect(fixture.retained, isNull);
  });
  test('changed native route is rejected before provider I/O', () async {
    final fixture = _Fixture();
    fixture.catalog.substitute = true;
    await expectLater(fixture.receive(), throwsStateError);
    expect(fixture.events, ['reserve']);
  });
}

void _ownershipTests() {
  test('late connection after timeout is closed without reading', () async {
    final fixture = _Fixture();
    final pending = Completer<PublicCardInvitationConnection>();
    fixture.connectionFuture = pending.future;
    await expectLater(fixture.receive(), throwsA(isA<TimeoutException>()));
    pending.complete(fixture.connection);
    await Future<void>.delayed(Duration.zero);
    expect(fixture.events.last, 'close');
    expect(fixture.events, isNot(contains('read')));
  }, timeout: const Timeout(Duration(seconds: 5)));
  test('DELETE failure cannot erase the retained exact invitation', () async {
    final fixture = _Fixture();
    fixture.connection.failDelete = true;
    await fixture.receive();
    expect(fixture.retained, fixture.invitation());
    expect(fixture.events.last, 'close');
  });
}

Uint8List _bytes(int count, int value) =>
    Uint8List.fromList(List.filled(count, value));
PublicContactCardIngressEntry _entry({int route = 2}) =>
    PublicContactCardIngressEntry(
      entryId: _bytes(16, 1),
      routeTag: _bytes(16, route),
      keyPackageReference: _bytes(32, 3),
      createdAtSlot: 1,
      expiresAtSlot: 30,
    );

class _Fixture {
  _Fixture({this.online = false});
  final bool online;
  final events = <String>[];
  late final catalog = _Catalog(events, online: online);
  late final connection = _Connection(events)..body = invitation();
  Future<PublicCardInvitationConnection>? connectionFuture;
  bool failRetain = false;
  Uint8List? retained;
  late final reception = newReception();
  PublicCardInvitationReception newReception() => PublicCardInvitationReception(
    catalog: catalog,
    networkTimeout: const Duration(milliseconds: 50),
    revalidate: () async {},
    preparePairing: (_, _) async => events.add('prepare'),
    connect: (_) async {
      events.add('connect');
      return connectionFuture ?? Future.value(connection);
    },
    retain: (bytes) async {
      events.add('retain');
      if (failRetain) throw StateError('Uncertain inbox write');
      retained = Uint8List.fromList(bytes);
    },
  );
  Uint8List invitation({
    String kind = 'invitation',
    int role = 1,
    int generation = 1,
  }) => SecureCommunicationArtifact(
    kind: kind,
    generation: _bytes(16, generation),
    senderRole: role,
    slot: 2,
    bytes: _bytes(128, 4),
  ).encode();
  Future<void> receive() =>
      reception.receive(card: catalog.card, entry: _entry(), currentSlot: 2);
}

class _Catalog implements PublicContactCardCatalogGateway {
  _Catalog(this.events, {this.online = false});
  final bool online;
  final List<String> events;
  PublicContactCardBurnReason? reason;
  bool substitute = false;
  bool rotated = false;
  @override
  Future<DurablePublicContactCard?> read() async {
    events.add("catalog-read");
    return card;
  }

  DurablePublicContactCard get card => DurablePublicContactCard(
    cardId: _bytes(16, 5),
    signedBytes: _bytes(128, rotated ? 7 : 6),
    service: online
        ? OnlineCardService(
            endpoint: "https://example.test/public-card/v1",
            certificate: "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n",
          )
        : null,
    createdAtSlot: 1,
    expiresAtSlot: 30,
    generation: 1,
    checkpointGeneration: 2,
    entries: [
      DurablePublicContactCardEntry(
        binding: _entry(route: substitute ? 9 : 2),
        reason: reason,
      ),
    ],
  );
  @override
  Future<DurablePublicContactCardReservation> reserve({
    required Uint8List cardId,
    required Uint8List entryId,
    required int currentSlot,
  }) async {
    events.add('reserve');
    final result = reason == null
        ? PublicContactCardReservationResult.reserved
        : PublicContactCardReservationResult.alreadyBurned;
    reason = PublicContactCardBurnReason.reserved;
    return DurablePublicContactCardReservation(card: card, result: result);
  }

  @override
  Future<DurablePublicContactCard> reject({
    required Uint8List cardId,
    required Uint8List entryId,
    required PublicContactCardBurnReason reason,
  }) async {
    events.add('reject');
    this.reason = reason;
    return card;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw StateError('Unexpected catalog call');
}

class _Connection implements PublicCardInvitationConnection {
  _Connection(this.events);
  final List<String> events;
  Uint8List? body;
  bool failDelete = false;
  Object? readError;
  void Function()? onRead;
  @override
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  }) async {
    events.add('read');
    onRead?.call();
    if (readError != null) throw readError!;
    return body == null ? null : Uint8List.fromList(body!);
  }

  @override
  Future<void> delete({required Uint8List routeTag}) async {
    events.add('delete');
    if (failDelete) throw StateError('Delete unavailable');
  }

  @override
  Future<void> close() async => events.add('close');
}
