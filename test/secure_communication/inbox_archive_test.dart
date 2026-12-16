import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/send_catalog_port.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

SecureCommunicationInboxRecord recordAt(int slot) {
  final artifact = channelArtifact();
  return SecureCommunicationInboxRecord.pending(
    SecureCommunicationArtifact(
      kind: artifact.kind,
      generation: artifact.generation,
      senderRole: artifact.senderRole,
      slot: slot,
      bytes: artifact.bytes,
    ).encode(),
  );
}

void main() {
  _rotationCases();
  _archiveFailureCases();
  _retentionSafetyTests();
}

void _rotationCases() {
  test('automatic rotation passes 64 records and retains every duplicate barrier after reopen', () async {
    final fixture = InboxCatalogFixture();
    final store = inboxStore(fixture);
    for (var slot = 0; slot < 70; slot++) {
      final record = recordAt(slot);
      await store.write(record);
      await store.write(
        record.settle(SecureCommunicationInboxStatus.discarded),
      );
    }
    final catalog = SecureCommunicationInboxCatalog.decode(
      fixture.snapshot.bytes,
    );
    expect(catalog.archived.length, 64);
    expect(catalog.records.length, 6);
    expect(catalog.total, 70);
    await expectLater(inboxStore(fixture).write(recordAt(0)), throwsStateError);
    final pending = recordAt(71);
    await store.write(pending);
    final processing = pending.settle(
      SecureCommunicationInboxStatus.processing,
      command: inboxCommand(
        SecureCommunicationArtifact.decode(pending.capsule!),
      ),
    );
    await store.write(processing);
    await store.compact();
    final compacted = SecureCommunicationInboxCatalog.decode(
      fixture.snapshot.bytes,
    );
    expect(compacted.archived.length, 70);
    expect(compacted.records.single.toJson(), processing.toJson());
    final writes = fixture.writes;
    await store.compact();
    expect(fixture.writes, writes);
  });
  test('full archive rotates with a persisted floor and cannot replay evicted artifacts', () async {
    final archive = List.generate(4096, (i) => recordAt(i).id);
    final fixture = InboxCatalogFixture()
      ..snapshot = SecureCommunicationStoredCatalog(
        generation: 3,
        bytes: SecureCommunicationInboxCatalog(
          archived: archive,
          archiveHighSlot: 4095,
        ).encode(),
      );
    await inboxStore(fixture).write(recordAt(4097));
    final next = SecureCommunicationInboxCatalog.decode(fixture.snapshot.bytes);
    expect(next.total, 1);
    expect(next.replayFloor, 4095);
    await inboxStore(fixture)
        .write(recordAt(4097).settle(SecureCommunicationInboxStatus.discarded));
    for (final old in [0, 2000, 4095]) {
      await expectLater(
        inboxStore(fixture).write(recordAt(old)),
        throwsStateError,
      );
    }
    await inboxStore(fixture).write(recordAt(4098));
    expect(
      (await inboxStore(fixture).list()).where((r) => r.active),
      hasLength(1),
    );
  });
}

void _archiveFailureCases() {
  test('archive failed publication preserves prior data; lost reply reopens compacted data', () async {
    for (final published in [false, true]) {
      final fixture = InboxCatalogFixture();
      final store = inboxStore(fixture);
      final pending = recordAt(1);
      await store.write(pending);
      await store.write(
        pending.settle(SecureCommunicationInboxStatus.discarded),
      );
      if (published) {
        fixture.afterWrite = (_) => throw StateError('reply lost');
      } else {
        fixture.beforeWrite = (_) async =>
            throw StateError('publication failed');
      }
      await expectLater(store.compact(), throwsStateError);
      final catalog = SecureCommunicationInboxCatalog.decode(
        fixture.snapshot.bytes,
      );
      expect(catalog.archived.contains(pending.id), published);
      expect(catalog.total, 1);
      await expectLater(inboxStore(fixture).write(pending), throwsStateError);
    }
  });
  test('duplicate archived identifiers, wrong version and missing command fields are rejected', () {
    final id = recordAt(1).id;
    for (final value in [
      {
        'version': 1,
        'replayFloor': -1,
        'archiveHighSlot': 1,
        'records': [],
        'archived': [id, id],
      },
      {'version': 1, 'records': []},
      {
        'version': 1,
        'replayFloor': -1,
        'archiveHighSlot': 1,
        'records': [recordAt(1).toJson()..remove('command')],
        'archived': [],
      },
      {
        'version': 1,
        'replayFloor': -1,
        'archiveHighSlot': 1,
        'records': [recordAt(1).toJson()],
        'archived': [id],
      },
    ]) {
      expect(
        () => SecureCommunicationInboxCatalog.decode(
          Uint8List.fromList(utf8.encode(jsonEncode(value))),
        ),
        throwsFormatException,
      );
    }
  });
}

void _retentionSafetyTests() {
  test('future artifacts cannot poison the retention floor', () {
    final catalog = SecureCommunicationInboxCatalog();
    expect(
      () => catalog.write(recordAt(101), currentSlot: 100),
      throwsStateError,
    );
    expect(catalog.total, 0);
    expect(catalog.write(recordAt(100), currentSlot: 100).total, 1);
  });
  test('record settlement cannot rewrite retention metadata', () {
    final pending = recordAt(12);
    final catalog = SecureCommunicationInboxCatalog().write(pending);
    final changed = SecureCommunicationInboxRecord(
      id: pending.id,
      slot: 13,
      status: SecureCommunicationInboxStatus.discarded,
    );
    expect(() => catalog.write(changed), throwsStateError);
    expect(catalog.records.single.slot, 12);
  });
  test(
    'compaction keeps unresolved work even below an existing retention floor',
    () {
      final pending = recordAt(10);
      final catalog = SecureCommunicationInboxCatalog(
        records: [pending],
        replayFloor: 12,
        archiveHighSlot: 12,
      );
      final compacted = SecureCommunicationInboxCatalog.decode(
        catalog.compact().encode(),
      );
      expect(compacted.records.single.capsule, pending.capsule);
      expect(
        compacted
            .write(pending.settle(SecureCommunicationInboxStatus.discarded))
            .records
            .single
            .active,
        isFalse,
      );
    },
  );
}
