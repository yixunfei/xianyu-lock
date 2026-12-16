import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/outbox_history.dart';

import 'outbox_history_support.dart';
import 'send_origin_support.dart';

void main() {
  test(
    'history decodes empty and bounded descending pages with stable cursors',
    () {
      expect(
        SecureCommunicationOutboxPage.decode(historyBytes([])).entries,
        isEmpty,
      );
      final page = SecureCommunicationOutboxPage.decode(
        historyBytes([
          for (var sequence = 32; sequence > 0; sequence--)
            historyEntry(sequence: sequence),
        ], nextBefore: 1),
      );
      expect(page.entries, hasLength(32));
      expect(page.nextBefore, 1);
      expect(page.entries.first.recordedAt.isUtc, isTrue);
      expect(() => page.entries.clear(), throwsUnsupportedError);
      final older = SecureCommunicationOutboxPage.decode(
        historyBytes([historyEntry()]),
        before: 1,
      );
      expect(older.entries.single.sequence, 0);
    },
  );

  test('history rejects malformed metadata, ambiguous identities and invalid continuation', () {
    for (final override in <Map<String, Object?>>[
      {'operation': 6},
      {'sequence': -1},
      {'recordedAtMs': 0},
      {'recordedAtMs': 253402300800000},
      {'byteLength': 524417},
      {'objectId': base64Url.encode(Uint8List(32))},
      {'commandId': 'bad'},
      {'unexpected': 1},
    ]) {
      expect(
        () => SecureCommunicationOutboxPage.decode(
          historyBytes([
            {...historyEntry(), ...override},
          ]),
        ),
        throwsFormatException,
      );
    }
    for (final bytes in [
      historyBytes([historyEntry(), historyEntry()]),
      historyBytes([historyEntry(), historyEntry(sequence: 1)]),
      historyBytes([historyEntry(sequence: 1)], nextBefore: 1),
      historyBytes([for (var i = 33; i > 0; i--) historyEntry(sequence: i)]),
      Uint8List(16385),
      Uint8List.fromList(
        utf8.encode('{"version":2,"entries":[],"nextBefore":null}'),
      ),
    ]) {
      expect(
        () => SecureCommunicationOutboxPage.decode(bytes),
        throwsFormatException,
      );
    }
    expect(
      () => SecureCommunicationOutboxPage.decode(
        historyBytes([historyEntry(sequence: 1)]),
        before: 1,
      ),
      throwsFormatException,
    );
  });

  test('selection binds command, type, length and exact ciphertext', () {
    final wire = Uint8List.fromList([1, 2, 3]);
    final origin = originFixture(wire: wire, operation: 7);
    final entry = SecureCommunicationOutboxPage.decode(
      historyBytes([historyEntry(origin: origin)]),
    ).entries.single;
    expect(entry.matches(origin, wire), isTrue);
    expect(
      entry.matches(originFixture(wire: wire, operation: 5), wire),
      isFalse,
    );
    expect(entry.matches(origin, Uint8List.fromList([1, 2, 4])), isFalse);
    final other = {
      ...historyEntry(origin: origin),
      'commandId': base64Url.encode(Uint8List.fromList(List.filled(16, 99))),
    };
    expect(
      SecureCommunicationOutboxPage.decode(historyBytes([other])).entries.single
          .matches(origin, wire),
      isFalse,
    );
  });

  _epochUpdateOperationTests();
}

void _epochUpdateOperationTests() {
  test('history accepts epoch update control operations', () {
    for (final operation in [16, 17]) {
      final wire = Uint8List.fromList([operation]);
      final origin = originFixture(wire: wire, operation: operation);
      final entry = SecureCommunicationOutboxPage.decode(
        historyBytes([historyEntry(origin: origin)]),
      ).entries.single;
      expect(entry.operation, operation);
      expect(entry.kind, operation == 16 ? 'updateRequest' : 'commit');
    }
  });
}
