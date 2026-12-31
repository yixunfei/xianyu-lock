import 'dart:convert';
import 'dart:typed_data';
import 'dart:math';

import 'inbox_record.dart';
import 'secure_time_slot.dart';
import 'secure_communication_limits.dart';

final class InboxAlreadyProcessed extends StateError {
  InboxAlreadyProcessed() : super('Inbox item already processed.');
}

final class SecureCommunicationInboxCapacityException implements Exception {
  const SecureCommunicationInboxCapacityException();
}

final class SecureCommunicationInboxCatalog {
  SecureCommunicationInboxCatalog({
    Iterable<SecureCommunicationInboxRecord> records = const [],
    Iterable<String> archived = const [],
    this.replayFloor = -1,
    this.archiveHighSlot = -1,
  }) : records = List.unmodifiable(records),
       archived = Set.unmodifiable(archived) {
    if (replayFloor < -1 ||
        archiveHighSlot < replayFloor ||
        archiveHighSlot > SecureCommunicationLimits.maxUint64 ||
        (this.archived.isNotEmpty && archiveHighSlot < 0) ||
        this.records.length > activeCapacity ||
        total > totalCapacity ||
        this.records.where((r) => r.active).length > 1) {
      throw const FormatException('Inbox capacity exceeded.');
    }
    final ids = this.archived.toSet();
    for (final id in this.archived) {
      final bytes = base64Url.decode(id);
      if (bytes.length != 32 || base64Url.encode(bytes) != id) {
        throw const FormatException('Invalid archived inbox fingerprint.');
      }
    }
    for (final record in this.records) {
      if (!ids.add(record.id)) {
        throw const FormatException('Duplicate inbox fingerprint.');
      }
    }
  }
  static const activeCapacity = 64;
  static const totalCapacity = 4096;
  final List<SecureCommunicationInboxRecord> records;
  final Set<String> archived;

  /// Slots at or below this persisted floor can never re-enter the inbox,
  /// even after their individual fingerprints are retired.
  final int replayFloor;
  final int archiveHighSlot;
  int get total => records.length + archived.length;

  SecureCommunicationInboxCatalog compact() => SecureCommunicationInboxCatalog(
    records: records.where((r) => r.active),
    replayFloor: replayFloor,
    archiveHighSlot: records
        .where((r) => !r.active)
        .fold(archiveHighSlot, (high, record) => max(high, record.slot)),
    archived: {
      ...archived,
      ...records.where((r) => !r.active).map((r) => r.id),
    },
  );

  SecureCommunicationInboxCatalog write(
    SecureCommunicationInboxRecord record, {
    int? currentSlot,
  }) {
    final index = records.indexWhere((r) => r.id == record.id);
    if (record.canContinue &&
        (archived.contains(record.id) ||
            (index >= 0 && !records[index].active))) {
      throw InboxAlreadyProcessed();
    }
    if (index < 0) {
      // Untrusted artifact metadata cannot advance retention into the future.
      final now = currentSlot ?? SecureTimeSlot.fromDateTime(DateTime.now());
      if (record.slot > now) {
        throw StateError('Future inbox artifact rejected.');
      }
      if (archived.contains(record.id) ||
          records.any((r) => r.active) ||
          !record.canContinue) {
        throw StateError('Inbox is full, duplicate or unresolved.');
      }
      var base = records.length == activeCapacity || total >= totalCapacity
          ? compact()
          : this;
      if (base.total >= totalCapacity) {
        base = SecureCommunicationInboxCatalog(
          records: base.records,
          replayFloor: base.archiveHighSlot,
          archiveHighSlot: base.archiveHighSlot,
        );
      }
      if (record.slot <= base.replayFloor) {
        throw StateError('Inbox artifact is below the replay retention floor.');
      }
      return SecureCommunicationInboxCatalog(
        records: [...base.records, record],
        archived: base.archived,
        replayFloor: base.replayFloor,
        archiveHighSlot: base.archiveHighSlot,
      );
    }
    final expected = records[index].settle(
      record.status,
      command: record.status == SecureCommunicationInboxStatus.processing
          ? record.command
          : null,
    );
    if (jsonEncode(expected.toJson()) != jsonEncode(record.toJson())) {
      throw StateError('Inbox command or object changed.');
    }
    return SecureCommunicationInboxCatalog(
      records: [...records]..[index] = record,
      archived: archived,
      replayFloor: replayFloor,
      archiveHighSlot: archiveHighSlot,
    );
  }

  Uint8List encode() => Uint8List.fromList(
    utf8.encode(
      jsonEncode({
        'version': 1,
        'replayFloor': replayFloor,
        'archiveHighSlot': archiveHighSlot,
        'records': records.map((r) => r.toJson()).toList(),
        'archived': archived.toList()..sort(),
      }),
    ),
  );

  factory SecureCommunicationInboxCatalog.decode(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > 16 * 1024 * 1024) {
      throw const FormatException('Invalid inbox catalog length.');
    }
    final value = jsonDecode(utf8.decode(bytes));
    if (value is! Map<String, dynamic> ||
        value.length != 5 ||
        value['version'] != 1 ||
        value['replayFloor'] is! int ||
        value['archiveHighSlot'] is! int ||
        value['records'] is! List ||
        value['archived'] is! List) {
      throw const FormatException('Invalid inbox catalog version.');
    }
    final archived = value['archived'] as List;
    if (archived.any((id) => id is! String) ||
        archived.toSet().length != archived.length) {
      throw const FormatException('Invalid inbox archive.');
    }
    return SecureCommunicationInboxCatalog(
      records: (value['records'] as List).map(
        SecureCommunicationInboxRecord.fromJson,
      ),
      archived: archived.cast<String>(),
      replayFloor: value['replayFloor'] as int,
      archiveHighSlot: value['archiveHighSlot'] as int,
    );
  }
}
