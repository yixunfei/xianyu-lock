import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'communication_artifact.dart';
import 'inbox_command.dart';
import 'secure_communication_limits.dart';

enum SecureCommunicationInboxStatus {
  pending,
  processing,
  completed,
  discarded,
}

/// Terminal records drop replayable bytes; compaction retains only fingerprints.
final class SecureCommunicationInboxRecord {
  SecureCommunicationInboxRecord({
    required this.id,
    required this.status,
    required this.slot,
    Uint8List? capsule,
    this.command,
  }) : capsule = capsule == null
           ? null
           : Uint8List.fromList(capsule).asUnmodifiableView() {
    final digest = base64Url.decode(id);
    if (slot < 0 ||
        slot > SecureCommunicationLimits.maxUint64 ||
        (capsule != null &&
            SecureCommunicationArtifact.decode(capsule).slot != slot) ||
        digest.length != 32 ||
        base64Url.encode(digest) != id ||
        active != (capsule != null)) {
      throw const FormatException('Invalid inbox record.');
    }
    if (capsule != null && fingerprint(capsule) != id) {
      throw const FormatException('Inbox fingerprint mismatch.');
    }
    if (status == SecureCommunicationInboxStatus.pending && command != null) {
      throw const FormatException('Pending inbox cannot bind a command.');
    }
    if (capsule != null &&
        status == SecureCommunicationInboxStatus.processing) {
      final artifact = SecureCommunicationArtifact.decode(capsule);
      if (artifact.kind == 'invitation'
          ? command != null
          : command?.matches(artifact) != true) {
        throw const FormatException(
          'Processing inbox command binding required.',
        );
      }
    }
  }

  factory SecureCommunicationInboxRecord.pending(Uint8List bytes) =>
      SecureCommunicationInboxRecord(
        id: fingerprint(bytes),
        slot: SecureCommunicationArtifact.decode(bytes).slot,
        status: SecureCommunicationInboxStatus.pending,
        capsule: bytes,
      );

  final String id;
  final int slot;
  final SecureCommunicationInboxStatus status;
  final Uint8List? capsule;
  final SecureCommunicationInboxCommand? command;
  bool get active =>
      status == SecureCommunicationInboxStatus.pending ||
      status == SecureCommunicationInboxStatus.processing;
  bool get canContinue => status == SecureCommunicationInboxStatus.pending;

  SecureCommunicationInboxRecord settle(
    SecureCommunicationInboxStatus next, {
    SecureCommunicationInboxCommand? command,
  }) {
    if (!active ||
        next == SecureCommunicationInboxStatus.pending ||
        (next == SecureCommunicationInboxStatus.processing && !canContinue) ||
        (next == SecureCommunicationInboxStatus.completed && canContinue) ||
        (command != null &&
            next != SecureCommunicationInboxStatus.processing)) {
      throw StateError('Invalid inbox transition.');
    }
    return SecureCommunicationInboxRecord(
      id: id,
      slot: slot,
      status: next,
      command: command ?? this.command,
      capsule: next == SecureCommunicationInboxStatus.processing
          ? capsule
          : null,
    );
  }

  Map<String, Object?> toJson() => {
    'id': id,
    'slot': slot,
    'status': status.name,
    'capsule': capsule == null ? null : base64Url.encode(capsule!),
    'command': command?.toJson(),
  };

  static SecureCommunicationInboxRecord fromJson(Object? value) {
    if (value is! Map<String, dynamic> ||
        value.length != 5 ||
        value['id'] is! String ||
        value['slot'] is! int ||
        value['status'] is! String ||
        !value.containsKey('capsule') ||
        !value.containsKey('command') ||
        (value['capsule'] != null && value['capsule'] is! String)) {
      throw const FormatException('Invalid inbox record.');
    }
    final status = SecureCommunicationInboxStatus.values
        .where((s) => s.name == value['status'])
        .firstOrNull;
    if (status == null) throw const FormatException('Invalid inbox state.');
    final encoded = value['capsule'] as String?;
    final bytes = encoded == null ? null : base64Url.decode(encoded);
    if (bytes != null && base64Url.encode(bytes) != encoded) {
      throw const FormatException('Invalid inbox encoding.');
    }
    return SecureCommunicationInboxRecord(
      id: value['id'] as String,
      slot: value['slot'] as int,
      status: status,
      capsule: bytes,
      command: value['command'] == null
          ? null
          : SecureCommunicationInboxCommand.fromJson(value['command']),
    );
  }

  static String fingerprint(Uint8List bytes) {
    final artifact = SecureCommunicationArtifact.decode(bytes);
    if (artifact.kind == 'snapshot') {
      throw const FormatException('Remote recovery snapshot rejected.');
    }
    return base64Url.encode(sha256.convert(artifact.encode()).bytes);
  }
}
