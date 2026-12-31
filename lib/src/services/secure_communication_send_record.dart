import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import '../features/secure_communication/domain/send_origin.dart';

import 'package:crypto/crypto.dart' as crypto;

import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/domain/communication_artifact.dart';
import '../features/secure_communication/domain/public_carrier_reference.dart';
import '../features/secure_communication/domain/secure_communication_limits.dart';
import '../features/secure_communication/domain/transport_capability_models.dart';

enum SecureCommunicationSendRecordStatus {
  pending,
  accepted,
  failed,
  indeterminate,
}

/// Immutable snapshot of one transport attempt in a logical send.
final class SecureCommunicationSendAttempt {
  const SecureCommunicationSendAttempt({
    required this.attemptId,
    required this.attemptNumber,
    required this.selection,
    required this.status,
    required this.updatedAt,
    this.transportOperationId,
  });

  final String attemptId;
  final int attemptNumber;
  final SecureTransportSelection selection;
  final SecureCommunicationSendRecordStatus status;
  final DateTime updatedAt;
  final String? transportOperationId;

  Map<String, Object?> toJson() => {
    'attemptId': attemptId,
    'attemptNumber': attemptNumber,
    'transportOperationId': transportOperationId,
    'selection': selection.kind.name,
    'explicitUserChoice': selection.explicitUserChoice,
    'status': status.name,
    'updatedAt': updatedAt.millisecondsSinceEpoch,
  };

  static SecureCommunicationSendAttempt fromJson(Object? value) {
    if (value is! Map ||
        value.length != 7 ||
        value['attemptId'] is! String ||
        value['attemptNumber'] is! int ||
        (value['transportOperationId'] != null &&
            value['transportOperationId'] is! String) ||
        value['selection'] is! String ||
        value['explicitUserChoice'] is! bool ||
        value['status'] is! String ||
        value['updatedAt'] is! int) {
      throw const FormatException('Invalid send attempt.');
    }
    final updatedAt = DateTime.fromMillisecondsSinceEpoch(
      value['updatedAt'] as int,
      isUtc: true,
    );
    return SecureCommunicationSendAttempt(
      attemptId: value['attemptId'] as String,
      attemptNumber: value['attemptNumber'] as int,
      selection: SecureTransportSelection(
        kind: SecureTransportKind.values.byName(value['selection'] as String),
        explicitUserChoice: value['explicitUserChoice'] as bool,
      ),
      status: SecureCommunicationSendRecordStatus.values.byName(
        value['status'] as String,
      ),
      updatedAt: updatedAt,
      transportOperationId: value['transportOperationId'] as String?,
    );
  }
}

/// Latest transport attempt for one immutable envelope. A pending record from
/// another owner is uncertain; neither pending nor indeterminate may be retried.
final class SecureCommunicationSendRecord {
  SecureCommunicationSendRecord({
    required this.logicalOperationId,
    required this.attemptId,
    required this.selection,
    required OpaqueDeliveryCapsule capsule,
    required this.status,
    required this.updatedAt,
    this.attemptNumber = 1,
    this.transportOperationId,
    this.receipt,
    this.publicCarrier,
    this.nativeOrigin,
    Iterable<SecureCommunicationSendAttempt>? attempts,
  }) : _capsule = capsule,
       attempts = List.unmodifiable(
         attempts ??
             <SecureCommunicationSendAttempt>[
               SecureCommunicationSendAttempt(
                 attemptId: attemptId,
                 attemptNumber: attemptNumber,
                 selection: selection,
                 status: status,
                 updatedAt: updatedAt,
                 transportOperationId: transportOperationId,
               ),
             ],
       ) {
    final history = this.attempts;
    if (history.isEmpty ||
        history.length > maxAttempts ||
        history.last.attemptId != attemptId ||
        history.last.attemptNumber != attemptNumber ||
        history.last.status != status ||
        history.last.transportOperationId != transportOperationId ||
        !SecureCommunicationLimits.isSafeOperationId(logicalOperationId) ||
        !SecureCommunicationLimits.isSafeOperationId(attemptId) ||
        attemptNumber < 1 ||
        attemptNumber > maxAttempts ||
        (transportOperationId != null &&
            !SecureCommunicationLimits.isSafeOperationId(
              transportOperationId!,
            )) ||
        !updatedAt.isUtc ||
        updatedAt.millisecondsSinceEpoch < 0) {
      throw const FormatException('Invalid send record.');
    }
    final artifact = SecureCommunicationArtifact.decode(capsule.bytes);
    for (var index = 0; index < history.length; index++) {
      final attempt = history[index];
      if (attempt.attemptNumber != index + 1 ||
          !SecureCommunicationLimits.isSafeOperationId(attempt.attemptId) ||
          attempt.attemptNumber > maxAttempts ||
          !attempt.updatedAt.isUtc ||
          attempt.updatedAt.millisecondsSinceEpoch < 0 ||
          (attempt.transportOperationId != null &&
              !SecureCommunicationLimits.isSafeOperationId(
                attempt.transportOperationId!,
              ))) {
        throw const FormatException('Invalid send attempt history.');
      }
    }
    if (nativeOrigin != null &&
        !nativeOrigin!.matches(
          kind: artifact.kind,
          generation: artifact.generation,
          senderRole: artifact.senderRole,
          slot: artifact.slot,
          wire: artifact.bytes,
        )) {
      throw const FormatException('Send origin does not bind the capsule.');
    }
    _artifactDigest = crypto.sha256.convert(artifact.encode()).toString();
    if (artifact.kind == 'snapshot' &&
        selection.kind != SecureTransportKind.airGap) {
      throw const FormatException('Recovery snapshots require file export.');
    }
    if ((status == SecureCommunicationSendRecordStatus.accepted) !=
        (receipt != null)) {
      throw const FormatException('Invalid send receipt state.');
    }
    final value = receipt;
    final carrier = publicCarrier;
    _validatePublicReferenceState(value, carrier);
    if (value != null &&
        (!value.accepted ||
            value.operationId != transportOperationId ||
            value.status != SecureTransportReceiptStatus.transportAccepted ||
            value.transport == SecureTransportKind.automatic ||
            (selection.kind == SecureTransportKind.automatic
                ? !secureAutomaticTransportPriority.contains(value.transport)
                : value.transport != selection.kind) ||
            value.capsuleLength != capsule.byteLength ||
            base64Url.encode(value.capsuleDigest) !=
                base64Url.encode(capsule.sha256Digest))) {
      throw const FormatException('Send receipt does not bind the capsule.');
    }
  }

  static void _validatePublicReferenceState(
    TransportDispatchReceipt? receipt,
    SecurePublicCarrierReference? carrier,
  ) {
    if (receipt != null) {
      final named = receipt.transport == SecureTransportKind.publicCarrier;
      if (named != (carrier?.verified ?? false)) {
        throw const FormatException(
          'Public receipt requires a verified carrier reference.',
        );
      }
    } else if (carrier?.verified == true) {
      throw const FormatException(
        'Unverified carrier reference requires an unsettled attempt.',
      );
    }
  }

  final String attemptId;
  final SecureCommunicationSendOrigin? nativeOrigin;

  static const maxAttempts = 1024;
  final int attemptNumber;

  /// Bounded, immutable history of every attempt for this logical envelope.
  /// The latest attempt is always the head of the list in attempt order.
  final List<SecureCommunicationSendAttempt> attempts;
  final String? transportOperationId;
  late final String _artifactDigest;
  String get artifactDigest => _artifactDigest;
  final SecureTransportSelection selection;
  final OpaqueDeliveryCapsule _capsule;
  final SecureCommunicationSendRecordStatus status;
  final DateTime updatedAt;
  final TransportDispatchReceipt? receipt;

  /// The exact publication for a transport-accepted public send, or the
  /// recovery-only location of a confirmed upload whose read-back failed. Use
  /// [publicCarrierVerified] before treating it as a usable carrier.
  final SecurePublicCarrierReference? publicCarrier;
  bool get publicCarrierVerified => publicCarrier?.verified ?? false;
  final String logicalOperationId;
  Uint8List get capsule => _capsule.bytes;
  Uint8List get capsuleDigest => _capsule.sha256Digest;
  int get capsuleLength => _capsule.byteLength;
  bool get canRetry =>
      status == SecureCommunicationSendRecordStatus.failed &&
      attemptNumber < maxAttempts;
  bool get uncertain =>
      status == SecureCommunicationSendRecordStatus.pending ||
      status == SecureCommunicationSendRecordStatus.indeterminate;

  SecureCommunicationSendRecord settle(
    SecureCommunicationSendRecordStatus status, {
    TransportDispatchReceipt? receipt,
    SecurePublicCarrierReference? publicCarrier,
  }) => SecureCommunicationSendRecord(
    logicalOperationId: logicalOperationId,
    attemptId: attemptId,
    attemptNumber: attemptNumber,
    transportOperationId: transportOperationId,
    selection: selection,
    capsule: _capsule,
    status: status,
    updatedAt: DateTime.now().toUtc(),
    receipt: receipt,
    publicCarrier: publicCarrier,
    nativeOrigin: nativeOrigin,
    attempts: [
      ...attempts.sublist(0, attempts.length - 1),
      SecureCommunicationSendAttempt(
        attemptId: attemptId,
        attemptNumber: attemptNumber,
        selection: selection,
        status: status,
        updatedAt: DateTime.now().toUtc(),
        transportOperationId: transportOperationId,
      ),
    ],
  );

  SecureCommunicationSendRecord bindTransport(String operationId) {
    if (status != SecureCommunicationSendRecordStatus.pending ||
        transportOperationId != null) {
      throw StateError('Transport operation is already bound.');
    }
    return SecureCommunicationSendRecord(
      logicalOperationId: logicalOperationId,
      attemptId: attemptId,
      attemptNumber: attemptNumber,
      transportOperationId: operationId,
      selection: selection,
      capsule: _capsule,
      status: status,
      updatedAt: DateTime.now().toUtc(),
      nativeOrigin: nativeOrigin,
      attempts: [
        ...attempts.sublist(0, attempts.length - 1),
        SecureCommunicationSendAttempt(
          attemptId: attemptId,
          attemptNumber: attemptNumber,
          selection: selection,
          status: status,
          updatedAt: DateTime.now().toUtc(),
          transportOperationId: operationId,
        ),
      ],
    );
  }

  SecureCommunicationSendRecord beginRetry({
    required String attemptId,
    required SecureTransportSelection selection,
    required DateTime updatedAt,
  }) => SecureCommunicationSendRecord(
    logicalOperationId: logicalOperationId,
    attemptId: attemptId,
    attemptNumber: attemptNumber + 1,
    selection: selection,
    capsule: _capsule,
    status: SecureCommunicationSendRecordStatus.pending,
    updatedAt: updatedAt,
    nativeOrigin: nativeOrigin,
    // An unverified upload location survives a manual retry: the remote object
    // still exists, and a later success replaces it with the verified one.
    publicCarrier: publicCarrierVerified ? null : publicCarrier,
    attempts: [
      ...attempts,
      SecureCommunicationSendAttempt(
        attemptId: attemptId,
        attemptNumber: attemptNumber + 1,
        selection: selection,
        status: SecureCommunicationSendRecordStatus.pending,
        updatedAt: updatedAt,
      ),
    ],
  );
  Map<String, Object?> toJson() => {
    'version': 1,
    'logicalOperationId': logicalOperationId,
    'attemptId': attemptId,
    'attemptNumber': attemptNumber,
    'transportOperationId': transportOperationId,
    'selection': selection.kind.name,
    'explicitUserChoice': selection.explicitUserChoice,
    'capsule': base64Url.encode(capsule),
    'capsuleDigest': base64Url.encode(capsuleDigest),
    'capsuleLength': capsuleLength,
    'status': status.name,
    'updatedAt': updatedAt.millisecondsSinceEpoch,
    'publicCarrier': publicCarrier?.toJson(),
    'nativeOrigin': nativeOrigin == null
        ? null
        : base64Url.encode(nativeOrigin!.bytes),
    'receipt': receipt == null
        ? null
        : {
            'operationId': receipt!.operationId,
            'transport': receipt!.transport.name,
            'status': receipt!.status.name,
            'capsuleDigest': base64Url.encode(receipt!.capsuleDigest),
            'capsuleLength': receipt!.capsuleLength,
          },
    'attempts': attempts.map((attempt) => attempt.toJson()).toList(),
  };

  static SecureCommunicationSendRecord fromJson(Object? value) {
    try {
      if (value is! Map ||
          value.length != 16 ||
          value['version'] != 1 ||
          value['explicitUserChoice'] is! bool) {
        throw const FormatException('Invalid send record.');
      }
      final encoded = value['capsule'] as String;
      if (encoded.length >
          SecureCommunicationLimits.maxCapsuleBytes * 4 ~/ 3 + 4) {
        throw const FormatException('Oversized send record.');
      }
      final capsule = OpaqueDeliveryCapsule(base64Url.decode(encoded));
      if (base64Url.encode(capsule.bytes) != encoded ||
          base64Url.encode(capsule.sha256Digest) != value['capsuleDigest'] ||
          capsule.byteLength != value['capsuleLength']) {
        throw const FormatException('Noncanonical send record.');
      }
      final receipt = value['receipt'];
      if (receipt != null &&
          (receipt is! Map ||
              receipt.length != 5 ||
              receipt['capsuleDigest'] != value['capsuleDigest'] ||
              receipt['capsuleLength'] != value['capsuleLength'] ||
              receipt['status'] !=
                  SecureTransportReceiptStatus.transportAccepted.name)) {
        throw const FormatException('Invalid send receipt.');
      }
      final record = SecureCommunicationSendRecord(
        logicalOperationId: value['logicalOperationId'] as String,
        attemptId: value['attemptId'] as String,
        attemptNumber: value['attemptNumber'] as int,
        transportOperationId: value['transportOperationId'] as String?,
        selection: SecureTransportSelection(
          kind: SecureTransportKind.values.byName(value['selection'] as String),
          explicitUserChoice: value['explicitUserChoice'] as bool,
        ),
        capsule: capsule,
        nativeOrigin: value['nativeOrigin'] == null
            ? null
            : SecureCommunicationSendOrigin.decode(
                value['nativeOrigin'] as String,
              ),
        status: SecureCommunicationSendRecordStatus.values.byName(
          value['status'] as String,
        ),
        updatedAt: DateTime.fromMillisecondsSinceEpoch(
          value['updatedAt'] as int,
          isUtc: true,
        ),
        attempts: (value['attempts'] as List)
            .map(SecureCommunicationSendAttempt.fromJson)
            .toList(),
        publicCarrier: value['publicCarrier'] == null
            ? null
            : SecurePublicCarrierReference.fromJson(value['publicCarrier']),
        receipt: receipt == null
            ? null
            : TransportDispatchReceipt(
                operationId: receipt['operationId'] as String,
                transport: SecureTransportKind.values.byName(
                  receipt['transport'] as String,
                ),
                accepted: true,
                capsuleDigest: Uint8List.fromList(
                  base64Url.decode(receipt['capsuleDigest'] as String),
                ),
                capsuleLength: receipt['capsuleLength'] as int,
              ),
      );
      return record;
    } on Object {
      throw const FormatException('Invalid send record.');
    }
  }
}

abstract interface class SecureCommunicationSendRecordStore {
  Future<SecureCommunicationSendRecord?> read(String logicalOperationId);
  Future<List<SecureCommunicationSendRecord>> list();

  /// Atomically claims a pending attempt or settles that same attempt. Must
  /// reject another pending/uncertain owner and never evict recovery barriers.
  Future<void> write(SecureCommunicationSendRecord record);
}

/// The list exposes recoverable and recent sends. Accepted envelopes retired
/// from that list retain their ownership claims in the same CAS snapshot.
final class SendRecordSnapshot
    extends UnmodifiableListView<SecureCommunicationSendRecord> {
  SendRecordSnapshot(
    List<SecureCommunicationSendRecord> records,
    List<ArchivedSend> retired,
  ) : history = List.unmodifiable(retired),
      super(List.of(records));

  final List<ArchivedSend> history;
  static List<ArchivedSend> historyOf(
    List<SecureCommunicationSendRecord> records,
  ) => records is SendRecordSnapshot ? records.history : const [];
}

final class ArchivedSend {
  const ArchivedSend._(
    this.id,
    this.attempt,
    this.transport,
    this.artifact,
    this.business,
  );
  final String id, attempt, transport, artifact;
  final String? business;

  factory ArchivedSend.accepted(SecureCommunicationSendRecord record) {
    if (record.status != SecureCommunicationSendRecordStatus.accepted ||
        record.receipt == null) {
      throw StateError('Unsettled send cannot be archived.');
    }
    return ArchivedSend._(
      record.logicalOperationId,
      record.attemptId,
      record.receipt!.operationId,
      record.artifactDigest,
      record.nativeOrigin?.businessId,
    );
  }

  factory ArchivedSend.fromJson(Object? value) {
    if (value case [
      String id,
      String attempt,
      String transport,
      String artifact,
      String? business,
    ]) {
      if ([
            id,
            attempt,
            transport,
          ].every((s) => s.isNotEmpty && s.length <= 128) &&
          RegExp(r'^[a-f0-9]{64}$').hasMatch(artifact) &&
          (business == null ||
              (business.length == 108 &&
                  base64Url.decode(business).length == 80))) {
        return ArchivedSend._(id, attempt, transport, artifact, business);
      }
    }
    throw const FormatException('Invalid archived send.');
  }

  List<String?> toJson() => [id, attempt, transport, artifact, business];
}

/// Shared transition validation for persistent and in-memory stores.
List<SecureCommunicationSendRecord> updateCommunicationSendRecords(
  List<SecureCommunicationSendRecord> records,
  SecureCommunicationSendRecord next,
) {
  final history = SendRecordSnapshot.historyOf(records);
  for (final prior in history) {
    if (prior.id == next.logicalOperationId ||
        prior.artifact == next.artifactDigest ||
        (prior.business != null &&
            prior.business == next.nativeOrigin?.businessId)) {
      throw const SecureCommunicationDuplicateSendException();
    }
    if (prior.attempt == next.attemptId ||
        prior.transport == next.transportOperationId) {
      throw StateError('Send identity is already owned.');
    }
  }
  final index = records.indexWhere(
    (value) => value.logicalOperationId == next.logicalOperationId,
  );
  final previous = index < 0 ? null : records[index];
  if (previous != null &&
      (base64Url.encode(previous.capsule) != base64Url.encode(next.capsule) ||
          base64Url.encode(previous.nativeOrigin?.bytes ?? []) !=
              base64Url.encode(next.nativeOrigin?.bytes ?? []))) {
    throw StateError('Original send capsule cannot change.');
  }
  for (final other in records) {
    if (other.logicalOperationId == next.logicalOperationId) continue;
    if (other.artifactDigest == next.artifactDigest ||
        (next.nativeOrigin != null &&
            other.nativeOrigin?.businessId == next.nativeOrigin!.businessId)) {
      throw const SecureCommunicationDuplicateSendException();
    }
    if (other.attemptId == next.attemptId ||
        (next.transportOperationId != null &&
            other.transportOperationId == next.transportOperationId)) {
      throw StateError('Send identity is already owned.');
    }
  }
  final binding =
      previous != null &&
      previous.status == SecureCommunicationSendRecordStatus.pending &&
      previous.attemptId == next.attemptId &&
      previous.attemptNumber == next.attemptNumber &&
      previous.transportOperationId == null &&
      next.transportOperationId != null &&
      next.status == SecureCommunicationSendRecordStatus.pending;
  if (next.status == SecureCommunicationSendRecordStatus.pending && !binding) {
    if (previous != null && !previous.canRetry) {
      throw const SecureTransportIndeterminateException();
    }
    if (previous?.attemptId == next.attemptId ||
        next.transportOperationId != null ||
        next.attemptNumber != (previous?.attemptNumber ?? 0) + 1) {
      throw StateError('Invalid next send attempt.');
    }
  } else if (previous == null ||
      previous.attemptId != next.attemptId ||
      previous.attemptNumber != next.attemptNumber ||
      (!binding &&
          previous.transportOperationId != next.transportOperationId) ||
      previous.status != SecureCommunicationSendRecordStatus.pending ||
      previous.selection.kind != next.selection.kind ||
      previous.selection.explicitUserChoice !=
          next.selection.explicitUserChoice) {
    throw StateError('Send record owner changed.');
  }
  return SendRecordSnapshot([
    for (final value in records)
      if (value.logicalOperationId != next.logicalOperationId) value,
    next,
  ], history);
}

/// A fresh logical operation cannot bypass an existing envelope's barrier.
final class SecureCommunicationDuplicateSendException implements Exception {
  const SecureCommunicationDuplicateSendException();
}
