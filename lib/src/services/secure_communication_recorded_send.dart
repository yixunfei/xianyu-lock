import 'dart:async';
import 'dart:convert';
import 'dart:math';

import '../features/secure_communication/domain/send_origin.dart';

import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/domain/transport_capability_models.dart';
import '../features/secure_communication/domain/public_carrier_reference.dart';
import 'secure_communication_channel_task.dart';
import 'secure_communication_send_record.dart';

/// Persists a write-ahead barrier before any transport side effect. Exceptions
/// after dispatch are conservative: aborting local I/O cannot retract delivery.
final class SecureCommunicationRecordedSend {
  const SecureCommunicationRecordedSend(this.store);
  final SecureCommunicationSendRecordStore? store;

  static String newLogicalOperationId() => 'send-${_newAttemptId()}';

  Future<SecureCommunicationSendRecord> readRetryable(
    String logicalOperationId,
  ) async {
    final records = store;
    if (records == null) {
      throw StateError('Send record persistence is not configured.');
    }
    final record = await records
        .read(logicalOperationId)
        .timeout(const Duration(seconds: 5));
    if (record == null) throw StateError('Send record was not found.');
    if (record.uncertain) throw const SecureTransportIndeterminateException();
    if (!record.canRetry) throw StateError('Send record cannot be retried.');
    return record;
  }

  Future<TransportDispatchReceipt> run({
    required String logicalOperationId,
    int attemptNumber = 1,
    required OpaqueDeliveryCapsule capsule,
    SecureCommunicationSendOrigin? nativeOrigin,
    required SecureTransportSelection selection,
    required SecureCommunicationChannelTask task,
    required bool Function() isCurrent,
    required Future<TransportDispatchReceipt> Function(
      Future<void> Function(String),
      void Function(),
    )
    dispatch,
    SecurePublicCarrierReference Function(TransportDispatchReceipt)?
    publicCarrierFor,
    SecurePublicCarrierReference Function(String)? recoveryCarrierFor,
  }) async {
    final records = store;
    if (records == null) return dispatch((_) async {}, () {});
    final attemptId = _newAttemptId();
    final existing = attemptNumber > 1
        ? await records
              .read(logicalOperationId)
              .timeout(const Duration(seconds: 5))
        : null;
    if (attemptNumber > 1) {
      if (existing == null ||
          !existing.canRetry ||
          base64Url.encode(existing.capsule) !=
              base64Url.encode(capsule.bytes) ||
          existing.nativeOrigin?.businessId != nativeOrigin?.businessId) {
        throw const SecureTransportIndeterminateException();
      }
    }
    var record = SecureCommunicationSendRecord(
      logicalOperationId: logicalOperationId,
      attemptId: attemptId,
      attemptNumber: attemptNumber,
      selection: selection,
      capsule: capsule,
      nativeOrigin: nativeOrigin,
      status: SecureCommunicationSendRecordStatus.pending,
      updatedAt: DateTime.now().toUtc(),
      // A previous confirmed-but-unverified upload location survives a manual
      // retry: the remote object still exists and remains a recovery hint.
      publicCarrier: existing?.publicCarrierVerified == false
          ? existing!.publicCarrier
          : null,
      attempts: [
        ...(existing?.attempts ?? const <SecureCommunicationSendAttempt>[]),
        SecureCommunicationSendAttempt(
          attemptId: attemptId,
          attemptNumber: attemptNumber,
          selection: selection,
          status: SecureCommunicationSendRecordStatus.pending,
          updatedAt: DateTime.now().toUtc(),
        ),
      ],
    );
    await _claim(records, record, existing);
    var started = false;
    try {
      final receipt = await _dispatch(
        record: record,
        records: records,
        task: task,
        isCurrent: isCurrent,
        dispatch: dispatch,
        onStarted: () => started = true,
        onBound: (bound) => record = bound,
      );
      task.committed = true;
      task.check(isCurrent());
      await _write(
        records,
        record.settle(
          SecureCommunicationSendRecordStatus.accepted,
          receipt: receipt,
          publicCarrier: publicCarrierFor?.call(receipt),
        ),
      );
      return receipt;
    } on Object catch (error) {
      await _settleFailure(
        records,
        record,
        started: started,
        task: task,
        error: error,
        recoveryCarrierFor: recoveryCarrierFor,
      );
      rethrow;
    }
  }

  Future<void> _claim(
    SecureCommunicationSendRecordStore records,
    SecureCommunicationSendRecord record,
    SecureCommunicationSendRecord? previous,
  ) async {
    try {
      await _write(records, record);
    } on SecureCommunicationDuplicateSendException {
      rethrow;
    } on Object catch (error) {
      // Dispatch has not been entered. A lost write acknowledgement may
      // nevertheless have left this exact attempt pending on disk.
      await _confirmUnsentFailure(
        records,
        record.settle(
          SecureCommunicationSendRecordStatus.failed,
          publicCarrier: record.publicCarrier,
        ),
        previous: previous,
        allowUnchanged: error is! TimeoutException,
      );
      rethrow;
    }
  }

  Future<TransportDispatchReceipt> _dispatch({
    required SecureCommunicationSendRecord record,
    required SecureCommunicationSendRecordStore records,
    required SecureCommunicationChannelTask task,
    required bool Function() isCurrent,
    required Future<TransportDispatchReceipt> Function(
      Future<void> Function(String),
      void Function(),
    )
    dispatch,
    required void Function() onStarted,
    required void Function(SecureCommunicationSendRecord) onBound,
  }) async {
    task.check(isCurrent());
    return dispatch((operationId) async {
      task.check(isCurrent());
      final bound = record.bindTransport(operationId);
      await _write(records, bound);
      onBound(bound);
      task.check(isCurrent());
    }, onStarted);
  }

  Future<void> _settleFailure(
    SecureCommunicationSendRecordStore records,
    SecureCommunicationSendRecord record, {
    required bool started,
    required SecureCommunicationChannelTask task,
    required Object error,
    required SecurePublicCarrierReference Function(String)? recoveryCarrierFor,
  }) async {
    final uncertain =
        started ||
        task.committed ||
        error is SecureTransportIndeterminateException;
    final settled = record.settle(
      uncertain
          ? SecureCommunicationSendRecordStatus.indeterminate
          : SecureCommunicationSendRecordStatus.failed,
      publicCarrier: _recoveryReference(record, recoveryCarrierFor),
    );
    try {
      await _write(records, settled);
    } on Object {
      // A failed acknowledgement can follow a successful write. Reconcile
      // only an unbound, definitely unsent attempt. Never replay dispatch.
      if (uncertain || record.transportOperationId != null) {
        throw const SecureTransportIndeterminateException();
      }
      await _confirmUnsentFailure(records, settled);
    }
    if (uncertain) throw const SecureTransportIndeterminateException();
  }

  Future<void> _confirmUnsentFailure(
    SecureCommunicationSendRecordStore records,
    SecureCommunicationSendRecord failed, {
    SecureCommunicationSendRecord? previous,
    bool allowUnchanged = false,
  }) async {
    try {
      final current = await records
          .read(failed.logicalOperationId)
          .timeout(const Duration(seconds: 5));
      // A rejected claim may leave the original retryable head (or no
      // record at all). Never create a failed record for an absent claim.
      if (allowUnchanged) {
        if (current == null && previous == null) return;
        if (current != null &&
            previous != null &&
            current.logicalOperationId == previous.logicalOperationId &&
            current.attemptId == previous.attemptId &&
            current.attemptNumber == previous.attemptNumber &&
            current.canRetry) {
          return;
        }
      }
      if (current == null ||
          current.logicalOperationId != failed.logicalOperationId ||
          current.attemptId != failed.attemptId ||
          current.attemptNumber != failed.attemptNumber ||
          current.transportOperationId != null) {
        throw const SecureTransportIndeterminateException();
      }
      if (current.status == SecureCommunicationSendRecordStatus.failed) return;
      if (current.status != SecureCommunicationSendRecordStatus.pending) {
        throw const SecureTransportIndeterminateException();
      }
      // The store validates the attempt identity again under its write lock.
      await _write(records, failed);
    } on Object {
      throw const SecureTransportIndeterminateException();
    }
  }

  /// Retains a confirmed-but-unverified upload location with the terminal
  /// attempt. The reference never becomes a receipt and never unlocks a retry.
  static SecurePublicCarrierReference? _recoveryReference(
    SecureCommunicationSendRecord record,
    SecurePublicCarrierReference Function(String)? recoveryCarrierFor,
  ) {
    final id = record.transportOperationId;
    if (recoveryCarrierFor == null || id == null) return null;
    try {
      return recoveryCarrierFor(id).asUnverified();
    } on Object {
      return null;
    }
  }

  static Future<void> _write(
    SecureCommunicationSendRecordStore store,
    SecureCommunicationSendRecord record,
  ) => store.write(record).timeout(const Duration(seconds: 5));

  static String _newAttemptId() {
    final random = Random.secure();
    return base64Url.encode(List.generate(24, (_) => random.nextInt(256)));
  }
}
