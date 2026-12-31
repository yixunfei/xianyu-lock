import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:crypto/crypto.dart' as crypto;

import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/domain/send_origin.dart';
import '../features/secure_communication/domain/transport_capability_models.dart';
import 'secure_communication_channel_task.dart';
import 'secure_communication_recorded_send.dart';
import 'secure_communication_send_record.dart';
import 'toolbox_picker_interaction.dart';

/// The provider has not been asked to write any bytes.
enum DocumentSelectionFailure implements Exception {
  busy,
  invalid,
  unavailable,
  timeout,
}

/// A purpose-bound local/provider writer. Only an explicit precommit outcome
/// proves that cancellation is retryable; thrown errors carry no such proof.
abstract interface class SecureCommunicationFileSaveOperation {
  Future<ToolboxPickerSaveResult> save(
    Uint8List bytes, {
    required bool Function() isCurrent,
    Future<void> Function()? revalidate,
  });

  Future<void> cancel();
}

final class SecureCommunicationRecordedFileSave {
  const SecureCommunicationRecordedFileSave(this.store);

  final SecureCommunicationSendRecordStore? store;
  static const selection = SecureTransportSelection(
    kind: SecureTransportKind.airGap,
    explicitUserChoice: true,
  );
  static const maximumDuration = Duration(seconds: 90);

  Future<ToolboxPickerSaveResult> run({
    required OpaqueDeliveryCapsule capsule,
    required String logicalOperationId,
    required SecureCommunicationFileSaveOperation operation,
    required SecureCommunicationChannelTask task,
    required bool Function() isCurrent,
    required Future<void> Function() revalidate,
    required void Function(String) onPrepared,
    SecureCommunicationSendOrigin? nativeOrigin,
    int attemptNumber = 1,
    Duration timeout = maximumDuration,
  }) async {
    if (timeout <= Duration.zero || timeout > maximumDuration) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    ToolboxPickerSaveResult? result;
    try {
      await SecureCommunicationRecordedSend(store).run(
        logicalOperationId: logicalOperationId,
        attemptNumber: attemptNumber,
        capsule: capsule,
        nativeOrigin: nativeOrigin,
        selection: selection,
        task: task,
        isCurrent: isCurrent,
        dispatch: (prepare, started) async {
          final id =
              'file-${SecureCommunicationRecordedSend.newLogicalOperationId()}';
          await prepare(id);
          task.check(isCurrent());
          task.abort = operation.cancel;
          onPrepared(id);
          task.check(isCurrent());
          result = await _save(
            operation,
            capsule,
            task,
            isCurrent,
            timeout,
            revalidate,
          );
          final saved = result!;
          if (saved.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit &&
              !saved.platformCopyIrrevocable) {
            throw const SecureTransportCancelledException();
          }
          started();
          if (saved.outcome != ToolboxPickerSaveOutcome.committed) {
            throw const SecureTransportIndeterminateException();
          }
          task.committed = true;
          task.check(isCurrent());
          await revalidate().timeout(const Duration(seconds: 5));
          task.check(isCurrent());
          return TransportDispatchReceipt(
            operationId: id,
            transport: SecureTransportKind.airGap,
            accepted: true,
            capsuleDigest: capsule.sha256Digest,
            capsuleLength: capsule.byteLength,
          );
        },
      );
    } on SecureTransportCancelledException {
      if (result?.outcome != ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
        rethrow;
      }
    }
    return result!;
  }

  Future<ToolboxPickerSaveResult> _save(
    SecureCommunicationFileSaveOperation operation,
    OpaqueDeliveryCapsule capsule,
    SecureCommunicationChannelTask task,
    bool Function() isCurrent,
    Duration timeout,
    Future<void> Function() revalidate,
  ) async {
    // A timed-out provider may still own its input. Release that copy only
    // when the actual writer settles, never when the observer times out.
    final bytes = capsule.bytes;
    final pending = Future<ToolboxPickerSaveResult>.sync(
      () => operation.save(
        bytes,
        isCurrent: () => !task.cancelled && isCurrent(),
        revalidate: revalidate,
      ),
    ).whenComplete(() => wipeSensitiveListBestEffort(bytes));
    try {
      return await pending.timeout(timeout);
    } on DocumentSelectionFailure {
      rethrow;
    } on Object {
      try {
        await operation.cancel().timeout(const Duration(milliseconds: 250));
      } on Object {
        // The pending/indeterminate record keeps the resend barrier in place.
      }
      throw const SecureTransportIndeterminateException();
    }
  }
}

Uint8List communicationFileDigest(Uint8List bytes) =>
    Uint8List.fromList(crypto.sha256.convert(bytes).bytes);
