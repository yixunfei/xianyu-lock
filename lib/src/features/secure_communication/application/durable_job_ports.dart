import 'dart:convert';
import 'dart:typed_data';

import '../domain/send_origin.dart';

import '../domain/secure_communication_limits.dart';
import 'durable_pairing_ports.dart';
import '../domain/message_models.dart';
import 'identity_use_cases.dart';
import 'protected_message_ports.dart';

/// Operations implemented by the native durable session coordinator.
///
/// The numeric values are part of the C ABI. Keep additions append-only and
/// reject unknown values at the native boundary.
enum SecureCommunicationDurableJobOperation {
  recipientKeyPackage(1),
  initiatorBootstrap(2),
  recipientJoin(3),
  initiatorBootstrapAck(4),
  applicationSend(5),
  applicationReceive(6),
  commitPrepare(7),
  commitReceive(8),
  commitAck(9),
  snapshotExport(10),
  snapshotRestore(11),
  outboxRead(12),
  commandResultRead(13),
  outboxList(14),
  inboxResultRead(15),
  updateRequestSend(16),
  updateRequestReceive(17);

  const SecureCommunicationDurableJobOperation(this.nativeId);

  final int nativeId;

  bool get journalsResult =>
      (nativeId >= 2 && nativeId <= 9) ||
      this == updateRequestSend ||
      this == updateRequestReceive;

  static SecureCommunicationDurableJobOperation fromNative(int value) {
    for (final operation in values) {
      if (operation.nativeId == value) {
        return operation;
      }
    }
    throw ArgumentError.value(value, 'operation');
  }
}

enum SecureCommunicationDurableJobRole {
  initiator(1),
  recipient(2);

  const SecureCommunicationDurableJobRole(this.nativeId);

  final int nativeId;

  static SecureCommunicationDurableJobRole fromNative(int value) {
    for (final role in values) {
      if (role.nativeId == value) {
        return role;
      }
    }
    throw ArgumentError.value(value, 'role');
  }
}

enum SecureCommunicationDurableJobStatus {
  queued(1),
  running(2),
  committing(3),
  succeeded(4),
  failed(5),
  cancelled(6),
  resultTaken(7);

  const SecureCommunicationDurableJobStatus(this.nativeId);

  final int nativeId;

  static SecureCommunicationDurableJobStatus fromNative(int value) {
    for (final status in values) {
      if (status.nativeId == value) {
        return status;
      }
    }
    throw ArgumentError.value(value, 'status');
  }

  bool get isTerminal => switch (this) {
    succeeded || failed || cancelled || resultTaken => true,
    queued || running || committing => false,
  };
}

enum SecureCommunicationDurableJobPhase {
  queued(1),
  preflight(2),
  committing(3),
  complete(4);

  const SecureCommunicationDurableJobPhase(this.nativeId);

  final int nativeId;

  static SecureCommunicationDurableJobPhase fromNative(int value) {
    for (final phase in values) {
      if (phase.nativeId == value) {
        return phase;
      }
    }
    throw ArgumentError.value(value, 'phase');
  }
}

enum SecureCommunicationDurableJobCancellation {
  accepted(1),
  alreadyRequested(2),
  tooLate(3),
  terminal(4);

  const SecureCommunicationDurableJobCancellation(this.nativeId);

  final int nativeId;

  static SecureCommunicationDurableJobCancellation fromNative(int value) {
    for (final disposition in values) {
      if (disposition.nativeId == value) {
        return disposition;
      }
    }
    throw ArgumentError.value(value, 'disposition');
  }
}

abstract final class SecureCommunicationDurableJobResultFlag {
  static const int hasWire = 1 << 0;
  static const int hasReceipt = 1 << 1;
  static const int hasPrimaryObjectId = 1 << 2;
  static const int hasSecondaryObjectId = 1 << 3;
  static const int hasProtocolDigest = 1 << 4;
  static const int hasKeyPackageReference = 1 << 5;
  static const int hasEpoch = 1 << 6;
  static const int hasProtectedMessage = 1 << 7;
  static const int hasSessionPhase = 1 << 8;
  static const int isRecoveryToken = 1 << 9;
  static const int hasOutboxHistory = 1 << 10;
  static const int updateDue = 1 << 11;

  static const int known =
      hasWire |
      hasReceipt |
      hasPrimaryObjectId |
      hasSecondaryObjectId |
      hasProtocolDigest |
      hasKeyPackageReference |
      hasEpoch |
      hasProtectedMessage |
      hasSessionPhase |
      isRecoveryToken |
      hasOutboxHistory |
      updateDue;
}

/// An operation request owns copies of all byte inputs except the optional
/// protected plaintext source, which is borrowed only during [start].
///
/// `input` is reserved for encrypted protocol bytes or the fixed recovery
/// token. Plaintext must never be supplied as a Dart byte list; application
/// sends require [NativePlaintextSourceHandle].
final class SecureCommunicationDurableJobRequest {
  SecureCommunicationDurableJobRequest({
    required this.operation,
    required this.role,
    required this.localIdentity,
    this.admission,
    required String databasePath,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int updateSlot,
    required int initialEpoch,
    Uint8List? input,
    Uint8List? commandId,
    this.plaintext,
  }) : databasePath = _validateDatabasePath(databasePath),
       conversationGeneration = _copyFixedNonzero(
         conversationGeneration,
         16,
         'conversationGeneration',
       ),
       currentSlot = _validateUint64(currentSlot, 'currentSlot'),
       updateSlot = _validateUint64(updateSlot, 'updateSlot'),
       initialEpoch = _validateUint64(initialEpoch, 'initialEpoch'),
       input = input == null ? null : Uint8List.fromList(input) {
    final requiresId =
        operation.journalsResult ||
        operation == SecureCommunicationDurableJobOperation.commandResultRead ||
        operation == SecureCommunicationDurableJobOperation.inboxResultRead;
    if (requiresId != (commandId != null)) {
      throw ArgumentError(
        'A stable commandId is required for mutations and result recovery.',
      );
    }
    _commandId = commandId == null
        ? Uint8List(16)
        : _copyFixedNonzero(commandId, 16, 'commandId');
    if (admission != null &&
        admission!.facts.kind !=
            SecureCommunicationDurablePairingKind.admission) {
      throw ArgumentError.value(admission, 'admission');
    }
    _validateOperationShape();
  }

  final SecureCommunicationDurableJobOperation operation;
  final SecureCommunicationDurableJobRole role;
  final CommunicationIdentityHandle localIdentity;
  final SecureCommunicationDurableAdmissionHandle? admission;
  final String databasePath;
  final Uint8List conversationGeneration;
  final int currentSlot;
  final int updateSlot;
  final int initialEpoch;
  final Uint8List? input;
  final NativePlaintextSourceHandle? plaintext;
  late final Uint8List _commandId;
  Uint8List get commandId => Uint8List.fromList(_commandId);

  bool get usesProtectedPlaintext => plaintext != null;

  void _validateOperationShape() {
    _validateInputShape();
    _validateRoleAndSlots();
  }

  void _validateInputShape() {
    final localPublication =
        operation == SecureCommunicationDurableJobOperation.recipientKeyPackage;
    if (localPublication != (admission == null)) {
      throw ArgumentError(
        'Peer admission is required only for peer-bound operations.',
      );
    }
    final requiresInput = switch (operation) {
      SecureCommunicationDurableJobOperation.recipientJoin ||
      SecureCommunicationDurableJobOperation.initiatorBootstrapAck ||
      SecureCommunicationDurableJobOperation.applicationReceive ||
      SecureCommunicationDurableJobOperation.commitReceive ||
      SecureCommunicationDurableJobOperation.commitAck ||
      SecureCommunicationDurableJobOperation.updateRequestReceive ||
      SecureCommunicationDurableJobOperation.snapshotRestore ||
      SecureCommunicationDurableJobOperation.outboxRead ||
      SecureCommunicationDurableJobOperation.outboxList ||
      SecureCommunicationDurableJobOperation.commandResultRead ||
      SecureCommunicationDurableJobOperation.inboxResultRead => true,
      _ => false,
    };
    final maximumInput = switch (operation) {
      SecureCommunicationDurableJobOperation.initiatorBootstrap =>
        SecureCommunicationLimits.maxKeyPackageBytes,
      SecureCommunicationDurableJobOperation.recipientJoin =>
        SecureCommunicationLimits.maxBootstrapBundleBytes,
      SecureCommunicationDurableJobOperation.snapshotRestore => 128,
      SecureCommunicationDurableJobOperation.outboxRead ||
      SecureCommunicationDurableJobOperation.outboxList => 8,
      SecureCommunicationDurableJobOperation.commandResultRead => 4,
      SecureCommunicationDurableJobOperation.inboxResultRead => 36,
      _ => SecureCommunicationLimits.maxMlsWireBytes,
    };
    if (requiresInput != (input != null && input!.isNotEmpty) ||
        (input != null && input!.length > maximumInput)) {
      throw ArgumentError.value(input?.length ?? 0, 'input');
    }
    if (operation == SecureCommunicationDurableJobOperation.snapshotRestore &&
        input!.length != 128) {
      throw ArgumentError.value(input!.length, 'input');
    }
    if (operation == SecureCommunicationDurableJobOperation.commandResultRead &&
        (input!.length != 4 ||
            !SecureCommunicationDurableJobOperation.fromNative(
              ByteData.sublistView(input!).getUint32(0),
            ).journalsResult)) {
      throw ArgumentError(
        'Result recovery requires the original mutation kind.',
      );
    }
    if (operation == SecureCommunicationDurableJobOperation.inboxResultRead &&
        (input!.length != 36 ||
            !const [
              3,
              4,
              6,
              8,
              9,
              17,
            ].contains(ByteData.sublistView(input!).getUint32(0)) ||
            input!.skip(4).every((byte) => byte == 0))) {
      throw ArgumentError(
        'Inbox recovery requires receive kind and input digest.',
      );
    }
    if ((operation == SecureCommunicationDurableJobOperation.outboxRead ||
            operation == SecureCommunicationDurableJobOperation.outboxList) &&
        (input!.length != 8 || input![0] >= 128)) {
      throw ArgumentError(
        'Outbox sequence must be a nonnegative signed-64 integer.',
      );
    }
  }

  void _validateRoleAndSlots() {
    final isRecipientOperation =
        operation ==
            SecureCommunicationDurableJobOperation.recipientKeyPackage ||
        operation == SecureCommunicationDurableJobOperation.recipientJoin;
    final isInitiatorOperation =
        operation ==
            SecureCommunicationDurableJobOperation.initiatorBootstrap ||
        operation ==
            SecureCommunicationDurableJobOperation.initiatorBootstrapAck;
    if ((isRecipientOperation &&
            role != SecureCommunicationDurableJobRole.recipient) ||
        (isInitiatorOperation &&
            role != SecureCommunicationDurableJobRole.initiator)) {
      throw ArgumentError.value(role, 'role');
    }

    final createsSession =
        operation ==
            SecureCommunicationDurableJobOperation.recipientKeyPackage ||
        operation == SecureCommunicationDurableJobOperation.initiatorBootstrap;
    if (createsSession) {
      if (initialEpoch == 0 || updateSlot != 0) {
        throw ArgumentError('Creation slots are invalid.');
      }
    } else if (initialEpoch != 0) {
      throw ArgumentError('Runtime operation cannot set initialEpoch.');
    }

    final requiresUpdateSlot =
        operation == SecureCommunicationDurableJobOperation.recipientJoin ||
        operation == SecureCommunicationDurableJobOperation.commitPrepare ||
        operation == SecureCommunicationDurableJobOperation.commitReceive ||
        operation ==
            SecureCommunicationDurableJobOperation.updateRequestReceive;
    if (requiresUpdateSlot) {
      if (updateSlot < currentSlot) {
        throw ArgumentError('updateSlot precedes currentSlot.');
      }
    } else if (updateSlot != 0) {
      throw ArgumentError('Operation does not accept updateSlot.');
    }

    final protectedSend =
        operation == SecureCommunicationDurableJobOperation.applicationSend;
    if (protectedSend != (plaintext != null) ||
        (!protectedSend && plaintext != null)) {
      throw ArgumentError(
        'Protected plaintext is only valid for applicationSend.',
      );
    }
  }

  static String _validateDatabasePath(String value) {
    if (value.isEmpty ||
        value.contains('\u0000') ||
        utf8.encode(value).length > 4096) {
      throw ArgumentError.value(value, 'databasePath');
    }
    // Rust repeats the check after decoding. Keep this admission conservative
    // across VM/web builds: drive-qualified paths, POSIX roots and UNC roots
    // are the only forms accepted by the native PathBuf boundary.
    final isWindowsAbsolute =
        value.length >= 3 &&
        value.codeUnitAt(1) == 0x3a &&
        (value.codeUnitAt(2) == 0x5c || value.codeUnitAt(2) == 0x2f);
    final isPosixAbsolute = value.startsWith('/');
    final isUncAbsolute = value.startsWith('\\\\');
    if (!isWindowsAbsolute && !isPosixAbsolute && !isUncAbsolute) {
      throw ArgumentError.value(value, 'databasePath');
    }
    return value;
  }

  static Uint8List _copyFixedNonzero(Uint8List value, int length, String name) {
    if (value.length != length || value.every((byte) => byte == 0)) {
      throw ArgumentError.value(value.length, name);
    }
    return Uint8List.fromList(value);
  }

  static int _validateUint64(int value, String name) {
    SecureCommunicationLimits.requireUint64(value, name);
    return value;
  }
}

/// A failed job is not evidence of rollback. Unknown/ambiguous outcomes must
/// recover the original command before any new mutation is admitted.
enum SecureCommunicationCommitOutcome {
  notApplicable,
  notCommitted,
  committed,
  recoveryRequired;

  static SecureCommunicationCommitOutcome fromNative(int value) {
    if (value < 0 || value >= values.length) {
      throw ArgumentError.value(value, 'commitOutcome');
    }
    return values[value];
  }
}

final class SecureCommunicationDurableJobSnapshot {
  const SecureCommunicationDurableJobSnapshot({
    required this.operation,
    required this.status,
    required this.phase,
    required this.errorCode,
    required this.resultFlags,
    required this.resultBytes,
    this.commitOutcome = SecureCommunicationCommitOutcome.recoveryRequired,
  });

  final SecureCommunicationDurableJobOperation operation;
  final SecureCommunicationDurableJobStatus status;
  final SecureCommunicationDurableJobPhase phase;
  final int errorCode;
  final int resultFlags;
  final int resultBytes;
  final SecureCommunicationCommitOutcome commitOutcome;

  bool get isTerminal => status.isTerminal;
}

/// The only byte output returned by a durable job is encrypted protocol data,
/// a recovery token, public KeyPackage, or bounded local outbox metadata.
/// Application plaintext is carried
/// exclusively by the protected message ownership transfer on the result.
final class SecureCommunicationDurableJobResult {
  SecureCommunicationDurableJobResult({
    required this.operation,
    required this.resultFlags,
    required Uint8List output,
    required Uint8List receipt,
    required Uint8List primaryObjectId,
    required Uint8List secondaryObjectId,
    required Uint8List protocolDigest,
    required Uint8List keyPackageReference,
    required this.epoch,
    required this.sessionPhase,
    ProtectedMessageHandle? protectedMessage,
    this.sendOrigin,
  }) : _output = Uint8List.fromList(output),
       _receipt = Uint8List.fromList(receipt),
       _primaryObjectId = Uint8List.fromList(primaryObjectId),
       _secondaryObjectId = Uint8List.fromList(secondaryObjectId),
       _protocolDigest = Uint8List.fromList(protocolDigest),
       _keyPackageReference = Uint8List.fromList(keyPackageReference) {
    if (resultFlags & ~SecureCommunicationDurableJobResultFlag.known != 0 ||
        _receipt.length != 48 ||
        _primaryObjectId.length != 32 ||
        _secondaryObjectId.length != 32 ||
        _protocolDigest.length != 32 ||
        _keyPackageReference.length != 32 ||
        epoch < 0 ||
        !SecureCommunicationLimits.isValidUint64(epoch) ||
        sessionPhase < 0 ||
        sessionPhase > 6) {
      protectedMessage?.dispose();
      throw ArgumentError('Durable job result metadata is invalid.');
    }
    _protectedMessage = protectedMessage;
  }

  final SecureCommunicationDurableJobOperation operation;
  final int resultFlags;
  final int epoch;
  final int sessionPhase;
  final Uint8List _output;
  final SecureCommunicationSendOrigin? sendOrigin;
  final Uint8List _receipt;
  final Uint8List _primaryObjectId;
  final Uint8List _secondaryObjectId;
  final Uint8List _protocolDigest;
  final Uint8List _keyPackageReference;
  ProtectedMessageHandle? _protectedMessage;
  bool _disposed = false;

  Uint8List get output => Uint8List.fromList(_output);

  Uint8List get receipt => Uint8List.fromList(_receipt);

  Uint8List get primaryObjectId => Uint8List.fromList(_primaryObjectId);

  Uint8List get secondaryObjectId => Uint8List.fromList(_secondaryObjectId);

  Uint8List get protocolDigest => Uint8List.fromList(_protocolDigest);

  Uint8List get keyPackageReference => Uint8List.fromList(_keyPackageReference);

  bool has(int flag) => (resultFlags & flag) == flag;

  /// Whether this result currently owns a protected plaintext handle.
  ///
  /// The handle is deliberately not exposed as a field. Callers must use
  /// [takeProtectedMessage] to transfer ownership, or [dispose] to release
  /// it when the result is discarded.
  bool get hasProtectedMessage => _protectedMessage != null;

  /// Transfers the Rust-owned protected plaintext handle to the caller.
  ///
  /// The caller becomes responsible for [ProtectedMessageHandle.dispose]. A
  /// second transfer, or a transfer from a result without protected output,
  /// fails closed instead of returning a handle whose ownership is ambiguous.
  ProtectedMessageHandle takeProtectedMessage() {
    if (_disposed || _protectedMessage == null) {
      throw StateError('Protected message ownership is no longer available.');
    }
    final message = _protectedMessage!;
    _protectedMessage = null;
    return message;
  }

  /// Releases any protected message that was not transferred. Idempotent.
  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    final message = _protectedMessage;
    _protectedMessage = null;
    message?.dispose();
  }
}

/// Native job handle whose result must be explicitly taken before the job is
/// destroyed. Implementations are idempotently disposable.
abstract interface class SecureCommunicationDurableJob {
  SecureCommunicationDurableJobSnapshot poll();

  SecureCommunicationDurableJobCancellation cancel();

  SecureCommunicationDurableJobResult takeResult();

  void dispose();
}

abstract interface class SecureCommunicationDurableJobGateway {
  bool get durableJobsSupported;

  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  );
}

/// Keeps capability admission separate from the concrete native gateway so
/// tests and future platform adapters can share the same fail-closed gate.
final class SecureCommunicationDurableJobUseCases {
  const SecureCommunicationDurableJobUseCases(this.gateway);

  final SecureCommunicationDurableJobGateway gateway;

  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  ) {
    if (!gateway.durableJobsSupported) {
      throw StateError('Durable secure communication jobs are unavailable.');
    }
    return gateway.start(request);
  }
}
