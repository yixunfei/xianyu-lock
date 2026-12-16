import 'dart:convert';
import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';
import '../domain/message_models.dart';
import 'durable_job_ports.dart';
import 'durable_job_runner.dart';
import 'durable_pairing_ports.dart';
import 'identity_use_cases.dart';

/// Rust-owned inputs shared by one durable two-member session. The binding
/// contains no certificate, key, plaintext, or provider state; the admission
/// handle is the only native source for peer credentials.
final class SecureCommunicationDurableSessionBinding {
  SecureCommunicationDurableSessionBinding({
    required this.localIdentity,
    required this.admission,
    required String databasePath,
    required Uint8List conversationGeneration,
    required this.role,
  }) : databasePath = _validateDatabasePath(databasePath),
       conversationGeneration = _copyGeneration(conversationGeneration) {
    if (admission.facts.kind !=
        SecureCommunicationDurablePairingKind.admission) {
      throw ArgumentError.value(admission, 'admission');
    }
  }

  final CommunicationIdentityHandle localIdentity;
  final SecureCommunicationDurableAdmissionHandle admission;
  final String databasePath;
  final Uint8List conversationGeneration;
  final SecureCommunicationDurableJobRole role;

  SecureCommunicationDurableJobRequest request({
    required SecureCommunicationDurableJobOperation operation,
    required int currentSlot,
    int updateSlot = 0,
    int initialEpoch = 0,
    Uint8List? input,
    NativePlaintextSourceHandle? plaintext,
    Uint8List? commandId,
  }) => SecureCommunicationDurableJobRequest(
    operation: operation,
    role: role,
    localIdentity: localIdentity,
    admission: admission,
    databasePath: databasePath,
    conversationGeneration: conversationGeneration,
    currentSlot: currentSlot,
    updateSlot: updateSlot,
    initialEpoch: initialEpoch,
    input: input,
    plaintext: plaintext,
    commandId: commandId,
  );
}

/// Application façade for the complete durable session job sequence.
///
/// Every method returns only bounded ciphertext/metadata. Application sends
/// accept [NativePlaintextSourceHandle], and application receives return a
/// [SecureCommunicationDurableJobResult] whose protected handle must be taken
/// and disposed explicitly; no plaintext byte list is created here.
final class SecureCommunicationDurableSessionUseCases {
  SecureCommunicationDurableSessionUseCases(
    SecureCommunicationDurableJobGateway gateway, {
    Duration pollInterval = const Duration(milliseconds: 10),
    Duration timeout = const Duration(seconds: 30),
    SecureCommunicationDurableJobDelay? delay,
    Future<void> Function()? revalidate,
  }) : runner = SecureCommunicationDurableJobRunner(
         SecureCommunicationDurableJobUseCases(gateway),
         pollInterval: pollInterval,
         defaultTimeout: timeout,
         delay: delay,
         revalidate: revalidate,
       );

  final SecureCommunicationDurableJobRunner runner;

  Future<SecureCommunicationDurableJobResult> publishRecipientKeyPackage({
    required CommunicationIdentityHandle localIdentity,
    required String databasePath,
    required Uint8List conversationGeneration,
    required int currentSlot,
    required int initialEpoch,
  }) async {
    final result = await runner.run(
      SecureCommunicationDurableJobRequest(
        operation: SecureCommunicationDurableJobOperation.recipientKeyPackage,
        role: SecureCommunicationDurableJobRole.recipient,
        localIdentity: localIdentity,
        databasePath: databasePath,
        conversationGeneration: conversationGeneration,
        currentSlot: currentSlot,
        updateSlot: 0,
        initialEpoch: initialEpoch,
      ),
    );
    try {
      _validateResult(
        result,
        operation: SecureCommunicationDurableJobOperation.recipientKeyPackage,
        requiredFlags:
            SecureCommunicationDurableJobResultFlag.hasWire |
            SecureCommunicationDurableJobResultFlag.hasReceipt |
            SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
            SecureCommunicationDurableJobResultFlag.hasKeyPackageReference,
        outputRequired: true,
        protectedRequired: false,
      );
      return result;
    } on Object {
      result.dispose();
      rethrow;
    }
  }

  /// Lists authenticated metadata without exporting any protocol bytes.
  Future<SecureCommunicationDurableJobResult> listOutbox({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    int before = 0,
  }) {
    SecureCommunicationLimits.requireUint64(before, 'before');
    final cursor = ByteData(8)..setUint64(0, before);
    return _execute(
      binding,
      operation: SecureCommunicationDurableJobOperation.outboxList,
      currentSlot: currentSlot,
      input: cursor.buffer.asUint8List(),
      requiredFlags:
          SecureCommunicationDurableJobResultFlag.hasOutboxHistory |
          SecureCommunicationDurableJobResultFlag.hasReceipt,
      outputRequired: true,
    );
  }

  /// Reads the original committed bytes. This never invokes MLS encryption.
  Future<SecureCommunicationDurableJobResult> readOutbox({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required int sequence,
  }) {
    SecureCommunicationLimits.requireUint64(sequence, 'sequence');
    final cursor = ByteData(8)..setUint64(0, sequence);
    return _execute(
      binding,
      operation: SecureCommunicationDurableJobOperation.outboxRead,
      currentSlot: currentSlot,
      input: cursor.buffer.asUint8List(),
      requiredFlags:
          SecureCommunicationDurableJobResultFlag.hasWire |
          SecureCommunicationDurableJobResultFlag.hasReceipt |
          SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
      outputRequired: true,
    );
  }

  Future<SecureCommunicationDurableJobResult> prepareInitiatorBootstrap({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required int initialEpoch,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.initiatorBootstrap,
    currentSlot: currentSlot,
    commandId: commandId,
    initialEpoch: initialEpoch,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
        SecureCommunicationDurableJobResultFlag.hasEpoch,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> joinRecipientBootstrap({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required int updateSlot,
    required Uint8List bootstrap,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.recipientJoin,
    currentSlot: currentSlot,
    commandId: commandId,
    updateSlot: updateSlot,
    input: bootstrap,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> acceptInitiatorBootstrapAck({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required Uint8List bootstrapAck,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.initiatorBootstrapAck,
    currentSlot: currentSlot,
    commandId: commandId,
    input: bootstrapAck,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
  );

  Future<SecureCommunicationDurableJobResult> sendApplication({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required NativePlaintextSourceHandle plaintext,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.applicationSend,
    currentSlot: currentSlot,
    commandId: commandId,
    plaintext: plaintext,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> receiveApplication({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required Uint8List wire,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.applicationReceive,
    currentSlot: currentSlot,
    commandId: commandId,
    input: wire,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasProtectedMessage,
    protectedRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> prepareCommit({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required int updateSlot,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.commitPrepare,
    currentSlot: currentSlot,
    commandId: commandId,
    updateSlot: updateSlot,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
        SecureCommunicationDurableJobResultFlag.hasEpoch,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> sendUpdateRequest({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.updateRequestSend,
    currentSlot: currentSlot,
    commandId: commandId,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> receiveUpdateRequest({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required int updateSlot,
    required Uint8List wire,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.updateRequestReceive,
    currentSlot: currentSlot,
    commandId: commandId,
    updateSlot: updateSlot,
    input: wire,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
        SecureCommunicationDurableJobResultFlag.hasEpoch,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> receiveCommit({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required int updateSlot,
    required Uint8List commit,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.commitReceive,
    currentSlot: currentSlot,
    commandId: commandId,
    updateSlot: updateSlot,
    input: commit,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId |
        SecureCommunicationDurableJobResultFlag.hasEpoch,
    outputRequired: true,
  );

  Future<SecureCommunicationDurableJobResult> acceptCommitAck({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required Uint8List commitAck,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.commitAck,
    currentSlot: currentSlot,
    commandId: commandId,
    input: commitAck,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId,
  );

  Future<SecureCommunicationDurableJobResult> exportSnapshot({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.snapshotExport,
    currentSlot: currentSlot,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasWire |
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasEpoch |
        SecureCommunicationDurableJobResultFlag.hasSessionPhase |
        SecureCommunicationDurableJobResultFlag.isRecoveryToken,
    outputRequired: true,
  );

  /// Restores a committed outcome by its caller-persisted identifier. Sending
  /// again is unnecessary, and received plaintext stays behind a native handle.
  Future<SecureCommunicationDurableJobResult> recoverCommand({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List commandId,
    required SecureCommunicationDurableJobOperation originalOperation,
    Uint8List? inboxWireDigest,
  }) {
    if (!originalOperation.journalsResult) {
      throw ArgumentError.value(originalOperation, 'originalOperation');
    }
    final hasWire = switch (originalOperation) {
      SecureCommunicationDurableJobOperation.initiatorBootstrap ||
      SecureCommunicationDurableJobOperation.recipientJoin ||
      SecureCommunicationDurableJobOperation.applicationSend ||
      SecureCommunicationDurableJobOperation.commitPrepare ||
      SecureCommunicationDurableJobOperation.updateRequestSend ||
      SecureCommunicationDurableJobOperation.updateRequestReceive ||
      SecureCommunicationDurableJobOperation.commitReceive => true,
      _ => false,
    };
    final hasProtected =
        originalOperation ==
        SecureCommunicationDurableJobOperation.applicationReceive;
    var requiredFlags =
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId;
    if (hasWire) {
      requiredFlags |= SecureCommunicationDurableJobResultFlag.hasWire;
    }
    if (hasProtected) {
      requiredFlags |=
          SecureCommunicationDurableJobResultFlag.hasProtectedMessage;
    }
    if (originalOperation ==
            SecureCommunicationDurableJobOperation.initiatorBootstrap ||
        originalOperation ==
            SecureCommunicationDurableJobOperation.commitPrepare ||
        originalOperation ==
            SecureCommunicationDurableJobOperation.updateRequestReceive) {
      requiredFlags |=
          SecureCommunicationDurableJobResultFlag.hasProtocolDigest |
          SecureCommunicationDurableJobResultFlag.hasEpoch;
    }
    if (originalOperation ==
            SecureCommunicationDurableJobOperation.recipientJoin ||
        originalOperation ==
            SecureCommunicationDurableJobOperation.commitReceive ||
        originalOperation ==
            SecureCommunicationDurableJobOperation.updateRequestReceive) {
      requiredFlags |=
          SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId;
    }
    if (originalOperation ==
        SecureCommunicationDurableJobOperation.commitReceive) {
      requiredFlags |= SecureCommunicationDurableJobResultFlag.hasEpoch;
    }
    final kind = ByteData(inboxWireDigest == null ? 4 : 36)
      ..setUint32(0, originalOperation.nativeId);
    if (inboxWireDigest != null) {
      if (inboxWireDigest.length != 32) {
        throw ArgumentError('Invalid inbox digest.');
      }
      kind.buffer.asUint8List().setRange(4, 36, inboxWireDigest);
    }
    return _execute(
      binding,
      operation: inboxWireDigest == null
          ? SecureCommunicationDurableJobOperation.commandResultRead
          : SecureCommunicationDurableJobOperation.inboxResultRead,
      commandId: commandId,
      currentSlot: currentSlot,
      input: kind.buffer.asUint8List(),
      requiredFlags: requiredFlags,
      outputRequired: hasWire,
      protectedRequired: hasProtected,
    );
  }

  Future<SecureCommunicationDurableJobResult> restoreSnapshot({
    required SecureCommunicationDurableSessionBinding binding,
    required int currentSlot,
    required Uint8List recoveryToken,
  }) => _execute(
    binding,
    operation: SecureCommunicationDurableJobOperation.snapshotRestore,
    currentSlot: currentSlot,
    input: recoveryToken,
    requiredFlags:
        SecureCommunicationDurableJobResultFlag.hasReceipt |
        SecureCommunicationDurableJobResultFlag.hasEpoch |
        SecureCommunicationDurableJobResultFlag.hasSessionPhase,
  );

  Future<SecureCommunicationDurableJobResult> _execute(
    SecureCommunicationDurableSessionBinding binding, {
    required SecureCommunicationDurableJobOperation operation,
    required int currentSlot,
    int updateSlot = 0,
    int initialEpoch = 0,
    Uint8List? input,
    NativePlaintextSourceHandle? plaintext,
    Uint8List? commandId,
    required int requiredFlags,
    bool outputRequired = false,
    bool protectedRequired = false,
  }) async {
    final result = await runner.run(
      binding.request(
        operation: operation,
        currentSlot: currentSlot,
        updateSlot: updateSlot,
        initialEpoch: initialEpoch,
        input: input,
        plaintext: plaintext,
        commandId: commandId,
      ),
    );
    try {
      _validateResult(
        result,
        operation: operation,
        requiredFlags: requiredFlags,
        outputRequired: outputRequired,
        protectedRequired: protectedRequired,
      );
      return result;
    } on Object {
      result.dispose();
      rethrow;
    }
  }

  static void _validateResult(
    SecureCommunicationDurableJobResult result, {
    required SecureCommunicationDurableJobOperation operation,
    required int requiredFlags,
    required bool outputRequired,
    required bool protectedRequired,
  }) {
    final flags = result.resultFlags;
    final optionalFlags = switch (operation) {
      SecureCommunicationDurableJobOperation.snapshotExport ||
      SecureCommunicationDurableJobOperation.snapshotRestore =>
        SecureCommunicationDurableJobResultFlag.updateDue,
      _ => 0,
    };
    if (result.operation != operation ||
        flags & requiredFlags != requiredFlags ||
        flags & ~(requiredFlags | optionalFlags) != 0 ||
        result.hasProtectedMessage != protectedRequired ||
        (outputRequired != (result.output.isNotEmpty)) ||
        (protectedRequired && result.output.isNotEmpty)) {
      throw StateError('Durable session result facts are inconsistent.');
    }
    if (result.output.length >
            SecureCommunicationLimits.maxBootstrapBundleBytes ||
        result.receipt.length != 48) {
      throw StateError('Durable session result exceeds its bound.');
    }
  }
}

String _validateDatabasePath(String value) {
  if (value.isEmpty ||
      value.contains('\u0000') ||
      utf8.encode(value).length > 4096) {
    throw ArgumentError.value(value, 'databasePath');
  }
  final windows =
      value.length >= 3 &&
      value.codeUnitAt(1) == 0x3a &&
      (value.codeUnitAt(2) == 0x5c || value.codeUnitAt(2) == 0x2f);
  if (!windows && !value.startsWith('/') && !value.startsWith('\\')) {
    throw ArgumentError.value(value, 'databasePath');
  }
  return value;
}

Uint8List _copyGeneration(Uint8List value) {
  if (value.length != 16 || value.every((byte) => byte == 0)) {
    throw ArgumentError.value(value.length, 'conversationGeneration');
  }
  return Uint8List.fromList(value);
}
