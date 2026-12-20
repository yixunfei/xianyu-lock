import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../domain/inbox_command.dart';
import '../domain/communication_artifact.dart';

import '../domain/message_models.dart';
import '../domain/outbox_history.dart';
import 'durable_identity_ports.dart';
import 'durable_job_ports.dart';
import 'durable_job_runner.dart';
import 'durable_pairing_ports.dart';
import 'durable_session_use_cases.dart';
import 'durable_workflow_ports.dart';

typedef SecureCommunicationDurableWorkflowFactory =
    SecureCommunicationDurableWorkflowController Function({
      required bool Function() runtimeAdmitted,
      required Future<void> Function() revalidate,
    });

/// Coordinates real native jobs with the native restart catalog. No retry is
/// automatic, and this controller never retains a plaintext source or result.
final class SecureCommunicationDurableWorkflowController {
  SecureCommunicationDurableWorkflowController({
    required this.identities,
    required this.pairing,
    required this.sessions,
    required this.catalog,
    required this.runtimeAdmitted,
  });

  final SecureCommunicationDurableIdentityUseCases identities;
  final SecureCommunicationDurablePairingUseCases pairing;
  final SecureCommunicationDurableSessionUseCases sessions;
  final SecureCommunicationDurableWorkflowGateway catalog;
  final bool Function() runtimeAdmitted;
  final Map<String, _WorkflowSession> _sessions = {};
  final List<SecureCommunicationDurableAdmissionHandle> _ownedAdmissions = [];
  SecureCommunicationDurableIdentityHandle? _ownedIdentity;
  SecureCommunicationDurableIdentityHandle? _borrowedIdentity;
  bool _busy = false;
  bool _disposed = false;

  List<String> get sessionKeys => List.unmodifiable(_sessions.keys);
  bool get busy => _busy;
  bool get canExportIdentityRecovery =>
      !_disposed &&
      !_busy &&
      _sessions.values.every((state) => !state.needsRecovery);

  /// A successor may reclaim the prior result only after its owner adopted it.
  void markResultAdopted(String key, {Uint8List? commandId}) {
    _requireIdle();
    final state = _session(key);
    final entry = state.entry;
    if (entry == null ||
        !entry.completed ||
        entry.aborted ||
        (commandId != null &&
            base64Url.encode(commandId) != base64Url.encode(entry.commandId))) {
      throw StateError('The command result is not ready for adoption.');
    }
    state.needsRecovery = false;
  }

  Uint8List _nextCommandId(_WorkflowSession state) {
    final previous = state.entry?.commandId;
    final sequence = previous == null
        ? 0
        : ByteData.sublistView(previous).getUint64(0, Endian.big);
    if (sequence >= 0x7fffffffffffffff) {
      throw StateError('Command sequence exhausted.');
    }
    final id = Uint8List(16);
    ByteData.sublistView(id).setUint64(0, sequence + 1, Endian.big);
    final random = Random.secure();
    for (var index = 8; index < 16; index++) {
      id[index] = random.nextInt(256);
    }
    return id;
  }

  /// Borrowed identity from an explicitly restored installation.
  SecureCommunicationDurableIdentityHandle? get restoredIdentity =>
      _ownedIdentity ?? _borrowedIdentity;
  SecureCommunicationDurableJobRole roleForSession(String key) =>
      _session(key).binding.role;

  /// Borrowed admission for this session; ownership stays with its binding.
  SecureCommunicationDurableAdmissionHandle admissionForSession(String key) =>
      _session(key).binding.admission;
  bool localCoordinatesEpoch(String key, int epoch) {
    if (epoch <= 0) return false;
    final binding = _session(key).binding;
    final identity = binding.localIdentity;
    if (identity is! SecureCommunicationDurableIdentityHandle) return false;
    final local = identity.facts.certificateHash;
    final peer = binding.admission.facts.certificateHash;
    for (var index = 0; index < local.length; index++) {
      if (local[index] != peer[index]) {
        return epoch.isEven
            ? local[index] < peer[index]
            : local[index] > peer[index];
      }
    }
    return false;
  }

  bool requiresRecovery(String key) => _session(key).needsRecovery;
  bool canRecoverCommand(String key) {
    final entry = _session(key).entry;
    return entry != null && !entry.aborted;
  }

  void requireResultRecovery(String key) => _session(key).needsRecovery = true;
  SecureCommunicationDurableJobOperation? lastOperationForSession(String key) =>
      _session(key).entry?.operation;

  void validatePairingBinding(
    String key, {
    required Uint8List admissionId,
    required SecureCommunicationDurableJobRole role,
  }) {
    final binding = _session(key).binding;
    if (binding.role != role ||
        base64Url.encode(binding.admission.facts.admissionId) !=
            base64Url.encode(admissionId)) {
      throw StateError('Pairing setup does not match the attached session.');
    }
  }

  /// Restores only an existing installation identity. Missing records never
  /// cause identity creation, new pairing, or a replacement conversation.
  /// [existingIdentity] stays caller-owned, including when catalog recovery fails.
  Future<void> restore({
    required String identityDirectory,
    required int currentSlot,
    SecureCommunicationDurableIdentityHandle? existingIdentity,
  }) async {
    if (_disposed || _busy) {
      throw StateError('Workflow is closed or busy.');
    }
    if (_sessions.isNotEmpty || restoredIdentity != null) {
      throw StateError('Close the current workflow before restoring another.');
    }
    final identity =
        existingIdentity ??
        identities.recover(directoryPath: identityDirectory);
    _busy = true;
    final admissions = <SecureCommunicationDurableAdmissionHandle>[];
    final restored = <String, _WorkflowSession>{};
    try {
      await sessions.runner.revalidate?.call();
      _requireAvailable();
      final entries = await catalog.readWorkflows(identity: identity);
      _requireAvailable();
      for (final entry in entries) {
        final admission = pairing.recoverAdmission(
          identity: identity,
          admissionId: entry.admissionId,
          currentSlot: currentSlot,
        );
        admissions.add(admission);
        final binding = SecureCommunicationDurableSessionBinding(
          localIdentity: identity,
          admission: admission,
          databasePath: entry.databasePath,
          conversationGeneration: entry.conversationGeneration,
          role: entry.role,
        );
        _validateBinding(binding, entry);
        if (restored.containsKey(entry.key)) {
          throw StateError('Duplicate workflow entry.');
        }
        restored[entry.key] = _WorkflowSession(binding, entry);
      }
      _requireAvailable();
      if (existingIdentity == null) {
        _ownedIdentity = identity;
      } else {
        _borrowedIdentity = identity;
      }
      _ownedAdmissions.addAll(admissions);
      _sessions.addAll(restored);
    } on Object {
      for (final admission in admissions) {
        admission.dispose();
      }
      if (existingIdentity == null) identity.dispose();
      rethrow;
    } finally {
      _busy = false;
    }
  }

  /// Attaches an already durably admitted pair. The supplied handles remain
  /// caller-owned; only handles opened by [restore] are closed by [dispose].
  Future<String> attach(
    SecureCommunicationDurableSessionBinding binding,
  ) async {
    _requireIdle();
    final key = base64Url.encode(binding.conversationGeneration);
    if (_sessions.containsKey(key)) {
      throw StateError('Session is already attached.');
    }
    _busy = true;
    try {
      final entries = await catalog.readWorkflows(
        identity: binding.localIdentity,
      );
      _requireAvailable();
      SecureCommunicationDurableWorkflowEntry? entry;
      for (final value in entries) {
        if (value.key == key) {
          entry = value;
        }
      }
      if (entry != null) {
        _validateBinding(binding, entry);
      }
      final ownedBinding = SecureCommunicationDurableSessionBinding(
        localIdentity: binding.localIdentity,
        admission: binding.admission,
        databasePath: binding.databasePath,
        conversationGeneration: binding.conversationGeneration,
        role: binding.role,
      );
      _sessions[key] = _WorkflowSession(ownedBinding, entry);
      return key;
    } finally {
      _busy = false;
    }
  }

  Future<SecureCommunicationDurableJobResult> execute({
    required String sessionKey,
    required SecureCommunicationDurableJobOperation operation,
    required int currentSlot,
    int updateSlot = 0,
    int initialEpoch = 0,
    Uint8List? wire,
    NativePlaintextSourceHandle? plaintext,
    SecureCommunicationInboxCommand? inboxCommand,
    void Function()? beforeDispatch,
  }) async {
    _requireIdle();
    final state = _session(sessionKey);
    if (inboxCommand != null) {
      _validateInboxBinding(state, inboxCommand);
      if (wire == null ||
          inboxCommand.operation != operation.nativeId ||
          base64Url.encode(inboxCommand.wireDigest) !=
              base64Url.encode(sha256.convert(wire).bytes)) {
        throw StateError('Inbox command input changed.');
      }
    }
    if (state.needsRecovery || !operation.journalsResult) {
      throw StateError(
        'Recover the pending command before starting a mutation.',
      );
    }
    final id = inboxCommand?.id ?? _nextCommandId(state);
    final request = state.binding.request(
      operation: operation,
      currentSlot: currentSlot,
      updateSlot: updateSlot,
      initialEpoch: initialEpoch,
      input: wire,
      plaintext: plaintext,
      commandId: id,
    );
    final previous = state.entry;
    beforeDispatch?.call();
    state.entry = SecureCommunicationDurableWorkflowEntry(
      conversationGeneration: state.binding.conversationGeneration,
      admissionId: state.binding.admission.facts.admissionId,
      commandId: id,
      operation: operation,
      role: state.binding.role,
      databasePath: state.binding.databasePath,
      completed: false,
      aborted: false,
    );
    state.needsRecovery = true;
    return _run(
      state,
      () => _dispatchJob(state.binding, request),
      previous: previous,
      reconcileNotCommitted: true,
    );
  }

  Future<SecureCommunicationDurableJobResult> recoverCommand({
    required String sessionKey,
    required int currentSlot,
  }) async {
    _requireIdle();
    final state = _session(sessionKey);
    await _refresh(state);
    final entry = state.entry;
    if (entry == null || entry.aborted) {
      throw StateError('No committed command is available to recover.');
    }
    state.needsRecovery = true;
    return _run(
      state,
      () => sessions.recoverCommand(
        binding: state.binding,
        currentSlot: currentSlot,
        commandId: entry.commandId,
        originalOperation: entry.operation,
      ),
    );
  }

  Future<SecureCommunicationDurableJobResult> exportSnapshot({
    required String sessionKey,
    required int currentSlot,
  }) => _read(
    () => sessions.exportSnapshot(
      binding: _session(sessionKey).binding,
      currentSlot: currentSlot,
    ),
  );

  Future<SecureCommunicationDurableJobResult> restoreSnapshot({
    required String sessionKey,
    required int currentSlot,
    required Uint8List recoveryToken,
  }) => _read(
    () => sessions.restoreSnapshot(
      binding: _session(sessionKey).binding,
      currentSlot: currentSlot,
      recoveryToken: recoveryToken,
    ),
  );

  Future<SecureCommunicationDurableJobResult> _read(
    Future<SecureCommunicationDurableJobResult> Function() operation,
  ) async {
    _requireIdle();
    _busy = true;
    SecureCommunicationDurableJobResult? result;
    try {
      result = await operation();
      _requireAvailable();
      return result;
    } on Object {
      result?.dispose();
      rethrow;
    } finally {
      _busy = false;
    }
  }

  Future<SecureCommunicationDurableJobResult> _run(
    _WorkflowSession state,
    Future<SecureCommunicationDurableJobResult> Function() operation, {
    SecureCommunicationDurableWorkflowEntry? previous,
    bool reconcileNotCommitted = false,
  }) async {
    _busy = true;
    SecureCommunicationDurableJobResult? result;
    try {
      result = await operation();
      _requireAvailable();
      await _refresh(state);
      if (state.entry?.completed != true) {
        throw StateError('Command completion requires recovery.');
      }
      state.needsRecovery = true;
      return result;
    } on Object catch (error) {
      result?.dispose();
      // Refresh may itself fail after an uncertain anchor write. Preserve the
      // original exception and the recovery barrier in that case.
      if (!_disposed) {
        try {
          if (reconcileNotCommitted &&
              error is SecureCommunicationDurableJobFailure &&
              !error.requiresRecovery) {
            await _reconcileNotCommitted(state, previous);
          } else {
            await _refresh(state);
          }
        } on Object {
          state.needsRecovery = true;
        }
      }
      rethrow;
    } finally {
      _busy = false;
    }
  }

  Future<void> _reconcileNotCommitted(
    _WorkflowSession state,
    SecureCommunicationDurableWorkflowEntry? previous,
  ) async {
    final entries = await catalog.readWorkflows(
      identity: state.binding.localIdentity,
    );
    _requireAvailable();
    final key = base64Url.encode(state.binding.conversationGeneration);
    final matching = entries.where((entry) => entry.key == key).toList();
    if (matching.isEmpty && previous == null) {
      state.entry = null;
      state.needsRecovery = false;
      return;
    }
    if (matching.length == 1 &&
        previous != null &&
        base64Url.encode(matching.single.commandId) ==
            base64Url.encode(previous.commandId) &&
        matching.single.operation == previous.operation) {
      _validateBinding(state.binding, matching.single);
      state.entry = matching.single;
      state.needsRecovery =
          !matching.single.completed && !matching.single.aborted;
      return;
    }
    await _refresh(state);
  }

  Future<void> _refresh(_WorkflowSession state) async {
    final expected = state.entry;
    final entries = await catalog.readWorkflows(
      identity: state.binding.localIdentity,
    );
    _requireAvailable();
    for (final entry in entries) {
      if (entry.key != base64Url.encode(state.binding.conversationGeneration)) {
        continue;
      }
      _validateBinding(state.binding, entry);
      if (expected != null &&
          (base64Url.encode(entry.commandId) !=
                  base64Url.encode(expected.commandId) ||
              entry.operation != expected.operation)) {
        throw StateError(
          'The native workflow changed; reopen it before continuing.',
        );
      }
      state.entry = entry;
      if (entry.aborted) {
        state.needsRecovery = false;
      }
      return;
    }
  }

  static void _validateBinding(
    SecureCommunicationDurableSessionBinding binding,
    SecureCommunicationDurableWorkflowEntry entry,
  ) {
    if (binding.databasePath != entry.databasePath ||
        binding.role != entry.role ||
        base64Url.encode(binding.admission.facts.admissionId) !=
            base64Url.encode(entry.admissionId)) {
      throw StateError(
        'Recovered workflow does not match its trusted admission.',
      );
    }
  }

  _WorkflowSession _session(String key) =>
      _sessions[key] ?? (throw StateError('Unknown session.'));
  void _requireAvailable() {
    if (_disposed || !runtimeAdmitted() || !catalog.durableWorkflowSupported) {
      throw StateError('Durable communication is unavailable.');
    }
  }

  void _requireIdle() {
    _requireAvailable();
    if (_busy) {
      throw StateError('A durable operation is already running.');
    }
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    for (final admission in _ownedAdmissions) {
      admission.dispose();
    }
    _ownedAdmissions.clear();
    _ownedIdentity?.dispose();
    _ownedIdentity = null;
    _borrowedIdentity = null;
    _sessions.clear();
  }
}

/// Maps a validated request to its typed session use case. Kept outside the
/// controller body so the state owner stays within the architecture limit.
extension SecureCommunicationWorkflowDispatch
    on SecureCommunicationDurableWorkflowController {
  Future<SecureCommunicationDurableJobResult> _dispatchJob(
    SecureCommunicationDurableSessionBinding binding,
    SecureCommunicationDurableJobRequest request,
  ) {
    final id = request.commandId;
    final slot = request.currentSlot;
    return switch (request.operation) {
      SecureCommunicationDurableJobOperation.initiatorBootstrap =>
        sessions.prepareInitiatorBootstrap(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          initialEpoch: request.initialEpoch,
        ),
      SecureCommunicationDurableJobOperation.recipientJoin =>
        sessions.joinRecipientBootstrap(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          updateSlot: request.updateSlot,
          bootstrap: request.input!,
        ),
      SecureCommunicationDurableJobOperation.initiatorBootstrapAck =>
        sessions.acceptInitiatorBootstrapAck(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          bootstrapAck: request.input!,
        ),
      SecureCommunicationDurableJobOperation.applicationSend =>
        sessions.sendApplication(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          plaintext: request.plaintext!,
        ),
      SecureCommunicationDurableJobOperation.applicationReceive =>
        sessions.receiveApplication(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          wire: request.input!,
        ),
      SecureCommunicationDurableJobOperation.commitPrepare =>
        sessions.prepareCommit(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          updateSlot: request.updateSlot,
        ),
      SecureCommunicationDurableJobOperation.updateRequestSend =>
        sessions.sendUpdateRequest(
          binding: binding,
          currentSlot: slot,
          commandId: id,
        ),
      SecureCommunicationDurableJobOperation.updateRequestReceive =>
        sessions.receiveUpdateRequest(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          updateSlot: request.updateSlot,
          wire: request.input!,
        ),
      SecureCommunicationDurableJobOperation.commitReceive =>
        sessions.receiveCommit(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          updateSlot: request.updateSlot,
          commit: request.input!,
        ),
      SecureCommunicationDurableJobOperation.commitAck =>
        sessions.acceptCommitAck(
          binding: binding,
          currentSlot: slot,
          commandId: id,
          commitAck: request.input!,
        ),
      _ => throw ArgumentError.value(request.operation, 'operation'),
    };
  }
}

/// Outbox inspection shares the controller's admission and single-job guard.
extension SecureCommunicationWorkflowOutbox
    on SecureCommunicationDurableWorkflowController {
  Future<SecureCommunicationOutboxPage> listOutbox({
    required String sessionKey,
    required int currentSlot,
    int before = 0,
  }) async {
    final result = await _read(
      () => sessions.listOutbox(
        binding: _session(sessionKey).binding,
        currentSlot: currentSlot,
        before: before,
      ),
    );
    try {
      return SecureCommunicationOutboxPage.decode(
        result.output,
        before: before,
      );
    } finally {
      result.dispose();
    }
  }

  Future<SecureCommunicationDurableJobResult> readOutbox({
    required String sessionKey,
    required int currentSlot,
    required int sequence,
  }) => _read(
    () => sessions.readOutbox(
      binding: _session(sessionKey).binding,
      currentSlot: currentSlot,
      sequence: sequence,
    ),
  );
}

extension SecureCommunicationWorkflowInbox
    on SecureCommunicationDurableWorkflowController {
  SecureCommunicationInboxCommand prepareInboxCommand({
    required String sessionKey,
    required SecureCommunicationArtifact artifact,
  }) {
    _requireIdle();
    final state = _session(sessionKey);
    if (state.needsRecovery) {
      throw StateError('Recover the pending command first.');
    }
    final binding = state.binding;
    final identity = binding.localIdentity;
    if (identity is! SecureCommunicationDurableIdentityHandle) {
      throw StateError('Durable identity required.');
    }
    final operation = SecureCommunicationInboxCommand.operations[artifact.kind];
    if (operation == null) throw ArgumentError('Not a session receive.');
    final command = SecureCommunicationInboxCommand(
      id: _nextCommandId(state),
      admissionId: binding.admission.facts.admissionId,
      identityHash: identity.facts.certificateHash,
      generation: binding.conversationGeneration,
      wireDigest: Uint8List.fromList(sha256.convert(artifact.bytes).bytes),
      role: binding.role.nativeId,
      operation: operation,
    );
    if (!command.matches(artifact)) throw StateError('Inbox session mismatch.');
    return command;
  }

  Future<SecureCommunicationDurableJobResult> recoverInboxCommand({
    required String sessionKey,
    required int currentSlot,
    required SecureCommunicationArtifact artifact,
    required SecureCommunicationInboxCommand command,
  }) => _read(() async {
    final state = _session(sessionKey);
    _validateInboxBinding(state, command);
    if (!command.matches(artifact)) throw StateError('Inbox input changed.');
    final result = await sessions.recoverCommand(
      binding: state.binding,
      currentSlot: currentSlot,
      commandId: command.id,
      originalOperation: SecureCommunicationDurableJobOperation.fromNative(
        command.operation,
      ),
      inboxWireDigest: command.wireDigest,
    );
    try {
      _requireAvailable();
      await _refresh(state);
      final entry = state.entry;
      if (entry != null &&
          base64Url.encode(entry.commandId) == base64Url.encode(command.id)) {
        if (!entry.completed) {
          throw StateError('Inbox completion requires recovery.');
        }
        state.needsRecovery = true;
      }
      return result;
    } on Object {
      result.dispose();
      rethrow;
    }
  });

  void _validateInboxBinding(
    _WorkflowSession state,
    SecureCommunicationInboxCommand command,
  ) {
    final binding = state.binding;
    final identity = binding.localIdentity;
    if (identity is! SecureCommunicationDurableIdentityHandle ||
        command.role != binding.role.nativeId ||
        base64Url.encode(command.generation) !=
            base64Url.encode(binding.conversationGeneration) ||
        base64Url.encode(command.admissionId) !=
            base64Url.encode(binding.admission.facts.admissionId) ||
        base64Url.encode(command.identityHash) !=
            base64Url.encode(identity.facts.certificateHash)) {
      throw StateError('Inbox admission or local identity changed.');
    }
  }
}

final class _WorkflowSession {
  _WorkflowSession(this.binding, this.entry)
    : needsRecovery = entry != null && !entry.aborted;
  final SecureCommunicationDurableSessionBinding binding;
  SecureCommunicationDurableWorkflowEntry? entry;
  bool needsRecovery;
}
