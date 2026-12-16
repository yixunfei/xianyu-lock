import 'dart:io';

import 'veracrypt_management_diagnostics.dart';
import 'veracrypt_mutation_journal_models.dart';
import 'veracrypt_mutation_journal_store.dart';

export 'veracrypt_recovery_verification.dart';
import 'veracrypt_recovery_verification.dart';

enum ToolboxVeraCryptRecoveryDisposition {
  cleared,
  retainedVerificationNotCompleted,
  retainedDamagedJournal,
  retainedUnsafeJournal,
  retainedIoFailure,
  retainedRecordLimitExceeded,
  retainedIdentityMismatch,
  retainedNotFound,
  retainedInvalidOperationId,
  retainedStateConflict,
}

final class ToolboxVeraCryptPendingMutationQuery {
  ToolboxVeraCryptPendingMutationQuery({
    required this.identity,
    required List<ToolboxVeraCryptMutationJournalEntry> pending,
    required List<ToolboxVeraCryptMutationJournalIssue> journalIssues,
  }) : pending = List<ToolboxVeraCryptMutationJournalEntry>.unmodifiable(
         pending,
       ),
       journalIssues = List<ToolboxVeraCryptMutationJournalIssue>.unmodifiable(
         journalIssues,
       );

  final ToolboxVeraCryptContainerIdentity identity;
  final List<ToolboxVeraCryptMutationJournalEntry> pending;
  final List<ToolboxVeraCryptMutationJournalIssue> journalIssues;

  bool get hasUninspectableJournals => journalIssues.isNotEmpty;
}

final class ToolboxVeraCryptRecoveryItemResult {
  const ToolboxVeraCryptRecoveryItemResult({
    required this.operationId,
    required this.disposition,
  });

  final String operationId;
  final ToolboxVeraCryptRecoveryDisposition disposition;

  bool get wasCleared =>
      disposition == ToolboxVeraCryptRecoveryDisposition.cleared;
}

final class ToolboxVeraCryptRecoveryBatchResult {
  ToolboxVeraCryptRecoveryBatchResult({
    required List<ToolboxVeraCryptRecoveryItemResult> items,
    required List<ToolboxVeraCryptMutationJournalIssue> journalIssues,
  }) : items = List<ToolboxVeraCryptRecoveryItemResult>.unmodifiable(items),
       journalIssues = List<ToolboxVeraCryptMutationJournalIssue>.unmodifiable(
         journalIssues,
       );

  final List<ToolboxVeraCryptRecoveryItemResult> items;
  final List<ToolboxVeraCryptMutationJournalIssue> journalIssues;

  int get cleared => items.where((item) => item.wasCleared).length;
  int get retained => items.length - cleared;
}

/// Coordinates user-confirmed recovery without inspecting container contents.
///
/// The caller must perform the read-only external verification and then pass
/// a lease-bound [ToolboxVeraCryptReadOnlyVerification]. This coordinator never
/// infers verification from journal state and never clears damaged records.
final class ToolboxVeraCryptManagementRecovery {
  ToolboxVeraCryptManagementRecovery(this._journalStore);

  final ToolboxVeraCryptMutationJournalStore _journalStore;
  Future<void> _operationTail = Future<void>.value();

  Future<ToolboxVeraCryptPendingMutationQuery> listPending(
    ToolboxVeraCryptContainerIdentity identity, {
    ToolboxVeraCryptManagementTrace? trace,
  }) async {
    identity.validate();
    trace?.event(phase: 'recovery_queue', status: 'waiting');
    await _operationTail;
    trace?.event(phase: 'recovery_journal_inspection', status: 'started');
    final inspection = await _journalStore.inspect();
    trace?.event(
      phase: 'recovery_journal_inspection',
      status: 'completed',
      data: <String, Object?>{
        'recordCount': inspection.records.length,
        'issueCount': inspection.issues.length,
      },
    );
    return _queryForIdentity(identity, inspection);
  }

  Future<ToolboxVeraCryptRecoveryBatchResult> confirmVerifiedAndClear({
    required ToolboxVeraCryptContainerIdentity identity,
    required Iterable<String> operationIds,
    required ToolboxVeraCryptReadOnlyVerification verification,
    ToolboxVeraCryptManagementTrace? trace,
  }) {
    identity.validate();
    final requested = List<String>.unmodifiable(operationIds.toSet());
    final operation = _operationTail.then<ToolboxVeraCryptRecoveryBatchResult>(
      (_) => _confirmUnlocked(
        identity: identity,
        operationIds: requested,
        verification: verification,
        trace: trace,
      ),
    );
    _operationTail = operation.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    return operation;
  }

  Future<ToolboxVeraCryptRecoveryBatchResult> _confirmUnlocked({
    required ToolboxVeraCryptContainerIdentity identity,
    required List<String> operationIds,
    required ToolboxVeraCryptReadOnlyVerification verification,
    required ToolboxVeraCryptManagementTrace? trace,
  }) async {
    trace?.event(
      phase: 'recovery_batch',
      status: 'started',
      data: <String, Object?>{'requestedCount': operationIds.length},
    );
    final inspection = await _journalStore.inspect();
    final recordsById = <String, ToolboxVeraCryptMutationJournalEntry>{
      for (final record in inspection.records) record.operationId: record,
    };
    final issuesById = <String, ToolboxVeraCryptMutationJournalIssue>{
      for (final issue in inspection.issues)
        if (issue.operationId != null) issue.operationId!: issue,
    };
    final results = <ToolboxVeraCryptRecoveryItemResult>[];
    for (final operationId in operationIds) {
      results.add(
        await _recoverOne(
          identity: identity,
          operationId: operationId,
          verification: verification,
          record: recordsById[operationId],
          issue: issuesById[operationId],
          trace: trace,
          itemIndex: results.length,
        ),
      );
    }
    final batch = ToolboxVeraCryptRecoveryBatchResult(
      items: results,
      journalIssues: inspection.issues,
    );
    trace?.event(
      phase: 'recovery_batch',
      status: 'completed',
      data: <String, Object?>{
        'cleared': batch.cleared,
        'retained': batch.retained,
        'issueCount': inspection.issues.length,
      },
    );
    return batch;
  }

  Future<ToolboxVeraCryptRecoveryItemResult> _recoverOne({
    required ToolboxVeraCryptContainerIdentity identity,
    required String operationId,
    required ToolboxVeraCryptReadOnlyVerification verification,
    required ToolboxVeraCryptMutationJournalEntry? record,
    required ToolboxVeraCryptMutationJournalIssue? issue,
    required ToolboxVeraCryptManagementTrace? trace,
    required int itemIndex,
  }) async {
    trace?.event(
      phase: 'recovery_item',
      status: 'admitting',
      data: <String, Object?>{'itemIndex': itemIndex},
    );
    final admission = await _admit(
      identity: identity,
      operationId: operationId,
      verification: verification,
      record: record,
      issue: issue,
    );
    if (admission != null) {
      _reportRecoveryItem(trace, itemIndex, admission);
      return admission;
    }
    try {
      await _journalStore.completeVerifiedRecovery(
        record!,
        verificationStillValid: () => verification.accepts(record),
      );
      final result = ToolboxVeraCryptRecoveryItemResult(
        operationId: operationId,
        disposition: ToolboxVeraCryptRecoveryDisposition.cleared,
      );
      _reportRecoveryItem(trace, itemIndex, result);
      return result;
    } on FormatException {
      return _retainAndReport(
        trace,
        itemIndex,
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedDamagedJournal,
      );
    } on StateError {
      return _retainAndReport(
        trace,
        itemIndex,
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedStateConflict,
      );
    } on FileSystemException catch (error) {
      final unsafe = error.message.toLowerCase().contains('unsafe');
      return _retainAndReport(
        trace,
        itemIndex,
        operationId,
        unsafe
            ? ToolboxVeraCryptRecoveryDisposition.retainedUnsafeJournal
            : ToolboxVeraCryptRecoveryDisposition.retainedIoFailure,
      );
    } on Object {
      return _retainAndReport(
        trace,
        itemIndex,
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedIoFailure,
      );
    }
  }

  Future<ToolboxVeraCryptRecoveryItemResult?> _admit({
    required ToolboxVeraCryptContainerIdentity identity,
    required String operationId,
    required ToolboxVeraCryptReadOnlyVerification verification,
    required ToolboxVeraCryptMutationJournalEntry? record,
    required ToolboxVeraCryptMutationJournalIssue? issue,
  }) async {
    if (!ToolboxVeraCryptMutationJournalEntry.operationIdPattern.hasMatch(
      operationId,
    )) {
      return _retained(
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedInvalidOperationId,
      );
    }
    if (issue != null) {
      return _retained(operationId, _dispositionForIssue(issue.kind));
    }
    if (record == null) {
      return _retained(
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedNotFound,
      );
    }
    if (record.identity != identity) {
      return _retained(
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedIdentityMismatch,
      );
    }
    if (!await verification.accepts(record)) {
      return _retained(
        operationId,
        ToolboxVeraCryptRecoveryDisposition.retainedVerificationNotCompleted,
      );
    }
    return null;
  }
}

void _reportRecoveryItem(
  ToolboxVeraCryptManagementTrace? trace,
  int itemIndex,
  ToolboxVeraCryptRecoveryItemResult result,
) {
  trace?.event(
    phase: 'recovery_item',
    status: result.wasCleared ? 'cleared' : 'retained',
    level: result.wasCleared
        ? ToolboxVeraCryptDiagnosticLevel.debug
        : ToolboxVeraCryptDiagnosticLevel.warning,
    data: <String, Object?>{
      'itemIndex': itemIndex,
      'disposition': result.disposition,
    },
  );
}

ToolboxVeraCryptRecoveryItemResult _retainAndReport(
  ToolboxVeraCryptManagementTrace? trace,
  int itemIndex,
  String operationId,
  ToolboxVeraCryptRecoveryDisposition disposition,
) {
  final result = _retained(operationId, disposition);
  _reportRecoveryItem(trace, itemIndex, result);
  return result;
}

ToolboxVeraCryptPendingMutationQuery _queryForIdentity(
  ToolboxVeraCryptContainerIdentity identity,
  ToolboxVeraCryptMutationJournalInspection inspection,
) {
  return ToolboxVeraCryptPendingMutationQuery(
    identity: identity,
    pending: inspection.records
        .where((record) => record.identity == identity)
        .toList(growable: false),
    journalIssues: inspection.issues,
  );
}

ToolboxVeraCryptRecoveryItemResult _retained(
  String operationId,
  ToolboxVeraCryptRecoveryDisposition disposition,
) {
  return ToolboxVeraCryptRecoveryItemResult(
    operationId: operationId,
    disposition: disposition,
  );
}

ToolboxVeraCryptRecoveryDisposition _dispositionForIssue(
  ToolboxVeraCryptMutationJournalIssueKind kind,
) {
  return switch (kind) {
    ToolboxVeraCryptMutationJournalIssueKind.damaged =>
      ToolboxVeraCryptRecoveryDisposition.retainedDamagedJournal,
    ToolboxVeraCryptMutationJournalIssueKind.unsafe =>
      ToolboxVeraCryptRecoveryDisposition.retainedUnsafeJournal,
    ToolboxVeraCryptMutationJournalIssueKind.ioFailure =>
      ToolboxVeraCryptRecoveryDisposition.retainedIoFailure,
    ToolboxVeraCryptMutationJournalIssueKind.recordLimitExceeded =>
      ToolboxVeraCryptRecoveryDisposition.retainedRecordLimitExceeded,
  };
}
