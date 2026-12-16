import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;

import '../access/veracrypt_container_access.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import 'veracrypt_mutation_journal_models.dart';
import 'veracrypt_mutation_journal_store.dart';
import 'veracrypt_management_diagnostics.dart';
import 'veracrypt_management_models.dart';
import 'veracrypt_management_transaction.dart';

final class ToolboxVeraCryptManagementService {
  ToolboxVeraCryptManagementService({
    required this._leaseOpener,
    required this._sessionOpener,
    ToolboxVeraCryptMutationJournalStore? journalStore,
  }) : _journalStore = journalStore ?? ToolboxVeraCryptMutationJournalStore();

  static const int identityHeaderBytes = 64 * 1024;
  static final ToolboxVeraCryptManagementTrace _fallbackTrace =
      ToolboxVeraCryptManagementDiagnostics.disabled().start(
        'management-service',
      );

  final ToolboxVeraCryptManagementLeaseOpener _leaseOpener;
  final ToolboxVeraCryptManagementSessionOpener _sessionOpener;
  final ToolboxVeraCryptMutationJournalStore _journalStore;

  /// Captures the journal identity from one stable native container lease.
  Future<ToolboxVeraCryptContainerIdentity> captureIdentity(
    String containerPath, {
    ToolboxVeraCryptManagementTrace? trace,
  }) async {
    VeraCryptContainerAccessLease? lease;
    ToolboxVeraCryptContainerIdentity? identity;
    Object? operationError;
    StackTrace? operationStack;
    try {
      trace?.event(phase: 'container_lease', status: 'opening');
      lease = await _leaseOpener(containerPath);
      trace?.event(phase: 'container_lease', status: 'opened');
      trace?.event(phase: 'container_identity', status: 'capturing');
      identity = await captureIdentityFromLease(lease);
      trace?.event(
        phase: 'container_identity',
        status: 'captured',
        data: <String, Object?>{'containerBytes': identity.originalLength},
      );
    } on Object catch (error, stackTrace) {
      trace?.error('container_identity', error);
      operationError = error;
      operationStack = stackTrace;
    }
    final closeFailure = await _closeResources(null, lease, trace: trace);
    if (operationError != null) {
      Error.throwWithStackTrace(operationError, operationStack!);
    }
    if (closeFailure != null) {
      Error.throwWithStackTrace(closeFailure.$1, closeFailure.$2);
    }
    return identity!;
  }

  Future<T> run<T>({
    required ToolboxVeraCryptManagementRequest request,
    ToolboxVeraCryptManagementTrace? trace,
    required Future<T> Function(
      ToolboxVeraCryptManagementTransaction transaction,
    )
    operation,
  }) async {
    trace ??= _fallbackTrace;
    VeraCryptContainerAccessLease? lease;
    ToolboxVeraCryptUnlockedSession? session;
    late T result;
    Object? operationError;
    StackTrace? operationStack;
    try {
      trace.event(phase: 'management_service', status: 'started');
      request.cancellationToken?.throwIfCancelled();
      trace.event(phase: 'container_lease', status: 'opening');
      lease = await _leaseOpener(request.containerPath);
      trace.event(phase: 'container_lease', status: 'opened');
      trace.event(phase: 'container_identity', status: 'capturing');
      final identity = await captureIdentityFromLease(lease);
      trace.event(
        phase: 'container_identity',
        status: 'captured',
        data: <String, Object?>{'containerBytes': identity.originalLength},
      );
      trace.event(phase: 'mutation_journal_scan', status: 'started');
      final pending = await _journalStore.findByIdentity(identity);
      trace.event(
        phase: 'mutation_journal_scan',
        status: pending.isEmpty ? 'completed' : 'blocked',
        data: <String, Object?>{'pendingCount': pending.length},
      );
      if (pending.isNotEmpty) {
        throw ToolboxVeraCryptPendingMutationException(pending.length);
      }
      trace.event(
        phase: 'writable_session',
        status: 'opening',
        data: <String, Object?>{'volumeTarget': request.volumeTarget},
      );
      final opened = await _sessionOpener(
        ToolboxVeraCryptManagementOpenRequest(
          lease: lease,
          credential: request.credential,
          pim: request.pim,
          keyFile: request.keyFile,
          volumeTarget: request.volumeTarget,
          cancellationToken: request.cancellationToken,
        ),
      );
      session = opened.session;
      if (!opened.success || session == null) {
        throw ToolboxVeraCryptManagementOpenException(opened.status);
      }
      trace.event(phase: 'writable_session', status: 'opened');
      trace.event(phase: 'fat32_volume', status: 'opening');
      final volume = await session.openFat32Volume(
        cancellationToken: request.cancellationToken,
      );
      trace.event(phase: 'fat32_volume', status: 'opened');
      trace.event(phase: 'management_transaction', status: 'started');
      result = await operation(
        ToolboxVeraCryptManagementTransaction(
          volume: volume,
          lease: lease,
          identity: identity,
          journalStore: _journalStore,
          cancellationToken: request.cancellationToken,
          trace: trace,
        ),
      );
      trace.event(phase: 'management_transaction', status: 'completed');
      trace.event(phase: 'container_identity_verify', status: 'started');
      await lease.verifyIdentity();
      trace.event(phase: 'container_identity_verify', status: 'completed');
    } on Object catch (error, stackTrace) {
      trace.error('management_service', error);
      operationError = error;
      operationStack = stackTrace;
    }
    final closeFailure = await _closeResources(session, lease, trace: trace);
    if (operationError != null) {
      Error.throwWithStackTrace(operationError, operationStack!);
    }
    if (closeFailure != null) {
      Error.throwWithStackTrace(closeFailure.$1, closeFailure.$2);
    }
    return result;
  }

  Future<ToolboxVeraCryptContainerIdentity> captureIdentityFromLease(
    VeraCryptContainerAccessLease lease,
  ) async {
    final before = await lease.captureState();
    final length = before.length;
    final header = await lease.readAt(
      0,
      length < identityHeaderBytes ? length : identityHeaderBytes,
    );
    try {
      final after = await lease.captureState();
      if (before.identity != after.identity ||
          before.length != after.length ||
          before.modifiedMicrosUtc != after.modifiedMicrosUtc) {
        throw StateError(
          'VeraCrypt container changed while its identity was captured.',
        );
      }
      return ToolboxVeraCryptContainerIdentity(
        volumeSerial: after.identity.volumeSerial,
        fileId: after.identity.fileIndex,
        originalLength: length,
        headerFingerprint: crypto.sha256.convert(header).toString(),
      );
    } finally {
      wipeSensitiveListBestEffort(header);
    }
  }

  Future<(Object, StackTrace)?> _closeResources(
    ToolboxVeraCryptUnlockedSession? session,
    VeraCryptContainerAccessLease? lease, {
    ToolboxVeraCryptManagementTrace? trace,
  }) async {
    Object? failure;
    StackTrace? failureStack;
    try {
      if (session != null) {
        trace?.event(phase: 'writable_session', status: 'closing');
      }
      await session?.close();
      if (session != null) {
        trace?.event(phase: 'writable_session', status: 'closed');
      }
    } on Object catch (error, stackTrace) {
      trace?.error('writable_session_close', error);
      failure = error;
      failureStack = stackTrace;
    }
    try {
      if (lease != null) {
        trace?.event(phase: 'container_lease', status: 'closing');
      }
      await lease?.close();
      if (lease != null) {
        trace?.event(phase: 'container_lease', status: 'closed');
      }
    } on Object catch (error, stackTrace) {
      trace?.error('container_lease_close', error);
      failure ??= error;
      failureStack ??= stackTrace;
    }
    return failure == null ? null : (failure, failureStack!);
  }
}
