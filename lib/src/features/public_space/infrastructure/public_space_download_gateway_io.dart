import 'dart:async';
import 'dart:io';

import '../application/public_space_connector_registry.dart';
import '../application/public_space_download_ports.dart';
import '../domain/public_space_download_models.dart';
import '../domain/public_space_error_details.dart';
import '../domain/public_space_models.dart';
import 'public_space_diagnostics.dart';
import 'public_space_download_http_io.dart';
import 'public_space_download_store_io.dart';

ToolboxPublicSpaceDownloadGateway createToolboxPublicSpaceDownloadGateway({
  bool requireConfirmedCleanup = false,
}) => ToolboxPublicSpaceIoDownloadGateway(
  requireConfirmedCleanup: requireConfirmedCleanup,
);

final class ToolboxPublicSpaceIoDownloadGateway
    implements ToolboxPublicSpaceDownloadGateway {
  ToolboxPublicSpaceIoDownloadGateway({
    ToolboxPublicSpaceDownloadStore? store,
    this.requireConfirmedCleanup = false,
  }) : _store = store ?? ToolboxPublicSpaceDownloadStore();

  final ToolboxPublicSpaceDownloadStore _store;
  final bool requireConfirmedCleanup;
  final Map<String, ToolboxPublicSpaceDownloadTempLease> _ownedDownloads =
      <String, ToolboxPublicSpaceDownloadTempLease>{};

  @override
  bool get isSupported => true;

  @override
  bool get requiresExplicitSavePath => _store.requiresExplicitSavePath;

  @override
  Future<ToolboxPublicSpaceDownloadResult> download({
    required ToolboxPublicSpaceResolvedDownload resolved,
    required String? expectedSha256,
    required ToolboxPublicShareCancellationToken cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  }) async {
    cancellationToken.throwIfCancelled();
    final target = resolved.target;
    final lease = await _createLease(target.suggestedFileName);
    ToolboxPublicShareDiagnostics.downloadStarted(
      target.connectorId,
      target.maxBytes,
    );
    try {
      final outcome = await ToolboxPublicSpaceHttpDownloader(
        resolved: resolved,
        expectedSha256: expectedSha256,
        cancellationToken: cancellationToken,
        onProgress: onProgress,
      ).downloadTo(lease.file);
      cancellationToken.throwIfCancelled();
      final result = ToolboxPublicSpaceDownloadResult(
        connectorId: target.connectorId,
        fileName: target.suggestedFileName,
        path: lease.file.absolute.path,
        sizeBytes: outcome.sizeBytes,
        sha256: outcome.sha256,
      );
      _ownedDownloads[result.path] = lease;
      ToolboxPublicShareDiagnostics.downloadSucceeded(
        target.connectorId,
        outcome.sizeBytes,
      );
      return result;
    } on Object catch (error, stackTrace) {
      await lease.cleanup(requireConfirmed: requireConfirmedCleanup);
      ToolboxPublicShareDiagnostics.downloadFailed(target.connectorId, error);
      _rethrowDownloadFailure(
        error,
        stackTrace,
        cancellationToken: cancellationToken,
      );
    }
  }

  @override
  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async {
    final lease = _ownedDownloads.remove(download.path);
    if (lease == null || lease.file.absolute.path != download.path) {
      throw const ToolboxPublicSpaceDownloadException(
        'The temporary download is not owned by this session.',
        kind: ToolboxPublicSpaceDownloadFailureKind.storage,
      );
    }
    try {
      return await _store.export(
        download: download,
        selectedPath: selectedPath,
        cancellationToken: cancellationToken,
      );
    } on Object catch (error, stackTrace) {
      _rethrowExportFailure(error, stackTrace);
    } finally {
      await lease.cleanup(requireConfirmed: requireConfirmedCleanup);
    }
  }

  @override
  Future<void> discard(ToolboxPublicSpaceDownloadResult download) async {
    final lease = _ownedDownloads.remove(download.path);
    if (lease != null && lease.file.absolute.path == download.path) {
      await lease.cleanup(requireConfirmed: requireConfirmedCleanup);
    }
  }

  Future<ToolboxPublicSpaceDownloadTempLease> _createLease(
    String fileName,
  ) async {
    try {
      return await _store.createTempLease(fileName);
    } on ToolboxPublicSpaceDownloadException {
      rethrow;
    } on Object catch (error, stackTrace) {
      Error.throwWithStackTrace(
        ToolboxPublicSpaceDownloadException(
          'A temporary download file could not be created.',
          kind: ToolboxPublicSpaceDownloadFailureKind.storage,
          technicalDetails: ToolboxPublicSpaceErrorDetails.describeUnexpected(
            error,
            stage: 'download_temp_file',
          ),
        ),
        stackTrace,
      );
    }
  }
}

Never _rethrowDownloadFailure(
  Object error,
  StackTrace stackTrace, {
  required ToolboxPublicShareCancellationToken cancellationToken,
}) {
  if (cancellationToken.isCancelled ||
      error is ToolboxPublicShareCancelledException) {
    Error.throwWithStackTrace(
      const ToolboxPublicShareCancelledException(),
      stackTrace,
    );
  }
  if (error is ToolboxPublicSpaceDownloadException) {
    Error.throwWithStackTrace(error, stackTrace);
  }
  final kind = error is FileSystemException
      ? ToolboxPublicSpaceDownloadFailureKind.storage
      : ToolboxPublicSpaceDownloadFailureKind.transport;
  Error.throwWithStackTrace(
    ToolboxPublicSpaceDownloadException(
      kind == ToolboxPublicSpaceDownloadFailureKind.storage
          ? 'The downloaded file could not be stored safely.'
          : 'The public-space download failed.',
      kind: kind,
      technicalDetails: ToolboxPublicSpaceErrorDetails.describeUnexpected(
        error,
        stage: kind == ToolboxPublicSpaceDownloadFailureKind.storage
            ? 'download_storage'
            : 'download_transport',
      ),
    ),
    stackTrace,
  );
}

Never _rethrowExportFailure(Object error, StackTrace stackTrace) {
  // A late cancellation alone says nothing about a failed publication.
  if (error is ToolboxPublicShareCancelledException) {
    Error.throwWithStackTrace(
      const ToolboxPublicShareCancelledException(),
      stackTrace,
    );
  }
  if (error is ToolboxPublicSpaceDownloadException) {
    Error.throwWithStackTrace(error, stackTrace);
  }
  Error.throwWithStackTrace(
    ToolboxPublicSpaceDownloadException(
      'The downloaded file could not be saved safely.',
      kind: ToolboxPublicSpaceDownloadFailureKind.storage,
      technicalDetails: ToolboxPublicSpaceErrorDetails.describeUnexpected(
        error,
        stage: 'download_export',
      ),
    ),
    stackTrace,
  );
}
