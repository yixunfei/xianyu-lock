import 'package:path/path.dart' as path;

import 'veracrypt_creation_plan.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageStreamingCreation<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  Future<void> veraCryptCreateStreaming(VeraCryptUiCreatePlan plan) async {
    final operationEpoch = veraCryptBeginSensitiveOperation();
    final admissionCancellation = veraCryptRegisterKdfOperation();
    final staging = VeraCryptCreationStaging();
    Future<bool>? pendingProviderExport;
    var destinationPath = plan.destination.localPath;
    setState(() {
      veraCryptCreateBusy = true;
      veraCryptCreateProgress = const ToolboxVeraCryptCreateProgress(
        stage: ToolboxVeraCryptCreateStage.validating,
        processedBytes: 0,
        totalBytes: 0,
        fraction: 0,
      );
      veraCryptCreateStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.creating',
      );
    });
    try {
      if (destinationPath == null) {
        final cache = await getTemporaryDirectory();
        final stagingRoot = await Directory(
          '${cache.path}${Platform.pathSeparator}veracrypt_create',
        ).create(recursive: true);
        final stagingDirectory = await staging.createIn(stagingRoot);
        destinationPath =
            '${stagingDirectory.path}${Platform.pathSeparator}${plan.suggestedName}';
      }
      final created = await scheduleVeraCryptSecurityWork(
        controller: veraCryptAdmissionController,
        spec: buildVeraCryptCreateWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId('stream-create'),
          sourceLength: _veraCryptTotalSourceBytes(plan),
          pim: plan.pim,
          kdf: plan.kdf,
        ),
        cancellationToken: admissionCancellation.admission,
        body: () async {
          final operation = await const VeraCryptCreateWorker().start(
            request: _veraCryptBuildStreamingRequest(plan, destinationPath!),
            onProgress: (progress) {
              if (veraCryptIsOperationCurrent(operationEpoch)) {
                setState(() {
                  veraCryptCreateProgress = progress;
                  veraCryptCreateStatus = _veraCryptStreamingProgressText(
                    progress,
                  );
                });
              }
            },
          );
          veraCryptActiveCreateOperation = operation;
          return operation.result;
        },
        disposeCancelledResult: _veraCryptDeleteCancelledOutput,
      );
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      final displayedName = plan.destination.usesDeferredProvider
          ? await _veraCryptExportStreamingContainer(
              plan,
              created,
              onStarted: (future) => pendingProviderExport = future,
            )
          : plan.suggestedName;
      if (displayedName == null ||
          !veraCryptIsOperationCurrent(operationEpoch)) {
        setState(() => veraCryptCreateBusy = false);
        return;
      }
      _veraCryptAdoptStreamingCreated(created, displayedName);
    } on Object catch (error) {
      if (veraCryptIsOperationCurrent(operationEpoch)) {
        veraCryptShowCreateFailure(error, clearBusy: true);
      }
    } finally {
      veraCryptActiveCreateOperation = null;
      veraCryptFinishKdfOperation(admissionCancellation);
      final providerExport = pendingProviderExport;
      if (providerExport != null) {
        unawaited(
          providerExport.then<void>(
            (_) => staging.clear(),
            onError: (Object _, StackTrace _) => staging.clear(),
          ),
        );
      } else {
        await staging.clear();
      }
    }
  }

  int _veraCryptTotalSourceBytes(VeraCryptUiCreatePlan plan) {
    var total = 0;
    final sources = <VeraCryptCreateSource>[
      ...plan.sources,
      ...?plan.hiddenVolume?.sources,
    ];
    for (final source in sources) {
      if (source.size < 0 ||
          source.size > ToolboxVeraCryptService.maxFat32ReadBytes - total) {
        throw ArgumentError.value(source.size, 'source.size');
      }
      total += source.size;
    }
    return total;
  }

  Future<void> _veraCryptDeleteCancelledOutput(
    ToolboxVeraCryptCreateFileResult result,
  ) async {
    final type = await FileSystemEntity.type(result.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await File(result.path).delete();
    }
  }

  ToolboxVeraCryptCreateFileRequest _veraCryptBuildStreamingRequest(
    VeraCryptUiCreatePlan plan,
    String destinationPath,
  ) {
    return ToolboxVeraCryptCreateFileRequest(
      destinationPath: destinationPath,
      totalSize: plan.totalSize,
      credential: plan.credential,
      pim: plan.pim,
      keyFile: plan.keyFile,
      files: <ToolboxVeraCryptCreateFileSource>[
        for (final source in plan.sources)
          ToolboxVeraCryptCreateFileSource(
            path: source.path,
            name: source.name,
            size: source.size,
            expectedSha256: source.expectedSha256,
          ),
      ],
      kdf: plan.kdf,
      cipherChain: plan.cipherChain,
      format: plan.format,
      hiddenVolume: _veraCryptBuildHiddenRequest(plan.hiddenVolume),
    );
  }

  ToolboxVeraCryptHiddenVolumeCreateRequest? _veraCryptBuildHiddenRequest(
    VeraCryptUiHiddenCreatePlan? plan,
  ) {
    if (plan == null) {
      return null;
    }
    return ToolboxVeraCryptHiddenVolumeCreateRequest(
      size: plan.size,
      credential: plan.credential,
      pim: plan.pim,
      keyFile: plan.keyFile,
      files: <ToolboxVeraCryptCreateFileSource>[
        for (final source in plan.sources)
          ToolboxVeraCryptCreateFileSource(
            path: source.path,
            name: source.name,
            size: source.size,
            expectedSha256: source.expectedSha256,
          ),
      ],
      kdf: plan.kdf,
      cipherChain: plan.cipherChain,
    );
  }

  Future<String?> _veraCryptExportStreamingContainer(
    VeraCryptUiCreatePlan plan,
    ToolboxVeraCryptCreateFileResult created, {
    required void Function(Future<bool> future) onStarted,
  }) async {
    final ToolboxPickerInteraction interaction;
    try {
      interaction = veraCryptSavePickerCoordinator.begin(
        purpose: 'veracrypt-streaming-container-export',
      );
    } on StateError {
      return null;
    }
    final exportFuture = VeraCryptContainerExportPlatform().exportContainer(
      sourcePath: created.path,
      fileName: plan.suggestedName,
    );
    onStarted(exportFuture);
    final bool exported;
    try {
      exported = await exportFuture.timeout(widget.savePickerTimeoutForTesting);
    } on TimeoutException {
      veraCryptSavePickerCoordinator.cancel(
        interaction,
        reason: ToolboxPickerCancellationReason.pickerTimedOut,
      );
      veraCryptRecordSaveIndeterminate();
      return null;
    } on Object {
      veraCryptSavePickerCoordinator.cancel(interaction);
      rethrow;
    }
    if (!veraCryptSavePickerCoordinator.markPickerReturned(interaction) ||
        !await veraCryptSavePickerCoordinator.waitUntilAdoptable(
          interaction,
          timeout: widget.saveAdoptionTimeoutForTesting,
        ) ||
        !veraCryptSavePickerCoordinator.beginProviderMaterialization(
          interaction,
        ) ||
        !veraCryptSavePickerCoordinator.complete(interaction)) {
      return null;
    }
    return exported ? plan.suggestedName : null;
  }

  String _veraCryptStreamingProgressText(
    ToolboxVeraCryptCreateProgress progress,
  ) {
    return '${(progress.fraction * 100).toStringAsFixed(1)}% · '
        '${progress.stage.name}';
  }

  void _veraCryptAdoptStreamingCreated(
    ToolboxVeraCryptCreateFileResult created,
    String displayedName,
  ) {
    setState(() {
      _veraCryptClearCreateInputsAfterSuccess();
      veraCryptCreateProgress = null;
      veraCryptCreateBusy = false;
      veraCryptCreateStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.success',
        params: <String, Object?>{
          'path': displayedName,
          'size': veraCryptFormatBytes(created.containerSize),
        },
      );
    });
  }

  void _veraCryptClearCreateInputsAfterSuccess() {
    veraCryptSuppressUnlockMaterialListener = true;
    veraCryptHiddenCreatePimController.clear();
    veraCryptPimController.clear();
    veraCryptSuppressUnlockMaterialListener = false;
    veraCryptDisposeKeyFileInspection();
    veraCryptDisposeHiddenCreateKeyFileInspection();
    veraCryptUnlockResult = null;
    veraCryptDataProbeResult = null;
    veraCryptResetFilesystemState();
    veraCryptDisposeCreateSources();
    veraCryptDisposeHiddenCreateSources();
    veraCryptCreateHiddenVolume = false;
    veraCryptClearCreateDestination();
    veraCryptOperationEpoch += 1;
  }

  @override
  void veraCryptCancelCreateWork() {
    final operation = veraCryptActiveCreateOperation;
    if (!veraCryptCreateBusy) {
      return;
    }
    veraCryptCancelActiveKdfOperation();
    operation?.cancel();
    setState(() {
      veraCryptCreateStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.cancelling',
      );
    });
  }

  void veraCryptShowCreateFailure(Object error, {bool clearBusy = false}) {
    setState(() {
      if (clearBusy) {
        veraCryptCreateBusy = false;
      }
      veraCryptCreateStatus = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.failed',
        params: <String, Object?>{
          'error': veraCryptFriendlyVeraCryptError(error),
        },
      );
    });
  }
}

/// A failed createTemp never transfers ownership of the shared root.
final class VeraCryptCreationStaging {
  Directory? _session;

  Future<Directory> createIn(Directory root) async {
    final child = await root.createTemp('session_');
    if (!path.equals(child.parent.path, root.path) ||
        !path.basename(child.path).startsWith('session_')) {
      throw const FileSystemException('Invalid container staging directory.');
    }
    _session = child;
    return child;
  }

  Future<void> clear() async {
    final child = _session;
    _session = null;
    if (child == null) return;
    try {
      if (await child.exists()) await child.delete(recursive: true);
    } on FileSystemException {
      // Encrypted staging may still be held by a provider.
    }
  }
}
