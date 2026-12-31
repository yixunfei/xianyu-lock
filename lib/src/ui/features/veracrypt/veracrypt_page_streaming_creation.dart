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
    VoidCallback? cancelProvider;
    var destinationPath = plan.destination.localPath;
    _beginStreamingProgress();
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
      if (!veraCryptIsOperationCurrent(operationEpoch)) return;
      final created = await _generateStreamingContainer(
        plan,
        destinationPath,
        operationEpoch,
        admissionCancellation,
      );
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      if (plan.destination.usesDeferredProvider) {
        cancelProvider = () => unawaited(
          VeraCryptContainerExportPlatform().cancelExport(created.path),
        );
        setState(() {
          veraCryptCancelProviderExport = cancelProvider;
          veraCryptCreateProgress = null;
          veraCryptCreateStatus = cryptoToolText(
            context,
            'cipher_vault.ui.saving.2c9b4d88c6ff',
          );
        });
      }
      final displayedName = plan.destination.usesDeferredProvider
          ? await _veraCryptExportStreamingContainer(
              plan,
              created,
              operationEpoch: operationEpoch,
              onStarted: (future) => pendingProviderExport = future,
            )
          : plan.suggestedName;
      if (!veraCryptIsOperationCurrent(operationEpoch)) return;
      if (displayedName == null) {
        setState(() {
          veraCryptCreateBusy = false;
          veraCryptCreateProgress = null;
          if (veraCryptCreateStatus != null &&
              !veraCryptPendingSaveIndeterminate) {
            veraCryptCreateStatus = cryptoToolText(
              context,
              'toolbox.crypto.outputs.cancelled',
            );
          }
        });
        return;
      }
      _veraCryptAdoptStreamingCreated(created, displayedName);
    } on Object catch (error) {
      if (veraCryptIsOperationCurrent(operationEpoch)) {
        veraCryptShowCreateFailure(error, clearBusy: true);
      }
    } finally {
      if (identical(veraCryptCancelProviderExport, cancelProvider)) {
        veraCryptCancelProviderExport = null;
      }
      veraCryptFinishKdfOperation(admissionCancellation);
      final providerExport = pendingProviderExport;
      // Android can unlink its private staging name while a cancelled
      // provider is draining. An already-open descriptor stays valid until
      // the worker closes it. Other platforms may require the path longer.
      if (providerExport != null && !Platform.isAndroid) {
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

  void _beginStreamingProgress() {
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
  }

  Future<ToolboxVeraCryptCreateFileResult> _generateStreamingContainer(
    VeraCryptUiCreatePlan plan,
    String destinationPath,
    int operationEpoch,
    VeraCryptKdfCancellation admissionCancellation,
  ) {
    return scheduleVeraCryptSecurityWork(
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
          request: _veraCryptBuildStreamingRequest(plan, destinationPath),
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
        if (!veraCryptIsOperationCurrent(operationEpoch) ||
            admissionCancellation.admission.isCancelled) {
          operation.cancel();
        } else {
          veraCryptActiveCreateOperation = operation;
        }
        try {
          return await operation.result;
        } finally {
          if (identical(veraCryptActiveCreateOperation, operation)) {
            veraCryptActiveCreateOperation = null;
          }
        }
      },
      disposeCancelledResult: _veraCryptDeleteCancelledOutput,
    );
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
    required int operationEpoch,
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
      timeout: widget.savePickerTimeoutForTesting,
    );
    onStarted(exportFuture);
    final bool exported;
    try {
      exported = await exportFuture.timeout(widget.savePickerTimeoutForTesting);
    } on TimeoutException {
      if (!veraCryptIsOperationCurrent(operationEpoch)) return null;
      veraCryptCancelProviderExport?.call();
      veraCryptSavePickerCoordinator.cancel(
        interaction,
        reason: ToolboxPickerCancellationReason.pickerTimedOut,
      );
      veraCryptRecordSaveIndeterminate();
      return null;
    } on Object {
      if (!veraCryptIsOperationCurrent(operationEpoch)) return null;
      veraCryptSavePickerCoordinator.cancel(interaction);
      rethrow;
    }
    if (!veraCryptIsOperationCurrent(operationEpoch)) return null;
    if (!veraCryptSavePickerCoordinator.markPickerReturned(interaction) ||
        !await veraCryptSavePickerCoordinator.waitUntilAdoptable(
          interaction,
          timeout: widget.saveAdoptionTimeoutForTesting,
        ) ||
        !veraCryptIsOperationCurrent(operationEpoch) ||
        !veraCryptSavePickerCoordinator.beginProviderMaterialization(
          interaction,
        ) ||
        !veraCryptSavePickerCoordinator.complete(interaction)) {
      if (exported && veraCryptIsOperationCurrent(operationEpoch)) {
        veraCryptRecordSaveIndeterminate();
      }
      return null;
    }
    // The provider confirms completion only. It may rename the chosen file.
    return exported ? '' : null;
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
        displayedName.isEmpty
            ? 'toolbox.crypto.veracrypt.create.provider_success'
            : 'toolbox.crypto.veracrypt.create.success',
        params: <String, Object?>{
          if (displayedName.isNotEmpty) 'path': displayedName,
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
    if (!veraCryptCreateBusy || veraCryptCancelProviderExport != null) {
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
      veraCryptCreateProgress = null;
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
