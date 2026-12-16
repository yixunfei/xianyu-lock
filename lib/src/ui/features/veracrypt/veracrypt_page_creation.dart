import '../../../core/security/sensitive_bytes.dart';

import 'veracrypt_creation_plan.dart';
import 'veracrypt_creation_risk.dart';
import 'veracrypt_output_export.dart';
import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_page_streaming_creation.dart';
import 'veracrypt_security_work.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageCreation<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptPageStreamingCreation<TConfig>,
        VeraCryptPageCreationExecution<TConfig>,
        VeraCryptPageCreationPreparation<TConfig> {
  @override
  Future<void> veraCryptCreateEncryptedContainer() async {
    final prepared = await _veraCryptPrepareCreatePlan();
    if (prepared == null) {
      return;
    }
    final plan = prepared.plan;
    try {
      if (!_veraCryptCreateSnapshotIsCurrent(prepared.snapshot)) {
        return;
      }
      if (!await _veraCryptDestinationReadyBeforeCreate(plan)) {
        return;
      }
      if (!_veraCryptCreateSnapshotIsCurrent(prepared.snapshot)) {
        return;
      }
      if (!await veraCryptConfirmVeraCryptCreateRiskIfNeeded(
        credentialUnicodeScalars: plan.credential.unicodeScalarLength,
        pim: plan.pim,
      )) {
        return;
      }
      if (!_veraCryptCreateSnapshotIsCurrent(prepared.snapshot)) {
        return;
      }
      final hiddenPlan = plan.hiddenVolume;
      if (hiddenPlan != null) {
        final confirmed = await veraCryptConfirmVeraCryptCreateRiskIfNeeded(
          credentialUnicodeScalars: hiddenPlan.credential.unicodeScalarLength,
          pim: hiddenPlan.pim,
        );
        if (!confirmed ||
            !_veraCryptCreateSnapshotIsCurrent(prepared.snapshot)) {
          return;
        }
      }
      if (!_veraCryptCreateSnapshotIsCurrent(prepared.snapshot)) {
        return;
      }
      if (widget.createWorkerForTesting == null) {
        await veraCryptCreateStreaming(plan);
        return;
      }
      await _veraCryptCreateWithTestWorker(plan);
    } finally {
      plan.disposeCredentials();
    }
  }

  Future<void> _veraCryptCreateWithTestWorker(
    VeraCryptUiCreatePlan plan,
  ) async {
    final saveDialogTitle = cryptoToolText(
      context,
      'toolbox.crypto.veracrypt.create.save_dialog',
    );
    final operationEpoch = veraCryptBeginSensitiveOperation();
    final kdfCancellation = veraCryptRegisterKdfOperation();
    ToolboxVeraCryptCreateContainerResult? created;
    setState(() {
      veraCryptCreateBusy = true;
      veraCryptCreateStatus = null;
    });
    try {
      final completed = await _veraCryptRunCreateWork(plan, kdfCancellation);
      created = completed;
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      final displayedName = await _veraCryptSaveCreatedContainer(
        plan: plan,
        created: completed,
        dialogTitle: saveDialogTitle,
        operationEpoch: operationEpoch,
      );
      if (displayedName == null) {
        return;
      }
      _veraCryptAdoptCreatedContainer(completed, displayedName);
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      veraCryptShowCreateFailure(error, clearBusy: true);
    } finally {
      wipeSensitiveListBestEffort(created?.containerBytes);
      veraCryptFinishKdfOperation(kdfCancellation);
    }
  }
}

mixin VeraCryptPageCreationPreparation<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptPageStreamingCreation<TConfig>,
        VeraCryptPageCreationExecution<TConfig> {
  Future<_VeraCryptPreparedCreatePlan?> _veraCryptPrepareCreatePlan() async {
    final snapshot = _veraCryptCaptureCreateSnapshot();
    final settings = _veraCryptValidateOuterCreateInputs(snapshot);
    if (settings == null) {
      return null;
    }
    final acquired = await _veraCryptAcquireCreateCredential(
      snapshot: snapshot,
      controller: veraCryptPrimaryCredentialInput,
      expectedConfigured: snapshot.primaryCredentialConfigured,
      hidden: false,
      memoryKib:
          veraCryptCreateMemoryHardBytes(
            kdf: snapshot.outerKdf,
            pim: settings.pim,
          ) ~/
          1024,
    );
    if (acquired == null) {
      return null;
    }
    final outerCredential = acquired.credential!;
    VeraCryptUiHiddenCreatePlan? hiddenVolume;
    var planOwnsCredentials = false;
    try {
      if (snapshot.hiddenVolumeEnabled) {
        hiddenVolume = await _veraCryptPrepareHiddenCreatePlan(
          snapshot: snapshot,
          outerCredential: outerCredential,
          outerSize: settings.totalSize,
        );
        if (hiddenVolume == null) {
          return null;
        }
      }
      if (!_veraCryptCreateSnapshotIsCurrent(snapshot)) {
        return null;
      }
      final plan = VeraCryptUiCreatePlan(
        sources: List<VeraCryptCreateSource>.of(snapshot.outerSourceItems),
        credential: outerCredential,
        pim: settings.pim,
        keyFile: snapshot.outerKeyFile,
        kdf: snapshot.outerKdf,
        cipherChain: snapshot.outerCipherChain,
        destination: settings.destination,
        totalSize: settings.totalSize,
        format: snapshot.format,
        hiddenVolume: hiddenVolume,
      );
      final prepared = _VeraCryptPreparedCreatePlan(
        plan: plan,
        snapshot: snapshot,
      );
      planOwnsCredentials = true;
      return prepared;
    } finally {
      if (!planOwnsCredentials) {
        outerCredential.dispose();
        hiddenVolume?.credential.dispose();
      }
    }
  }

  _VeraCryptOuterCreateSettings? _veraCryptValidateOuterCreateInputs(
    _VeraCryptCreateFormSnapshot snapshot,
  ) {
    try {
      validateVeraCryptCreateSourceMetadata(
        fileCount: snapshot.outerSourceItems.length,
        names: snapshot.outerSourceItems.map((source) => source.name),
      );
    } on Object catch (error) {
      if (mounted) {
        veraCryptShowCreateFailure(error);
      }
      return null;
    }
    final pim = parseVeraCryptPimInput(snapshot.outerPimText);
    if (pim == null) {
      _veraCryptSetCreateStatus(
        'toolbox.crypto.veracrypt.material_invalid_pim',
      );
      return null;
    }
    final destination = snapshot.destination;
    if (destination == null ||
        snapshot.normalizedFileName == null ||
        destination.fileName != snapshot.normalizedFileName) {
      _veraCryptSetCreateStatus(
        'toolbox.crypto.veracrypt.create.need_destination',
      );
      return null;
    }
    try {
      return _VeraCryptOuterCreateSettings(
        pim: pim,
        totalSize: _veraCryptSizeInBytes(
          snapshot.outerSizeText,
          snapshot.outerSizeUnit,
        ),
        destination: destination,
      );
    } on ArgumentError {
      _veraCryptSetCreateStatus(
        'toolbox.crypto.veracrypt.create.capacity_invalid',
      );
      return null;
    }
  }

  Future<NativeCryptoCredentialResult?> _veraCryptAcquireCreateCredential({
    required _VeraCryptCreateFormSnapshot snapshot,
    required NativeCredentialInputController controller,
    required bool expectedConfigured,
    required bool hidden,
    required int memoryKib,
  }) async {
    NativeCryptoCredentialResult? acquired;
    var credentialTransferred = false;
    try {
      if (!_veraCryptCreateSnapshotIsCurrent(snapshot)) {
        return null;
      }
      if (expectedConfigured) {
        final admitted = await veraCryptCredential.ensureMemoryProtection(
          context: context,
          knownCredentialBytes: controller.selectedBytes,
          argon2MemoryKib: memoryKib,
        );
        if (!admitted ||
            !_veraCryptCreateSnapshotIsCurrent(snapshot) ||
            !controller.configured) {
          return null;
        }
        acquired = controller.duplicateSelection();
      } else {
        acquired = await veraCryptCredential.prompt(
          context: context,
          argon2MemoryKib: memoryKib,
          confirmation: veraCryptConfirmNewCredentials,
          allowEmpty: false,
          minimumUnicodeScalars: 1,
          purpose: hidden
              ? NativeCryptoCredentialPurpose.veraCryptHiddenCreate
              : NativeCryptoCredentialPurpose.veraCryptCreate,
          warnIfWeak: true,
        );
      }
      if (!acquired.accepted ||
          acquired.credential == null ||
          !_veraCryptCreateSnapshotIsCurrent(snapshot)) {
        return null;
      }
      credentialTransferred = true;
      return acquired;
    } finally {
      if (!credentialTransferred) {
        acquired?.dispose();
      }
    }
  }

  Future<VeraCryptUiHiddenCreatePlan?> _veraCryptPrepareHiddenCreatePlan({
    required _VeraCryptCreateFormSnapshot snapshot,
    required CryptoNativeCredentialHandle outerCredential,
    required int outerSize,
  }) async {
    try {
      validateVeraCryptCreateSourceMetadata(
        fileCount: snapshot.hiddenSourceItems.length,
        names: snapshot.hiddenSourceItems.map((source) => source.name),
      );
    } on Object catch (error) {
      veraCryptShowCreateFailure(error);
      return null;
    }
    final pim = parseVeraCryptPimInput(snapshot.hiddenPimText);
    if (pim == null) {
      _veraCryptSetCreateStatus(
        'toolbox.crypto.veracrypt.create.hidden_pim_invalid',
      );
      return null;
    }
    int size;
    try {
      size = _veraCryptSizeInBytes(
        snapshot.hiddenSizeText,
        snapshot.hiddenSizeUnit,
      );
    } on ArgumentError {
      _veraCryptSetCreateStatus(
        'toolbox.crypto.veracrypt.create.hidden_capacity_invalid',
      );
      return null;
    }
    if (size < 1024 * 1024 || size >= outerSize - 256 * 1024) {
      _veraCryptSetCreateStatus(
        'toolbox.crypto.veracrypt.create.hidden_capacity_invalid',
      );
      return null;
    }
    final acquired = await _veraCryptAcquireCreateCredential(
      snapshot: snapshot,
      controller: veraCryptHiddenCredentialInput,
      expectedConfigured: snapshot.hiddenCredentialConfigured,
      hidden: true,
      memoryKib:
          veraCryptCreateMemoryHardBytes(kdf: snapshot.hiddenKdf, pim: pim) ~/
          1024,
    );
    if (acquired == null) {
      return null;
    }
    final credential = acquired.credential!;
    var credentialTransferred = false;
    try {
      if (credential.equals(outerCredential)) {
        _veraCryptSetCreateStatus(
          'toolbox.crypto.veracrypt.create.hidden_passphrase_same',
        );
        return null;
      }
      if (!_veraCryptCreateSnapshotIsCurrent(snapshot)) {
        return null;
      }
      final hiddenPlan = VeraCryptUiHiddenCreatePlan(
        sources: List<VeraCryptCreateSource>.of(snapshot.hiddenSourceItems),
        credential: credential,
        pim: pim,
        keyFile: snapshot.hiddenKeyFile,
        kdf: snapshot.hiddenKdf,
        cipherChain: snapshot.hiddenCipherChain,
        size: size,
      );
      credentialTransferred = true;
      return hiddenPlan;
    } finally {
      if (!credentialTransferred) {
        credential.dispose();
      }
    }
  }

  _VeraCryptCreateFormSnapshot _veraCryptCaptureCreateSnapshot() {
    final outerSources = veraCryptCreateSources;
    final hiddenSources = veraCryptHiddenCreateSources;
    return _VeraCryptCreateFormSnapshot(
      operationEpoch: veraCryptOperationEpoch,
      pageSection: veraCryptPageSection,
      outerSourceCollection: outerSources,
      outerSourceItems: List<VeraCryptCreateSource>.unmodifiable(outerSources),
      hiddenSourceCollection: hiddenSources,
      hiddenSourceItems: List<VeraCryptCreateSource>.unmodifiable(
        hiddenSources,
      ),
      destination: veraCryptCreateDestination,
      normalizedFileName: veraCryptNormalizedCreateFileName,
      fileNameText: veraCryptCreateFileNameController.text,
      outerPimText: veraCryptPimController.text,
      hiddenPimText: veraCryptHiddenCreatePimController.text,
      outerSizeText: veraCryptCreateSizeController.text,
      hiddenSizeText: veraCryptHiddenCreateSizeController.text,
      outerKeyFile: veraCryptKeyFileInspection,
      hiddenKeyFile: veraCryptHiddenCreateKeyFileInspection,
      hiddenVolumeEnabled: veraCryptCreateHiddenVolume,
      outerKdf: veraCryptCreateKdf,
      hiddenKdf: veraCryptHiddenCreateKdf,
      outerCipherChain: veraCryptCreateCipherChain,
      hiddenCipherChain: veraCryptHiddenCreateCipherChain,
      outerSizeUnit: veraCryptCreateSizeUnit,
      hiddenSizeUnit: veraCryptHiddenCreateSizeUnit,
      format: veraCryptCreateFormat,
      primaryCredentialConfigured: veraCryptPrimaryCredentialInput.configured,
      hiddenCredentialConfigured: veraCryptHiddenCredentialInput.configured,
      primaryCredentialGeneration:
          veraCryptPrimaryCredentialInput.selectionGeneration,
      hiddenCredentialGeneration:
          veraCryptHiddenCredentialInput.selectionGeneration,
    );
  }

  bool _veraCryptCreateSnapshotIsCurrent(
    _VeraCryptCreateFormSnapshot snapshot,
  ) {
    return veraCryptIsOperationCurrent(snapshot.operationEpoch) &&
        veraCryptPageSection == snapshot.pageSection &&
        identical(veraCryptCreateSources, snapshot.outerSourceCollection) &&
        _veraCryptSourceItemsAreIdentical(
          veraCryptCreateSources,
          snapshot.outerSourceItems,
        ) &&
        identical(
          veraCryptHiddenCreateSources,
          snapshot.hiddenSourceCollection,
        ) &&
        _veraCryptSourceItemsAreIdentical(
          veraCryptHiddenCreateSources,
          snapshot.hiddenSourceItems,
        ) &&
        identical(veraCryptCreateDestination, snapshot.destination) &&
        veraCryptNormalizedCreateFileName == snapshot.normalizedFileName &&
        veraCryptCreateFileNameController.text == snapshot.fileNameText &&
        veraCryptPimController.text == snapshot.outerPimText &&
        veraCryptHiddenCreatePimController.text == snapshot.hiddenPimText &&
        veraCryptCreateSizeController.text == snapshot.outerSizeText &&
        veraCryptHiddenCreateSizeController.text == snapshot.hiddenSizeText &&
        identical(veraCryptKeyFileInspection, snapshot.outerKeyFile) &&
        identical(
          veraCryptHiddenCreateKeyFileInspection,
          snapshot.hiddenKeyFile,
        ) &&
        veraCryptCreateHiddenVolume == snapshot.hiddenVolumeEnabled &&
        veraCryptCreateKdf == snapshot.outerKdf &&
        veraCryptHiddenCreateKdf == snapshot.hiddenKdf &&
        veraCryptCreateCipherChain == snapshot.outerCipherChain &&
        veraCryptHiddenCreateCipherChain == snapshot.hiddenCipherChain &&
        veraCryptCreateSizeUnit == snapshot.outerSizeUnit &&
        veraCryptHiddenCreateSizeUnit == snapshot.hiddenSizeUnit &&
        veraCryptCreateFormat == snapshot.format &&
        veraCryptPrimaryCredentialInput.configured ==
            snapshot.primaryCredentialConfigured &&
        veraCryptHiddenCredentialInput.configured ==
            snapshot.hiddenCredentialConfigured &&
        veraCryptPrimaryCredentialInput.selectionGeneration ==
            snapshot.primaryCredentialGeneration &&
        veraCryptHiddenCredentialInput.selectionGeneration ==
            snapshot.hiddenCredentialGeneration;
  }

  bool _veraCryptSourceItemsAreIdentical(
    List<VeraCryptCreateSource> current,
    List<VeraCryptCreateSource> expected,
  ) {
    if (current.length != expected.length) {
      return false;
    }
    for (var index = 0; index < current.length; index += 1) {
      if (!identical(current[index], expected[index])) {
        return false;
      }
    }
    return true;
  }

  int _veraCryptSizeInBytes(String text, VeraCryptCreateSizeUnit unit) {
    final value = int.tryParse(text);
    if (value == null || value <= 0) {
      throw ArgumentError.value(text, 'containerSize');
    }
    final multiplier = switch (unit) {
      VeraCryptCreateSizeUnit.mib => 1024 * 1024,
      VeraCryptCreateSizeUnit.gib => 1024 * 1024 * 1024,
    };
    return value * multiplier;
  }
}

mixin VeraCryptPageCreationExecution<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptPageStreamingCreation<TConfig> {
  String veraCryptFormatCreateProgress(
    ToolboxVeraCryptCreateProgress progress,
  ) {
    return '${(progress.fraction * 100).toStringAsFixed(1)}% · '
        '${progress.stage.name}';
  }

  Future<bool> _veraCryptDestinationReadyBeforeCreate(
    VeraCryptUiCreatePlan plan,
  ) async {
    final localPath = plan.destination.localPath;
    if (localPath == null) {
      return true;
    }
    try {
      final target = File(localPath);
      final parentType = await FileSystemEntity.type(
        target.parent.path,
        followLinks: false,
      );
      final targetType = await FileSystemEntity.type(
        target.path,
        followLinks: false,
      );
      if (parentType != FileSystemEntityType.directory) {
        _veraCryptSetCreateStatus(
          'toolbox.crypto.veracrypt.create.destination_invalid_path',
        );
        return false;
      }
      if (targetType != FileSystemEntityType.notFound) {
        _veraCryptSetCreateStatus(
          'toolbox.crypto.veracrypt.create.destination_exists',
        );
        return false;
      }
      return true;
    } on Object catch (error) {
      veraCryptShowCreateFailure(error);
      return false;
    }
  }

  Future<ToolboxVeraCryptCreateContainerResult> _veraCryptRunCreateWork(
    VeraCryptUiCreatePlan plan,
    VeraCryptKdfCancellation cancellation,
  ) {
    var totalSourceBytes = 0;
    final sources = <VeraCryptCreateSource>[
      ...plan.sources,
      ...?plan.hiddenVolume?.sources,
    ];
    for (final source in sources) {
      if (source.size < 0 ||
          source.size >
              ToolboxVeraCryptService.maxFat32ReadBytes - totalSourceBytes) {
        throw ArgumentError.value(
          source.size,
          'source.size',
          'exceeds mobile VeraCrypt create limit',
        );
      }
      totalSourceBytes += source.size;
    }
    return scheduleVeraCryptSecurityWork(
      controller: veraCryptAdmissionController,
      spec: buildVeraCryptCreateWorkSpec(
        operationId: nextVeraCryptAdmissionOperationId('create'),
        sourceLength: totalSourceBytes,
        pim: plan.pim,
        kdf: plan.kdf,
      ),
      cancellationToken: cancellation.admission,
      body: () => _veraCryptCreateContainerInWorker(plan, cancellation),
      disposeCancelledResult: (result) {
        wipeSensitiveListBestEffort(result.containerBytes);
      },
    );
  }

  Future<ToolboxVeraCryptCreateContainerResult>
  _veraCryptCreateContainerInWorker(
    VeraCryptUiCreatePlan plan,
    VeraCryptKdfCancellation cancellation,
  ) async {
    cancellation.service.throwIfCancelled();
    return widget.createWorkerForTesting!(plan.cipherChain);
  }

  Future<String?> _veraCryptSaveCreatedContainer({
    required VeraCryptUiCreatePlan plan,
    required ToolboxVeraCryptCreateContainerResult created,
    required String dialogTitle,
    required int operationEpoch,
  }) async {
    final localPath = plan.destination.localPath;
    if (localPath != null) {
      return saveOwnedVeraCryptBytesToSelectedPath(
        destinationPath: localPath,
        ownedBytes: created.containerBytes,
        isCurrent: () => veraCryptIsOperationCurrent(operationEpoch),
        localSaveForTesting: widget.localSaveForTesting,
      );
    }
    final saveOperationEpoch = veraCryptBeginSaveOperation();
    veraCryptPendingSaveIndeterminate = false;
    final saveResult = await saveOwnedVeraCryptBytesPurposeBound(
      interactionCoordinator: veraCryptSavePickerCoordinator,
      purpose: 'veracrypt-create-container-save',
      dialogTitle: dialogTitle,
      fileName: plan.suggestedName,
      extension: 'hc',
      ownedBytes: created.containerBytes,
      fallbackSegments: const <String>['crypto_security', 'veracrypt_create'],
      fallbackFileName: plan.suggestedName,
      // Picker transitions may invalidate the page operation while the exact
      // non-reusable save capability remains valid for this save epoch.
      isCurrent: () => veraCryptIsSaveOperationCurrent(saveOperationEpoch),
      pickerForTesting: widget.savePickerForTesting,
      localSaveForTesting: widget.localSaveForTesting,
      platformWritesBytesForTesting: widget.platformWritesSaveBytesForTesting,
      webDownloadForTesting: widget.webDownloadForTesting,
      pickerTimeout: widget.savePickerTimeoutForTesting,
      adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
    );
    if (saveResult.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
      if (veraCryptIsSaveOperationCurrent(saveOperationEpoch)) {
        setState(() => veraCryptCreateBusy = false);
      }
      return null;
    }
    if (saveResult.outcome == ToolboxPickerSaveOutcome.indeterminate) {
      if (mounted) {
        veraCryptRecordSaveIndeterminate();
      }
      return null;
    }
    if (!veraCryptIsSaveOperationCurrent(saveOperationEpoch)) {
      if (mounted && !veraCryptSavePickerCoordinator.hostReady) {
        veraCryptRecordSaveIndeterminate();
      }
      return null;
    }
    return saveResult.displayedName ?? plan.suggestedName;
  }

  void _veraCryptAdoptCreatedContainer(
    ToolboxVeraCryptCreateContainerResult created,
    String displayedName,
  ) {
    setState(() {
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

  void _veraCryptSetCreateStatus(String key) {
    setState(() => veraCryptCreateStatus = cryptoToolText(context, key));
  }

  @override
  Future<bool> veraCryptConfirmVeraCryptCreateRiskIfNeeded({
    required int credentialUnicodeScalars,
    required int pim,
  }) {
    return showVeraCryptCreateRiskConfirmation(
      context,
      credentialUnicodeScalars: credentialUnicodeScalars,
      pim: pim,
    );
  }
}

final class _VeraCryptPreparedCreatePlan {
  const _VeraCryptPreparedCreatePlan({
    required this.plan,
    required this.snapshot,
  });

  final VeraCryptUiCreatePlan plan;
  final _VeraCryptCreateFormSnapshot snapshot;
}

final class _VeraCryptOuterCreateSettings {
  const _VeraCryptOuterCreateSettings({
    required this.pim,
    required this.totalSize,
    required this.destination,
  });

  final int pim;
  final int totalSize;
  final VeraCryptCreateDestination destination;
}

final class _VeraCryptCreateFormSnapshot {
  const _VeraCryptCreateFormSnapshot({
    required this.operationEpoch,
    required this.pageSection,
    required this.outerSourceCollection,
    required this.outerSourceItems,
    required this.hiddenSourceCollection,
    required this.hiddenSourceItems,
    required this.destination,
    required this.normalizedFileName,
    required this.fileNameText,
    required this.outerPimText,
    required this.hiddenPimText,
    required this.outerSizeText,
    required this.hiddenSizeText,
    required this.outerKeyFile,
    required this.hiddenKeyFile,
    required this.hiddenVolumeEnabled,
    required this.outerKdf,
    required this.hiddenKdf,
    required this.outerCipherChain,
    required this.hiddenCipherChain,
    required this.outerSizeUnit,
    required this.hiddenSizeUnit,
    required this.format,
    required this.primaryCredentialConfigured,
    required this.hiddenCredentialConfigured,
    required this.primaryCredentialGeneration,
    required this.hiddenCredentialGeneration,
  });

  final int operationEpoch;
  final VeraCryptPageSection pageSection;
  final List<VeraCryptCreateSource> outerSourceCollection;
  final List<VeraCryptCreateSource> outerSourceItems;
  final List<VeraCryptCreateSource> hiddenSourceCollection;
  final List<VeraCryptCreateSource> hiddenSourceItems;
  final VeraCryptCreateDestination? destination;
  final String? normalizedFileName;
  final String fileNameText;
  final String outerPimText;
  final String hiddenPimText;
  final String outerSizeText;
  final String hiddenSizeText;
  final ToolboxVeraCryptKeyFileInspectionResult? outerKeyFile;
  final ToolboxVeraCryptKeyFileInspectionResult? hiddenKeyFile;
  final bool hiddenVolumeEnabled;
  final ToolboxVeraCryptKdf outerKdf;
  final ToolboxVeraCryptKdf hiddenKdf;
  final ToolboxVeraCryptCipherChain outerCipherChain;
  final ToolboxVeraCryptCipherChain hiddenCipherChain;
  final VeraCryptCreateSizeUnit outerSizeUnit;
  final VeraCryptCreateSizeUnit hiddenSizeUnit;
  final ToolboxVeraCryptCreateFormat format;
  final bool primaryCredentialConfigured;
  final bool hiddenCredentialConfigured;
  final int primaryCredentialGeneration;
  final int hiddenCredentialGeneration;
}
