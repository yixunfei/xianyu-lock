import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageUnlock<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  Future<VeraCryptUiCredential?> veraCryptCaptureCredentialResources() async {
    final snapshot = _veraCryptCaptureCredentialSnapshot();
    final pim = parseVeraCryptPimInput(snapshot.pimText);
    if (pim == null) {
      setState(() {
        veraCryptError = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.material_invalid_pim',
        );
      });
      return null;
    }
    final memoryKib = veraCryptUnlockMemoryHardBytes(pim) ~/ 1024;
    NativeCryptoCredentialResult? acquired;
    var credentialTransferred = false;
    try {
      if (snapshot.primaryCredentialConfigured) {
        final admitted = await veraCryptCredential.ensureMemoryProtection(
          context: context,
          knownCredentialBytes: veraCryptPrimaryCredentialInput.selectedBytes,
          argon2MemoryKib: memoryKib,
        );
        if (!admitted ||
            !_veraCryptCredentialSnapshotIsCurrent(snapshot) ||
            !veraCryptPrimaryCredentialInput.configured) {
          return null;
        }
        acquired = veraCryptPrimaryCredentialInput.duplicateSelection();
      } else {
        acquired = await veraCryptCredential.prompt(
          context: context,
          argon2MemoryKib: memoryKib,
          confirmation: false,
          allowEmpty: snapshot.keyFile != null,
          minimumUnicodeScalars: 0,
          purpose: NativeCryptoCredentialPurpose.veraCryptUnlock,
        );
      }
      if (!acquired.accepted ||
          !_veraCryptCredentialSnapshotIsCurrent(snapshot)) {
        return null;
      }
      final credential = acquired.credential;
      if (credential != null &&
          credential.utf8Length > ToolboxVeraCryptService.maxPassphraseBytes) {
        setState(() {
          veraCryptError = cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.note.header_unlock_passphrase_too_long',
          );
        });
        return null;
      }
      final result = VeraCryptUiCredential(credential: credential, pim: pim);
      credentialTransferred = true;
      return result;
    } finally {
      if (!credentialTransferred) {
        acquired?.dispose();
      }
    }
  }

  @override
  Future<void> veraCryptAttemptHeaderUnlock() async {
    final request = _veraCryptCaptureCredentialSnapshot();
    final filePath = request.selectedFilePath;
    if (filePath == null) {
      return;
    }
    final credentials = await veraCryptCaptureCredentialResources();
    if (credentials == null) {
      return;
    }
    if (!_veraCryptCredentialSnapshotIsCurrent(request)) {
      credentials.dispose();
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    final cancellationToken = veraCryptRegisterKdfOperation();
    setState(() {
      veraCryptUnlockBusy = true;
      veraCryptDataProbeResult = null;
      veraCryptResetFilesystemState();
      veraCryptError = null;
    });
    try {
      final open = await scheduleVeraCryptSecurityWork(
        controller: veraCryptAdmissionController,
        spec: buildVeraCryptUnlockWorkSpec(
          operationId: nextVeraCryptAdmissionOperationId('unlock'),
          pim: credentials.pim,
        ),
        cancellationToken: cancellationToken.admission,
        body: () => _veraCryptOpenHeaderSession(
          filePath: filePath,
          credentials: credentials,
          keyFile: request.keyFile,
          cancellationToken: cancellationToken,
        ),
        disposeCancelledResult: (cancelledResult) async {
          final session = cancelledResult.session;
          if (session != null && !session.isClosed) {
            await session.close();
          }
        },
      );
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        await open.session?.close();
        return;
      }
      final session = open.session;
      if (open.success && session != null) {
        veraCryptStorePreparedSession(session);
        if (open.headerUnlockResult.workspaceProtection
            case final protection?) {
          veraCryptCredential.memoryConsent.reportWorkspace(protection);
        }
      } else if (session != null && !session.isClosed) {
        await session.close();
      }
      setState(() {
        veraCryptUnlockResult = open.headerUnlockResult;
        if (open.success) {
          veraCryptVolumeTarget =
              open.headerUnlockResult.headerWindowKind.volumeTarget;
        }
        veraCryptUnlockBusy = false;
      });
    } on ToolboxSecurityWorkCancelledException {
      if (veraCryptIsOperationCurrent(operationEpoch) && mounted) {
        setState(() {
          veraCryptUnlockBusy = false;
          veraCryptError = cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.unlock_cancelled',
          );
        });
      }
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptError = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.header_unlock_error',
          params: <String, Object?>{
            'error': veraCryptFriendlyVeraCryptError(error),
          },
        );
        veraCryptUnlockBusy = false;
      });
    } finally {
      credentials.dispose();
      veraCryptFinishKdfOperation(cancellationToken);
      if (mounted &&
          veraCryptIsOperationCurrent(operationEpoch) &&
          veraCryptUnlockBusy) {
        setState(() => veraCryptUnlockBusy = false);
      }
    }
  }

  Future<ToolboxVeraCryptSessionOpenResult> _veraCryptOpenHeaderSession({
    required String filePath,
    required VeraCryptUiCredential credentials,
    required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
    required VeraCryptKdfCancellation cancellationToken,
  }) {
    const unlockOptions = ToolboxVeraCryptUnlockOptions.compatible;
    final testingWorker = widget.openSessionWorkerForTesting;
    if (testingWorker != null) {
      return testingWorker(
        file: File(filePath),
        credential: credentials.credential,
        pim: credentials.pim,
        keyFile: keyFile,
        unlockOptions: unlockOptions,
        cancellationToken: cancellationToken.service,
      );
    }
    return veraCryptService.openAutoSession(
      file: File(filePath),
      credential: credentials.credential,
      pim: credentials.pim,
      keyFile: keyFile,
      cancellationToken: cancellationToken.service,
      unlockOptions: unlockOptions,
    );
  }

  @override
  void veraCryptCancelUnlockWork() {
    if (!veraCryptUnlockBusy && !veraCryptDataProbeBusy) {
      return;
    }
    veraCryptCancelActiveKdfOperation();
    veraCryptOperationEpoch += 1;
    if (!mounted) {
      return;
    }
    setState(() {
      veraCryptUnlockBusy = false;
      veraCryptDataProbeBusy = false;
      veraCryptError = cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.unlock_cancelled',
      );
    });
  }

  @override
  Future<void> veraCryptAttemptDataProbe() async {
    final request = _veraCryptCaptureCredentialSnapshot();
    if (request.volumeTarget == ToolboxVeraCryptVolumeTarget.hidden) {
      return;
    }
    final filePath = request.selectedFilePath;
    if (filePath == null) {
      return;
    }
    final preparedSession = request.preparedSession;
    final credentials = preparedSession != null && !preparedSession.isClosed
        ? null
        : await veraCryptCaptureCredentialResources();
    if ((preparedSession == null || preparedSession.isClosed) &&
        credentials == null) {
      return;
    }
    if (!_veraCryptCredentialSnapshotIsCurrent(request) ||
        (preparedSession != null && preparedSession.isClosed)) {
      credentials?.dispose();
      return;
    }
    final operationEpoch = veraCryptBeginSensitiveOperation();
    VeraCryptKdfCancellation? cancellationToken;
    if (preparedSession != null && !preparedSession.isClosed) {
      veraCryptRestartPreparedSessionTimer(preparedSession);
    }
    setState(() {
      veraCryptDataProbeBusy = true;
      veraCryptError = null;
    });
    try {
      final ToolboxVeraCryptDataProbeResult result;
      if (preparedSession != null && !preparedSession.isClosed) {
        result = await veraCryptService.probeOpenSession(
          session: preparedSession,
        );
      } else {
        final registeredCancellation = veraCryptRegisterKdfOperation();
        cancellationToken = registeredCancellation;
        result = await scheduleVeraCryptSecurityWork(
          controller: veraCryptAdmissionController,
          spec: buildVeraCryptUnlockWorkSpec(
            operationId: nextVeraCryptAdmissionOperationId('probe'),
            pim: credentials!.pim,
          ),
          cancellationToken: registeredCancellation.admission,
          body: () => veraCryptService.probePrimaryDataArea(
            file: File(filePath),
            credential: credentials.credential,
            pim: credentials.pim,
            keyFile: request.keyFile,
            cancellationToken: registeredCancellation.service,
          ),
        );
      }
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptDataProbeResult = result;
        veraCryptDataProbeBusy = false;
      });
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptError = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.data_probe_error',
          params: <String, Object?>{
            'error': veraCryptFriendlyVeraCryptError(error),
          },
        );
        veraCryptDataProbeBusy = false;
      });
    } finally {
      credentials?.dispose();
      veraCryptFinishKdfOperation(cancellationToken);
    }
  }

  _VeraCryptCredentialSnapshot _veraCryptCaptureCredentialSnapshot() {
    return _VeraCryptCredentialSnapshot(
      operationEpoch: veraCryptOperationEpoch,
      selectedFilePath: veraCryptSelectedFilePath,
      inspection: veraCryptResult,
      unlockResult: veraCryptUnlockResult,
      keyFile: veraCryptKeyFileInspection,
      volumeTarget: veraCryptVolumeTarget,
      preparedSession: veraCryptPreparedSession,
      workspaceManifest: veraCryptWorkspaceManifest,
      pimText: veraCryptPimController.text,
      primaryCredentialConfigured: veraCryptPrimaryCredentialInput.configured,
      primaryCredentialGeneration:
          veraCryptPrimaryCredentialInput.selectionGeneration,
    );
  }

  bool _veraCryptCredentialSnapshotIsCurrent(
    _VeraCryptCredentialSnapshot snapshot,
  ) {
    return veraCryptIsOperationCurrent(snapshot.operationEpoch) &&
        veraCryptSelectedFilePath == snapshot.selectedFilePath &&
        identical(veraCryptResult, snapshot.inspection) &&
        identical(veraCryptUnlockResult, snapshot.unlockResult) &&
        identical(veraCryptKeyFileInspection, snapshot.keyFile) &&
        veraCryptVolumeTarget == snapshot.volumeTarget &&
        identical(veraCryptPreparedSession, snapshot.preparedSession) &&
        identical(veraCryptWorkspaceManifest, snapshot.workspaceManifest) &&
        veraCryptPimController.text == snapshot.pimText &&
        veraCryptPrimaryCredentialInput.configured ==
            snapshot.primaryCredentialConfigured &&
        veraCryptPrimaryCredentialInput.selectionGeneration ==
            snapshot.primaryCredentialGeneration;
  }
}

final class _VeraCryptCredentialSnapshot {
  const _VeraCryptCredentialSnapshot({
    required this.operationEpoch,
    required this.selectedFilePath,
    required this.inspection,
    required this.unlockResult,
    required this.keyFile,
    required this.volumeTarget,
    required this.preparedSession,
    required this.workspaceManifest,
    required this.pimText,
    required this.primaryCredentialConfigured,
    required this.primaryCredentialGeneration,
  });

  final int operationEpoch;
  final String? selectedFilePath;
  final ToolboxVeraCryptInspectionResult? inspection;
  final ToolboxVeraCryptHeaderUnlockResult? unlockResult;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final ToolboxVeraCryptUnlockedSession? preparedSession;
  final ToolboxVeraCryptWorkspaceManifest? workspaceManifest;
  final String pimText;
  final bool primaryCredentialConfigured;
  final int primaryCredentialGeneration;
}
