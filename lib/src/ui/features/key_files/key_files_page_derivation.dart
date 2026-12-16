import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

final class _KeyFileDerivationPlan {
  const _KeyFileDerivationPlan({
    required this.length,
    required this.saltText,
    required this.strength,
    required this.kdfMemoryBytes,
    required this.risks,
  });

  final int length;
  final String saltText;
  final ToolboxCryptoStrength strength;
  final int kdfMemoryBytes;
  final List<String> risks;
}

mixin KeyFilesPageDerivation<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Future<void> keyFilesDeriveFromPassphrase() async {
    final length = await _resolveKeyFileDerivationLength();
    if (length == null) {
      return;
    }
    final operationEpoch = keyFilesOperationEpoch.begin();
    if (!keyFilesIsOperationCurrent(operationEpoch)) {
      return;
    }
    ToolboxSecurityWorkCancellationToken? admissionCancellation;
    NativeCryptoCredentialResult? acquiredCredential;
    try {
      final plan = _buildKeyFileDerivationPlan(length);
      if (plan.risks.isNotEmpty &&
          !await keyFilesConfirmKeyFileDerivationRisks(plan.risks)) {
        return;
      }
      if (!mounted || !keyFilesIsOperationCurrent(operationEpoch)) {
        return;
      }
      if (keyFilesCredentialInput.configured) {
        final admitted = await keyFilesCredential.ensureMemoryProtection(
          context: context,
          knownCredentialBytes: keyFilesCredentialInput.selectedBytes,
          argon2MemoryKib: plan.strength.argon2MemoryKib,
        );
        if (!admitted || !mounted) {
          return;
        }
        acquiredCredential = keyFilesCredentialInput.duplicateSelection();
      } else {
        acquiredCredential = await keyFilesCredential.prompt(
          context: context,
          argon2MemoryKib: plan.strength.argon2MemoryKib,
          confirmation: keyFilesConfirmNewCredentials,
          allowEmpty: false,
          minimumUnicodeScalars: 1,
          purpose: NativeCryptoCredentialPurpose.keyDerivation,
          warnIfWeak: true,
        );
      }
      if (!acquiredCredential.accepted ||
          acquiredCredential.credential == null ||
          !keyFilesIsOperationCurrent(operationEpoch)) {
        return;
      }
      _beginKeyFileDerivation();
      final cancellation = ToolboxSecurityWorkCancellationToken();
      admissionCancellation = cancellation;
      keyFilesActiveDeriveAdmissionCancellation?.cancel();
      keyFilesActiveDeriveAdmissionCancellation = cancellation;
      final result = await _scheduleKeyFileDerivation(
        plan: plan,
        credential: acquiredCredential.credential!,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      );
      if (!keyFilesSetKeyResult(
        bytes: result.bytes,
        fileName: result.fileName,
        sha256: result.sha256,
        entries: const <ToolboxCryptoKeyFileEntryInfo>[],
        messageKey: 'toolbox.crypto.keyfile.derive_success',
        operationEpoch: operationEpoch,
      )) {
        return;
      }
      if (result.workspaceProtection case final protection?) {
        keyFilesCredential.memoryConsent.reportWorkspace(protection);
      }
      if (keyFilesIsOperationCurrent(operationEpoch) &&
          !widget.skipExportForTesting) {
        await keyFilesExportCurrent();
      }
    } catch (error) {
      keyFilesSetError(
        'toolbox.crypto.keyfile.derive_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      acquiredCredential?.dispose();
      if (identical(
        keyFilesActiveDeriveAdmissionCancellation,
        admissionCancellation,
      )) {
        keyFilesActiveDeriveAdmissionCancellation = null;
      }
    }
  }

  Future<int?> _resolveKeyFileDerivationLength() async {
    final testingLength = widget.confirmedLengthForTesting;
    final length = testingLength ?? keyFilesReadLength();
    if (length == null || !mounted) {
      return null;
    }
    if (testingLength != null) {
      return length;
    }
    final riskEpoch = keyFilesOperationEpoch.capture();
    if (!await confirmKeyFileLengthRisk(context, length) ||
        !mounted ||
        !keyFilesOperationEpoch.accepts(riskEpoch)) {
      return null;
    }
    return length;
  }

  _KeyFileDerivationPlan _buildKeyFileDerivationPlan(int length) {
    final saltText = keyFilesSaltController.text;
    final strength = keyFilesStrength;
    ToolboxCryptoService.validateDerivationSaltResource(saltText);
    if (saltText.trim().length < ToolboxCryptoService.minDerivationSaltLength) {
      throw const ToolboxCryptoException(
        'A salt of at least 8 characters is required to derive a key file.',
      );
    }
    final kdfMemoryBytes = strength.argon2WorkingMemoryBytes;
    final risks = <String>[];
    if (isWeakKeyFileDerivationSalt(saltText)) {
      risks.add(
        cryptoToolText(context, 'toolbox.crypto.keyfile.risk_weak_salt'),
      );
    }
    if (strength != ToolboxCryptoStrength.standard) {
      risks.add(
        cryptoToolText(
          context,
          'toolbox.crypto.file.risk_high_kdf',
          params: <String, Object?>{
            'memory': formatCryptoBytes(kdfMemoryBytes),
          },
        ),
      );
    }
    return _KeyFileDerivationPlan(
      length: length,
      saltText: saltText,
      strength: strength,
      kdfMemoryBytes: kdfMemoryBytes,
      risks: List<String>.unmodifiable(risks),
    );
  }

  void _beginKeyFileDerivation() {
    setState(() {
      keyFilesBusy = true;
      keyFilesError = null;
      keyFilesStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.keyfile.deriving',
      );
    });
  }

  Future<ToolboxCryptoKeyFileResult> _scheduleKeyFileDerivation({
    required _KeyFileDerivationPlan plan,
    required CryptoNativeCredentialHandle credential,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) {
    return keyFilesAdmissionController.schedule<ToolboxCryptoKeyFileResult>(
      spec: buildKeyFileGenerationWorkSpec(
        operationId: 'keyfile-derive-${identityHashCode(this)}-$operationEpoch',
        length: plan.length,
        memoryHardBytes: plan.kdfMemoryBytes,
      ),
      cancellationToken: cancellation,
      body: () {
        final testingWorker = widget.deriveWorkerForTesting;
        if (testingWorker != null) {
          return testingWorker(
            credential: credential,
            length: plan.length,
            strength: plan.strength,
            saltText: plan.saltText,
          );
        }
        return ToolboxCryptoService().deriveKeyFileFromCredential(
          credential: credential,
          length: plan.length,
          strength: plan.strength,
          saltText: plan.saltText,
          fileName: 'cipher_vault_derived_keyfile.bin',
        );
      },
      disposeCancelledResult: (cancelledResult) {
        keyFilesWipeBytes(cancelledResult.bytes);
      },
    );
  }

  @override
  int? keyFilesReadLength() {
    final length = _parseLength();
    setState(() => keyFilesInvalidLength = length == null);
    return length;
  }

  int? _parseLength() {
    final value = keyFilesLengthController.text;
    if (value.isEmpty || value.length > 16) {
      return null;
    }
    final normalized = value.trim();
    if (normalized.isEmpty ||
        normalized.codeUnits.any((code) => code < 0x30 || code > 0x39)) {
      return null;
    }
    final parsed = int.tryParse(normalized);
    if (parsed == null ||
        parsed < ToolboxCryptoService.minKeyFileBytes ||
        parsed > ToolboxCryptoService.maxKeyFileBytes) {
      return null;
    }
    return parsed;
  }
}
