import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_security_work.dart';

import 'package:flutter/services.dart';

import '../../../features/veracrypt/infrastructure/service/veracrypt_hidden_protection.dart';

mixin VeraCryptPageStatus<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  String? veraCryptExtensionOf(String fileName) {
    final dot = fileName.lastIndexOf('.');
    if (dot <= 0 || dot == fileName.length - 1) {
      return null;
    }
    return fileName.substring(dot + 1).toLowerCase();
  }

  @override
  ToolboxVeraCryptUnlockMaterialSummary get veraCryptUnlockSummary {
    final pimText = veraCryptPimController.text;
    final pim = parseVeraCryptPimInput(pimText);
    final pimStatus = pimText.trim().isEmpty
        ? ToolboxVeraCryptPimStatus.none
        : pim == null
        ? ToolboxVeraCryptPimStatus.invalid
        : ToolboxVeraCryptPimStatus.valid;
    return veraCryptService.summarizeUnlockMaterialPresence(
      hasPassphrase: true,
      pimStatus: pimStatus,
      keyFile: veraCryptKeyFileInspection,
    );
  }

  @override
  String veraCryptReadinessText(
    BuildContext context,
    ToolboxVeraCryptReadiness readiness,
  ) {
    return switch (readiness) {
      ToolboxVeraCryptReadiness.noFile => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.status_waiting',
      ),
      ToolboxVeraCryptReadiness.tooSmall => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.status_too_small',
      ),
      ToolboxVeraCryptReadiness.inspectOnly => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.status_inspect_only',
      ),
      ToolboxVeraCryptReadiness.readyForHeaderUnlock => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.status_ready',
      ),
    };
  }

  @override
  String veraCryptContainerKindText(
    BuildContext context,
    ToolboxVeraCryptContainerKind kind,
  ) {
    return cryptoToolText(context, kind.labelKey);
  }

  @override
  String veraCryptMaterialStatusText(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    if (summary.pimStatus == ToolboxVeraCryptPimStatus.invalid) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.material_invalid_pim',
      );
    }
    if (summary.canAttemptFutureHeaderUnlock) {
      return cryptoToolText(context, 'toolbox.crypto.veracrypt.material_ready');
    }
    return cryptoToolText(context, 'toolbox.crypto.veracrypt.material_needed');
  }

  @override
  Color veraCryptMaterialStatusColor(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    if (summary.pimStatus == ToolboxVeraCryptPimStatus.invalid) {
      return Theme.of(context).colorScheme.error;
    }
    if (summary.canAttemptFutureHeaderUnlock) {
      return const Color(0xFF2F7A4B);
    }
    return const Color(0xFF6E5A11);
  }

  @override
  String veraCryptPimStatusText(
    BuildContext context,
    ToolboxVeraCryptPimStatus status,
  ) {
    return switch (status) {
      ToolboxVeraCryptPimStatus.none => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.pim_default',
      ),
      ToolboxVeraCryptPimStatus.valid => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.pim_valid',
      ),
      ToolboxVeraCryptPimStatus.invalid => cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.pim_invalid',
      ),
    };
  }

  @override
  String veraCryptKeyFileStatusText(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    if (summary.keyFile == null) {
      return cryptoToolText(context, 'toolbox.crypto.veracrypt.keyfile_none');
    }
    if (summary.keyFile!.isEmpty) {
      return cryptoToolText(context, 'toolbox.crypto.veracrypt.keyfile_empty');
    }
    return cryptoToolText(context, 'toolbox.crypto.veracrypt.keyfile_ready');
  }

  @override
  String veraCryptHeaderWindowStatusText(
    BuildContext context,
    ToolboxVeraCryptHeaderWindow window,
  ) {
    if (!window.isReadable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.header_unavailable',
      );
    }
    if (!window.hasSaltFingerprint) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.header_available_at',
        params: <String, Object?>{
          'offset': window.offset,
          'bytes': window.bytesAvailable,
        },
      );
    }
    // [L-02] saltFingerprint is a stable per-container identifier that is
    // identical across all backups of the same container — showing it by
    // default lets observers correlate backup copies and breaks deniability.
    // Use the same display format as the no-fingerprint case.
    return cryptoToolText(
      context,
      'toolbox.crypto.veracrypt.header_available_at',
      params: <String, Object?>{
        'offset': window.offset,
        'bytes': window.bytesAvailable,
      },
    );
  }

  @override
  String veraCryptNextActionText(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    if (veraCryptResult == null) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_pick_container',
      );
    }
    if (veraCryptResult!.readiness == ToolboxVeraCryptReadiness.tooSmall) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_choose_larger_container',
      );
    }
    if (veraCryptResult!.readiness == ToolboxVeraCryptReadiness.inspectOnly) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_review_extension',
      );
    }
    if (!summary.canAttemptFutureHeaderUnlock) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_add_unlock_material',
      );
    }
    if (veraCryptFsSession != null && !veraCryptFsSession!.isClosed) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_filesystem_ready',
      );
    }
    if (veraCryptUnlockResult?.success == true) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_open_filesystem',
      );
    }
    if (veraCryptDataProbeResult?.success == true) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.next_data_probe_done',
      );
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.veracrypt.next_attempt_header_unlock',
    );
  }

  @override
  bool veraCryptCanAttemptHeaderUnlock(
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    return !veraCryptUnlockBusy &&
        veraCryptSelectedFilePath != null &&
        veraCryptResult?.readiness ==
            ToolboxVeraCryptReadiness.readyForHeaderUnlock &&
        summary.canAttemptFutureHeaderUnlock;
  }

  @override
  bool veraCryptCanProbeDataArea(
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    return !veraCryptDataProbeBusy &&
        veraCryptVolumeTarget == ToolboxVeraCryptVolumeTarget.normal &&
        !veraCryptUnlockBusy &&
        !veraCryptFsBusy &&
        !veraCryptFsExportBusy &&
        veraCryptFsSession == null &&
        veraCryptSelectedFilePath != null &&
        veraCryptResult?.readiness ==
            ToolboxVeraCryptReadiness.readyForHeaderUnlock &&
        veraCryptUnlockResult?.success == true &&
        summary.canAttemptFutureHeaderUnlock;
  }

  @override
  String veraCryptFriendlyVeraCryptError(Object error) {
    if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
    String? key;
    if (error is PlatformException && error.code == 'export_indeterminate') {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.error.export_indeterminate',
      );
    }
    if (error is VeraCryptHiddenProtectionException) {
      key = 'toolbox.crypto.veracrypt.error.hidden_protection';
    } else if (error is VeraCryptWorkspaceInspectionException) {
      key = 'toolbox.crypto.veracrypt.error.workspace_inspection';
    } else if (error is CryptoNativeException && error.code == 13) {
      key = 'toolbox.crypto.veracrypt.error.creation_conflict';
    } else if ((error is CryptoNativeException && error.code == 17) ||
        (error is ToolboxVeraCryptFat32Exception &&
            error.code == ToolboxVeraCryptFat32ErrorCode.commitIndeterminate)) {
      key = 'toolbox.crypto.veracrypt.error.indeterminate';
    } else if (error is CryptoNativeException && error.code == 20) {
      key = 'toolbox.crypto.veracrypt.note.resource_limited';
    }
    if (key != null) return cryptoToolText(context, key);
    if (error is ToolboxVeraCryptPartialMutationException) {
      return cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.management.partial_failed',
        params: {
          'committed': error.partialResult.committed,
          'skipped': error.partialResult.skipped,
        },
      );
    }
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.error.operation_failed_redacted',
    );
  }

  @override
  String veraCryptFormatBytes(int bytes) {
    if (bytes < 1024) {
      return '$bytes B';
    }
    final units = <String>['KB', 'MB', 'GB', 'TB'];
    var value = bytes / 1024;
    var unitIndex = 0;
    while (value >= 1024 && unitIndex < units.length - 1) {
      value /= 1024;
      unitIndex += 1;
    }
    return '${value.toStringAsFixed(value >= 10 ? 1 : 2)} ${units[unitIndex]}';
  }
}
