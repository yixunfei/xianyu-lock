import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:path/path.dart' as path;

import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_platform_file_picker_interaction.dart';
import '../../../services/secure_communication_recorded_file_save.dart';
import '../../../services/secure_communication_send_record.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';
import '../../../features/secure_communication/communication_artifacts.dart';
import '../../../features/secure_communication/application/identity_recovery_codec.dart';
import '../../../features/secure_communication/application/identity_recovery_ports.dart';
import '../../../features/secure_communication/application/transport_ports.dart';
import '../../../features/secure_communication/domain/secure_communication_limits.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_transport_composition.dart';
import 'secure_communication_provider_file_save.dart';
import 'secure_communication_android_file_save.dart';

enum SecureCommunicationArtifactSaveFailure implements Exception {
  cancelled,
  indeterminate,
}

/// Keeps the platform dialog, host adoption and ciphertext file materialization
/// in one interaction. No communication plaintext enters the picker.
final class SecureCommunicationArtifactIo {
  const SecureCommunicationArtifactIo({
    required this.coordinator,
    required this.isCurrent,
    this.deliver,
    this.deliverProvider,
    this.retryFile,
    this.retryProvider,
  });

  final ToolboxPickerInteractionCoordinator coordinator;
  final bool Function() isCurrent;
  final Future<TransportDispatchReceipt> Function(
    SecureCommunicationArtifact artifact,
    SecureFileDeliveryTarget target,
  )?
  deliver;

  final Future<ToolboxPickerSaveResult> Function(
    SecureCommunicationArtifact artifact,
    SecureCommunicationFileSaveOperation operation,
  )?
  deliverProvider;
  final Future<TransportDispatchReceipt> Function(
    String logicalOperationId,
    SecureFileDeliveryTarget target,
  )?
  retryFile;
  final Future<ToolboxPickerSaveResult> Function(
    String logicalOperationId,
    SecureCommunicationFileSaveOperation operation,
  )?
  retryProvider;

  Future<ToolboxPickerSaveResult> save(
    SecureCommunicationArtifact artifact, {
    required String title,
  }) => _saveSelected(
    kind: artifact.kind,
    title: title,
    file: deliver == null ? null : (target) => deliver!(artifact, target),
    provider: () {
      final send = deliverProvider;
      if (send != null) return send(artifact, _provider(artifact.kind, title));
      if (deliver != null) {
        throw StateError('Recorded provider file delivery is not configured.');
      }
      return saveExactCopy(
        artifact.encode(),
        title: title,
        kind: artifact.kind,
      );
    },
  );

  Future<ToolboxPickerSaveResult> retry(
    SecureCommunicationSendRecord record, {
    required String title,
  }) {
    if (!record.canRetry || retryFile == null || retryProvider == null) {
      throw StateError('Recorded file retry is not available.');
    }
    final kind = SecureCommunicationArtifact.decode(record.capsule).kind;
    return _saveSelected(
      kind: kind,
      title: title,
      file: (target) => retryFile!(record.logicalOperationId, target),
      provider: () =>
          retryProvider!(record.logicalOperationId, _provider(kind, title)),
    );
  }

  SecureCommunicationFileSaveOperation _provider(String kind, String title) =>
      Platform.isAndroid
      ? SecureCommunicationAndroidFileSave(coordinator: coordinator, kind: kind)
      : SecureCommunicationProviderFileSave(
          coordinator: coordinator,
          title: title,
          kind: kind,
        );

  Future<ToolboxPickerSaveResult> _saveSelected({
    required String kind,
    required String title,
    required Future<TransportDispatchReceipt> Function(
      SecureFileDeliveryTarget,
    )?
    file,
    required Future<ToolboxPickerSaveResult> Function() provider,
  }) async {
    if (file == null || Platform.isAndroid || Platform.isIOS) {
      return provider();
    }
    final selected = await pickCryptoSavePathPurposeBound(
      interactionCoordinator: coordinator,
      purpose: 'communication-artifact-export',
      dialogTitle: title,
      fileName: '$kind.cvtcomm',
      extension: 'cvtcomm',
      isCurrent: isCurrent,
    );
    if (selected.outcome == ToolboxPickerSavePathOutcome.fallbackRequired) {
      return provider();
    }
    if (selected.outcome ==
            ToolboxPickerSavePathOutcome.cancelledBeforeCommit ||
        !isCurrent()) {
      return const ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
        displayedName: null,
        platformCopyIrrevocable: false,
      );
    }
    try {
      await file(
        AtomicSecureFileDeliveryTarget(destinationPath: selected.path!),
      );
      return ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.committed,
        displayedName: path.basename(selected.path!),
        platformCopyIrrevocable: false,
      );
    } on SecureTransportCancelledException {
      throw SecureCommunicationArtifactSaveFailure.cancelled;
    } on SecureTransportIndeterminateException {
      throw SecureCommunicationArtifactSaveFailure.indeterminate;
    }
  }

  /// Explicit recovery copy; preserves the stored envelope including whitespace.
  Future<ToolboxPickerSaveResult> saveExactCopy(
    Uint8List bytes, {
    required String title,
    required String kind,
  }) => saveCryptoBytesPurposeBound(
    interactionCoordinator: coordinator,
    purpose: 'communication-artifact-export',
    dialogTitle: title,
    fileName: '$kind.cvtcomm',
    extension: 'cvtcomm',
    bytes: bytes,
    fallbackSegments: const ['secure-communication', 'exports'],
    fallbackFileName: '$kind.cvtcomm',
    isCurrent: isCurrent,
  );

  Future<Uint8List?> pick() => runPurposeBoundPlatformFilePicker<Uint8List>(
    interactionCoordinator: coordinator,
    purpose: 'communication-artifact-import',
    picker: () async {
      final result = await FilePicker.pickFiles(
        lockParentWindow: true,
        allowMultiple: false,
        withData: false,
        withReadStream: true,
      );
      return result == null || result.files.isEmpty
          ? null
          : result.files.single;
    },
    materialize: _read,
    disposeMaterialized: (_) {},
  );

  Future<Uint8List> _read(PlatformFile file) async {
    if (!isCurrent()) throw StateError('Communication file import cancelled.');
    if (file.size > SecureCommunicationArtifact.maximumFileBytes) {
      throw const FormatException('Artifact exceeds limit.');
    }
    final stream =
        file.readStream ??
        (file.path == null ? null : File(file.path!).openRead());
    if (stream == null) throw const FormatException('Artifact cannot be read.');
    return readCommunicationArtifactStream(stream, isCurrent: isCurrent);
  }

  Future<IdentityRecoveryArtifact?> pickIdentityRecoveryArtifact() async {
    final bytes = await runPurposeBoundPlatformFilePicker<Uint8List>(
      interactionCoordinator: coordinator,
      purpose: 'identity-recovery-import',
      picker: () async {
        final result = await FilePicker.pickFiles(
          lockParentWindow: true,
          allowMultiple: false,
          withData: false,
          withReadStream: true,
        );
        return result == null || result.files.isEmpty
            ? null
            : result.files.single;
      },
      materialize: (file) async {
        if (file.size >
            SecureCommunicationLimits.maxIdentityRecoveryBytes + 64) {
          throw const FormatException('Identity recovery file exceeds limit.');
        }
        final stream =
            file.readStream ??
            (file.path == null ? null : File(file.path!).openRead());
        if (stream == null) {
          throw const FormatException('Recovery file cannot be read.');
        }
        return readCommunicationArtifactStream(
          stream,
          isCurrent: isCurrent,
          maximumBytes: SecureCommunicationLimits.maxIdentityRecoveryBytes + 64,
        );
      },
      disposeMaterialized: (bytes) {
        for (var index = 0; index < bytes.length; index++) {
          bytes[index] = 0;
        }
      },
    );
    if (bytes == null) return null;
    try {
      return IdentityRecoveryFileCodec.decode(bytes);
    } finally {
      for (var index = 0; index < bytes.length; index++) {
        bytes[index] = 0;
      }
    }
  }

  Future<ToolboxPickerSaveResult> saveIdentityRecoveryArtifact(
    IdentityRecoveryArtifact artifact, {
    required String title,
  }) async {
    final bytes = IdentityRecoveryFileCodec.encode(artifact);
    try {
      return await saveCryptoBytesPurposeBound(
        interactionCoordinator: coordinator,
        purpose: 'identity-recovery-export',
        dialogTitle: title,
        fileName: 'identity-recovery.cvtidentity',
        extension: 'cvtidentity',
        bytes: bytes,
        fallbackSegments: const ['secure-communication', 'identity-recovery'],
        fallbackFileName: 'identity-recovery.cvtidentity',
        isCurrent: isCurrent,
      );
    } finally {
      for (var index = 0; index < bytes.length; index++) {
        bytes[index] = 0;
      }
    }
  }
}
