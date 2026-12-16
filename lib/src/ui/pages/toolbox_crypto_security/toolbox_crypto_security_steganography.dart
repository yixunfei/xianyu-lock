import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import '../../features/steganography/steganography_page_base.dart';
import '../../features/steganography/steganography_page_capacity.dart';
import '../../features/steganography/steganography_page_carrier_management.dart';
import '../../features/steganography/steganography_page_decode_utilities.dart';
import '../../features/steganography/steganography_page_dependencies.dart';
import '../../features/steganography/steganography_page_file_operations.dart';
import '../../features/steganography/steganography_page_key_files.dart';
import '../../features/steganography/steganography_page_lifecycle.dart';
import '../../features/steganography/steganography_page_local_management.dart';
import '../../features/steganography/steganography_page_media_picker.dart';
import '../../features/steganography/steganography_page_network_media.dart';
import '../../features/steganography/steganography_page_output_persistence.dart';
import '../../features/steganography/steganography_page_output_sharing.dart';
import '../../features/steganography/steganography_page_public_share.dart';
import '../../features/steganography/steganography_page_picker_io.dart';
import '../../features/steganography/steganography_page_presentation_inputs.dart';
import '../../features/steganography/steganography_page_presentation_preview.dart';
import '../../features/steganography/steganography_page_presentation_primary_results.dart';
import '../../features/steganography/steganography_page_presentation_shell.dart';
import '../../features/steganography/steganography_page_resource_execution.dart';
import '../../features/steganography/steganography_page_session_mutation.dart';
import '../../features/steganography/steganography_page_source_deletion.dart';
import '../../features/steganography/steganography_page_text_operations.dart';
import 'toolbox_security_work_admission.dart';
import '../../../features/secure_communication/communication_artifacts.dart';

Widget buildSteganographyToolPage({
  VoidCallback? onManageKeys,
  String initialText = '',
  ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn,
  ValueChanged<SecureCommunicationExchangePayload>? onExchangeReturn,
  bool initiallyReveal = false,
}) => _SteganographyToolPage(
  onManageKeys: onManageKeys,
  initialText: initialText,
  onCommunicationReturn: onCommunicationReturn,
  onExchangeReturn: onExchangeReturn,
  initiallyReveal: initiallyReveal,
);

@visibleForTesting
List<ToolboxSteganographyLocatorAlgorithm>
stegoLocatorAlgorithmOptionsForTesting() =>
    List<ToolboxSteganographyLocatorAlgorithm>.unmodifiable(
      steganographyLocatorAlgorithmOptions.map((option) => option.value),
    );

@visibleForTesting
String? resolveStegoFingerprintSidecarPath({
  required String? pickedPath,
  required String? protectedCarrierPath,
  required String sidecarFileName,
}) {
  final normalizedPickedPath = pickedPath?.trim();
  if (normalizedPickedPath == null || normalizedPickedPath.isEmpty) {
    return pickedPath;
  }
  final normalizedProtectedPath = protectedCarrierPath?.trim();
  if (normalizedProtectedPath == null || normalizedProtectedPath.isEmpty) {
    return pickedPath;
  }
  if (!_sameFilesystemPath(normalizedPickedPath, normalizedProtectedPath)) {
    return pickedPath;
  }
  final protectedDirectory = path.dirname(normalizedProtectedPath);
  final sidecarPath = path.join(protectedDirectory, sidecarFileName);
  if (!_sameFilesystemPath(sidecarPath, normalizedProtectedPath)) {
    return sidecarPath;
  }
  final carrierBaseName = path.basenameWithoutExtension(
    normalizedProtectedPath,
  );
  return path.join(protectedDirectory, '${carrierBaseName}_fingerprint.cvtfp');
}

bool _sameFilesystemPath(String a, String b) {
  return path.normalize(a).toLowerCase() == path.normalize(b).toLowerCase();
}

@visibleForTesting
Widget buildSteganographyToolPageForTesting({
  ValueChanged<SecureCommunicationArtifact>? onCommunicationReturn,
  ValueChanged<SecureCommunicationExchangePayload>? onExchangeReturn,
  bool initialDualLayerEnabled = false,
  bool initialFileWorkspace = false,
  bool initialAdvancedExpanded = false,
  ToolboxSteganographyMediaKind initialMediaKind =
      ToolboxSteganographyMediaKind.image,
  void Function(Object error, StackTrace stackTrace)?
  onFileEncryptionErrorForTesting,
  ToolboxSecurityWorkAdmissionController? admissionController,
  Uint8List? initialKeyFileBytes,
  String initialKeyFileName = 'stego-test-key.bin',
  CryptoPlatformFilesPickerForTesting? openPicker,
  Duration openPickerTimeout = const Duration(seconds: 60),
  Duration openPickerAdoptionTimeout = const Duration(seconds: 10),
  CryptoSavePickerForTesting? savePicker,
  CryptoLocalSaveForTesting? localSave,
  bool? platformWritesSaveBytes,
  bool? webDownload,
  Duration savePickerTimeout = const Duration(seconds: 60),
  Duration saveAdoptionTimeout = const Duration(seconds: 10),
  ToolboxSecureFileHandleProvider? secureFileHandleProvider,
  bool? localSourceDeletionSupported,
  VoidCallback? onManageKeys,
  ToolboxAsymmetricKeyRepository? managedKeyRepository,
  SteganographyDecodeFailureTracker? decodeFailureTracker,
  NativeCryptoCredentialPrompt? credentialPrompt,
}) => _SteganographyToolPage(
  onCommunicationReturn: onCommunicationReturn,
  onExchangeReturn: onExchangeReturn,
  initialDualLayerEnabled: initialDualLayerEnabled,
  initialFileWorkspace: initialFileWorkspace,
  initialAdvancedExpandedForTesting: initialAdvancedExpanded,
  initialMediaKindForTesting: initialMediaKind,
  onFileEncryptionErrorForTesting: onFileEncryptionErrorForTesting,
  admissionControllerForTesting: admissionController,
  initialKeyFileBytesForTesting: initialKeyFileBytes,
  initialKeyFileNameForTesting: initialKeyFileName,
  openPickerForTesting: openPicker,
  openPickerTimeoutForTesting: openPickerTimeout,
  openPickerAdoptionTimeoutForTesting: openPickerAdoptionTimeout,
  savePickerForTesting: savePicker,
  localSaveForTesting: localSave,
  platformWritesSaveBytesForTesting: platformWritesSaveBytes,
  webDownloadForTesting: webDownload,
  savePickerTimeoutForTesting: savePickerTimeout,
  saveAdoptionTimeoutForTesting: saveAdoptionTimeout,
  secureFileHandleProviderForTesting: secureFileHandleProvider,
  localSourceDeletionSupportedForTesting: localSourceDeletionSupported,
  onManageKeys: onManageKeys,
  managedKeyRepositoryForTesting: managedKeyRepository,
  decodeFailureTrackerForTesting: decodeFailureTracker,
  credentialPromptForTesting: credentialPrompt,
);

class _SteganographyToolPage extends SteganographyPageConfig {
  const _SteganographyToolPage({
    super.initialText,
    super.onCommunicationReturn,
    super.onExchangeReturn,
    super.initiallyReveal,
    super.initialDualLayerEnabled,
    super.initialFileWorkspace,
    super.initialAdvancedExpandedForTesting,
    super.initialMediaKindForTesting,
    super.onFileEncryptionErrorForTesting,
    super.admissionControllerForTesting,
    super.initialKeyFileBytesForTesting,
    super.initialKeyFileNameForTesting,
    super.openPickerForTesting,
    super.openPickerTimeoutForTesting,
    super.openPickerAdoptionTimeoutForTesting,
    super.savePickerForTesting,
    super.localSaveForTesting,
    super.platformWritesSaveBytesForTesting,
    super.webDownloadForTesting,
    super.savePickerTimeoutForTesting,
    super.saveAdoptionTimeoutForTesting,
    super.secureFileHandleProviderForTesting,
    super.localSourceDeletionSupportedForTesting,
    super.onManageKeys,
    super.managedKeyRepositoryForTesting,
    super.decodeFailureTrackerForTesting,
    super.credentialPromptForTesting,
  });

  @override
  State<_SteganographyToolPage> createState() => _SteganographyToolPageState();
}

class _SteganographyToolPageState
    extends SteganographyPageStateBase<_SteganographyToolPage>
    with
        SteganographyPageSessionMutation<_SteganographyToolPage>,
        SteganographyPageResourceExecution<_SteganographyToolPage>,
        SteganographyPageCapacity<_SteganographyToolPage>,
        SteganographyPageCapacityFormatting<_SteganographyToolPage>,
        SteganographyPageDecodeUtilities<_SteganographyToolPage>,
        SteganographyPageLifecycle<_SteganographyToolPage>,
        SteganographyPageMediaPicker<_SteganographyToolPage>,
        SteganographyPageNetworkMedia<_SteganographyToolPage>,
        SteganographyPageSourceDeletion<_SteganographyToolPage>,
        SteganographyPageKeyFiles<_SteganographyToolPage>,
        SteganographyPagePickerIo<_SteganographyToolPage>,
        SteganographyPageTextOperations<_SteganographyToolPage>,
        SteganographyPageTextRevealOperations<_SteganographyToolPage>,
        SteganographyPageFileOperations<_SteganographyToolPage>,
        SteganographyPageFileRevealOperations<_SteganographyToolPage>,
        SteganographyPageOutputSharing<_SteganographyToolPage>,
        SteganographyPagePublicShare<_SteganographyToolPage>,
        SteganographyPageCarrierManagement<_SteganographyToolPage>,
        SteganographyPageOutputPersistence<_SteganographyToolPage>,
        SteganographyPageLocalManagement<_SteganographyToolPage>,
        SteganographyPagePresentationShell<_SteganographyToolPage>,
        SteganographyPagePresentationInputs<_SteganographyToolPage>,
        SteganographyPagePresentationPrimaryResults<_SteganographyToolPage>,
        SteganographyPagePresentationPreview<_SteganographyToolPage> {
  @override
  ToolboxSecurityWorkAdmissionController get steganographyAdmissionController =>
      widget.admissionControllerForTesting ??
      toolboxSecurityWorkAdmissionController;
}
