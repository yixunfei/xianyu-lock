import '../../features/file_crypto/file_crypto_output_export.dart';
import '../../features/file_crypto/file_crypto_page_base.dart';
import '../../features/file_crypto/file_crypto_page_decryption.dart';
import '../../features/file_crypto/file_crypto_page_dependencies.dart';
import '../../features/file_crypto/file_crypto_page_encryption.dart';
import '../../features/file_crypto/file_crypto_page_lifecycle.dart';
import '../../features/file_crypto/file_crypto_page_output_export.dart';
import '../../features/file_crypto/file_crypto_page_output_sharing.dart';
import '../../features/file_crypto/file_crypto_page_picker_io.dart';
import '../../features/file_crypto/file_crypto_page_public_source.dart';
import '../../features/file_crypto/file_crypto_page_presentation_controls.dart';
import '../../features/file_crypto/file_crypto_page_presentation_encryption.dart';
import '../../features/file_crypto/file_crypto_page_presentation_inputs.dart';
import '../../features/file_crypto/file_crypto_page_presentation_source.dart';
import '../../features/file_crypto/file_crypto_page_presentation_result.dart';
import '../../features/file_crypto/file_crypto_page_presentation_shell.dart';
import '../../features/file_crypto/file_crypto_page_presentation_stage.dart';
import '../../features/file_crypto/file_crypto_page_resource_execution.dart';
import '../../features/file_crypto/file_crypto_page_session.dart';
import '../../features/file_crypto/file_crypto_security_work.dart';
import 'toolbox_security_work_admission.dart';

Widget buildFileCryptoToolPage({
  VoidCallback? onManageKeys,
  bool initiallyDecrypt = false,
}) => _FileCryptoToolPage(
  onManageKeys: onManageKeys,
  initiallyDecrypt: initiallyDecrypt,
);

@visibleForTesting
List<ToolboxCryptoAlgorithm> fileCryptoAlgorithmOptionsForTesting() =>
    List<ToolboxCryptoAlgorithm>.unmodifiable(
      fileCryptoAlgorithmOptions.map((option) => option.value),
    );

@visibleForTesting
List<ToolboxCryptoCascadeCipher> fileCryptoCascadeChoicesForTesting() =>
    fileCryptoCascadeOptions;

const Duration _fileCryptoPickerInteractionTimeout = Duration(seconds: 60);
const Duration _fileCryptoPickerAdoptionTimeout = Duration(seconds: 10);

Widget buildFileCryptoToolPageForTesting({
  FileCryptoTestingOutput? initialOutput,
  FileCryptoSavePickerForTesting? savePicker,
  Directory? fallbackExportDirectory,
  CryptoSavePickerForTesting? byteSavePicker,
  CryptoLocalSaveForTesting? localSave,
  bool? platformWritesSaveBytes,
  bool? webDownload,
  Duration savePickerTimeout = const Duration(seconds: 60),
  Duration saveAdoptionTimeout = const Duration(seconds: 10),
  Duration sourcePickerTimeout = _fileCryptoPickerInteractionTimeout,
  Duration sourceAdoptionTimeout = _fileCryptoPickerAdoptionTimeout,
  FileCryptoSourcePickerForTesting? sourcePicker,
  ToolboxWindowFocusRecovery? pickerFocusRecovery,
  CryptoKeyFilePickerForTesting? keyFilePicker,
  FileCryptoAdmissionHooksForTesting? admissionHooks,
  FileCryptoExportHooksForTesting? exportHooks,
  ToolboxSecurityWorkAdmissionController? admissionController,
  bool initialBusy = false,
  String? initialStatusMessage,
  VoidCallback? onManageKeys,
  ToolboxAsymmetricKeyRepository? managedKeyRepository,
  NativeCryptoCredentialPrompt? credentialPrompt,
  ToolboxPublicSpaceDownloadService? publicDownloadService,
}) => _FileCryptoToolPage(
  initialOutput: initialOutput,
  savePicker: savePicker,
  fallbackExportDirectory: fallbackExportDirectory,
  byteSavePicker: byteSavePicker,
  localSave: localSave,
  platformWritesSaveBytes: platformWritesSaveBytes,
  webDownload: webDownload,
  savePickerTimeout: savePickerTimeout,
  saveAdoptionTimeout: saveAdoptionTimeout,
  sourcePickerTimeout: sourcePickerTimeout,
  sourceAdoptionTimeout: sourceAdoptionTimeout,
  sourcePicker: sourcePicker,
  pickerFocusRecoveryForTesting: pickerFocusRecovery,
  keyFilePicker: keyFilePicker,
  admissionHooksForTesting: admissionHooks,
  exportHooksForTesting: exportHooks,
  admissionControllerForTesting: admissionController,
  initialBusyForTesting: initialBusy,
  initialStatusMessageForTesting: initialStatusMessage,
  onManageKeys: onManageKeys,
  managedKeyRepositoryForTesting: managedKeyRepository,
  credentialPromptForTesting: credentialPrompt,
  publicDownloadServiceForTesting: publicDownloadService,
);

@visibleForTesting
Future<T> scheduleFileCryptoOperationForTesting<T>({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxSecurityWorkSpec spec,
  required FutureOr<T> Function() operation,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  FutureOr<void> Function(T result)? disposeCancelledResult,
}) {
  return controller.schedule<T>(
    spec: spec,
    body: operation,
    cancellationToken: cancellationToken,
    disposeCancelledResult: disposeCancelledResult,
  );
}

@visibleForTesting
Future<ToolboxCryptoCombinedKeyFileResult>
scheduleFileCryptoKeyFileCombineForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required List<ToolboxCryptoKeyFileInput> entries,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  FileCryptoAdmissionHooksForTesting? hooks,
}) {
  final effectiveCancellation =
      cancellationToken ?? ToolboxSecurityWorkCancellationToken();
  return scheduleFileCryptoKeyFileCombine(
    controller: controller,
    operationId: nextFileCryptoAdmissionOperationId('testing-keyfile-combine'),
    entries: entries,
    cancellationToken: effectiveCancellation,
    hooks: hooks,
  );
}

@visibleForTesting
Future<ToolboxCryptoCombinedKeyFileResult>
scheduleGeneratedFileCryptoKeyFileForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxCryptoKeyFileResult Function() generator,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  FileCryptoAdmissionHooksForTesting? hooks,
}) {
  return scheduleGeneratedFileCryptoKeyFile(
    controller: controller,
    operationId: nextFileCryptoAdmissionOperationId(
      'testing-generated-keyfile',
    ),
    length: cryptoKeyFileRecommendedBytes,
    cancellationToken:
        cancellationToken ?? ToolboxSecurityWorkCancellationToken(),
    ensureCurrent: () {},
    generator: generator,
    hooks: hooks,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildFileCryptoWorkSpecForTesting({
  required String operationId,
  required ToolboxCryptoStrength strength,
  required int sourceLength,
  required bool memoryFallback,
  int residentOutputBytes = 0,
  int keyFileBytes = 0,
  int? estimatedWorkerOutputBytes,
}) {
  return buildFileCryptoWorkSpec(
    operationId: operationId,
    kdfMemoryBytes: fileCryptoKdfMemoryBytes(strength),
    sourceLength: sourceLength,
    residentSourceBytes: memoryFallback ? sourceLength : 0,
    residentOutputBytes: residentOutputBytes,
    keyFileBytes: keyFileBytes,
    memoryFallback: memoryFallback,
    estimatedWorkerOutputBytes: estimatedWorkerOutputBytes,
  );
}

@visibleForTesting
int maximumFileCryptoWebSourceBytesForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required ToolboxCryptoStrength strength,
  required int formatMaximumBytes,
  int residentOutputBytes = 0,
  int keyFileBytes = 0,
}) {
  return maximumFileCryptoWebSourceBytes(
    controller: controller,
    kdfMemoryBytes: fileCryptoKdfMemoryBytes(strength),
    formatMaximumBytes: formatMaximumBytes,
    residentOutputBytes: residentOutputBytes,
    keyFileBytes: keyFileBytes,
  );
}

@visibleForTesting
ToolboxSecurityWorkSpec buildFileCryptoWebReadWorkSpecForTesting({
  required String operationId,
  required int maximumReadBytes,
  int residentOutputBytes = 0,
  int keyFileBytes = 0,
}) => buildFileCryptoWebReadWorkSpec(
  operationId: operationId,
  maximumReadBytes: maximumReadBytes,
  residentOutputBytes: residentOutputBytes,
  keyFileBytes: keyFileBytes,
);

@visibleForTesting
ToolboxSecurityWorkSpec buildFileCryptoExportWorkSpecForTesting({
  required String operationId,
}) => buildFileCryptoExportWorkSpec(operationId: operationId);

@visibleForTesting
Future<FileCryptoExportCopyResultForTesting>
scheduleFileCryptoExportCopyForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required String sourcePath,
  required String targetPath,
  required String expectedSha256,
  bool normalizePrivateTimestamps = false,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  FileCryptoExportHooksForTesting? hooks,
  FutureOr<void> Function(FileCryptoExportCopyResultForTesting result)?
  disposeCancelledResult,
}) async {
  final effectiveCancellation =
      cancellationToken ?? ToolboxSecurityWorkCancellationToken();
  final result = await scheduleFileCryptoExportCopy(
    controller: controller,
    sourcePath: sourcePath,
    targetPath: targetPath,
    expectedSha256: expectedSha256,
    normalizePrivateTimestamps: normalizePrivateTimestamps,
    cancellationToken: effectiveCancellation,
    hooks: hooks,
    disposeCancelledResultForTesting: disposeCancelledResult,
  );
  return FileCryptoExportCopyResultForTesting(
    targetPath: result.targetPath,
    committed: result.committed,
  );
}

@visibleForTesting
String? fileCryptoDisplayedSavePathForTesting(String? savedPath) =>
    fileCryptoDisplayedSavePath(savedPath);

@visibleForTesting
bool validateFileCryptoEncryptPassphrasesForTesting(
  CryptoNativeCredentialHandle credential,
  CryptoNativeCredentialHandle confirmation,
) => fileCryptoEncryptCredentialsMatch(credential, confirmation);

@visibleForTesting
bool shouldCountFileCryptoDecryptFailureForTesting(Object error) =>
    shouldCountFileCryptoDecryptFailure(error);

class _FileCryptoToolPage extends FileCryptoPageConfig {
  const _FileCryptoToolPage({
    super.initialOutput,
    super.initiallyDecrypt,
    super.savePicker,
    super.fallbackExportDirectory,
    super.byteSavePicker,
    super.localSave,
    super.platformWritesSaveBytes,
    super.webDownload,
    super.savePickerTimeout,
    super.saveAdoptionTimeout,
    super.sourcePickerTimeout,
    super.sourceAdoptionTimeout,
    super.sourcePicker,
    super.pickerFocusRecoveryForTesting,
    super.keyFilePicker,
    super.admissionHooksForTesting,
    super.exportHooksForTesting,
    super.admissionControllerForTesting,
    super.initialBusyForTesting,
    super.initialStatusMessageForTesting,
    super.onManageKeys,
    super.managedKeyRepositoryForTesting,
    super.credentialPromptForTesting,
    super.publicDownloadServiceForTesting,
  });

  @override
  State<_FileCryptoToolPage> createState() => _FileCryptoToolPageState();
}

class _FileCryptoToolPageState
    extends FileCryptoPageStateBase<_FileCryptoToolPage>
    with
        FileCryptoPageLifecycle<_FileCryptoToolPage>,
        FileCryptoPagePresentationShell<_FileCryptoToolPage>,
        FileCryptoPagePresentationStage<_FileCryptoToolPage>,
        FileCryptoPagePresentationInputs<_FileCryptoToolPage>,
        FileCryptoPagePresentationSource<_FileCryptoToolPage>,
        FileCryptoPagePresentationEncryption<_FileCryptoToolPage>,
        FileCryptoPagePresentationControls<_FileCryptoToolPage>,
        FileCryptoPagePresentationResult<_FileCryptoToolPage>,
        FileCryptoPagePickerIo<_FileCryptoToolPage>,
        FileCryptoPagePublicSource<_FileCryptoToolPage>,
        FileCryptoPageEncryption<_FileCryptoToolPage>,
        FileCryptoPageDecryption<_FileCryptoToolPage>,
        FileCryptoPageResourceExecution<_FileCryptoToolPage>,
        FileCryptoPageOutputExport<_FileCryptoToolPage>,
        FileCryptoPageOutputSharing<_FileCryptoToolPage>,
        FileCryptoPageSession<_FileCryptoToolPage> {
  @override
  ToolboxSecurityWorkAdmissionController get fileCryptoAdmissionController =>
      widget.admissionControllerForTesting ??
      toolboxSecurityWorkAdmissionController;
}
