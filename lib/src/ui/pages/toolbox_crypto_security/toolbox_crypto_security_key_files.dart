import '../../features/key_files/key_files_page_base.dart';
import '../../features/key_files/key_files_page_combine.dart';
import '../../features/key_files/key_files_page_dependencies.dart';
import '../../features/key_files/key_files_page_derivation.dart';
import '../../features/key_files/key_files_page_export.dart';
import '../../features/key_files/key_files_page_inputs.dart';
import '../../features/key_files/key_files_page_lifecycle.dart';
import '../../features/key_files/key_files_page_random.dart';
import '../../features/key_files/key_files_page_result.dart';
import '../../features/key_files/key_files_page_result_state.dart';
import '../../features/key_files/key_files_page_risks.dart';
import '../../features/key_files/key_files_page_session.dart';
import '../../features/key_files/key_files_page_stage.dart';
import 'toolbox_security_work_admission.dart';

Widget buildKeyFileManagerPage() => const _KeyFileManagerPage();

Widget buildKeyFileManagerPageForTesting({
  KeyFileDeriveWorkerForTesting? deriveWorker,
  bool initiallyPassphraseMode = false,
  bool initiallyCombineMode = false,
  ToolboxCryptoStrength initialStrength = ToolboxCryptoStrength.standard,
  int? confirmedLength,
  bool skipExport = false,
  ToolboxSecurityWorkAdmissionController? admissionController,
  CryptoKeyFilePickerForTesting? keyFilePicker,
  NativeCryptoCredentialPrompt? credentialPrompt,
}) {
  if (initiallyPassphraseMode && initiallyCombineMode) {
    throw ArgumentError('Key-file manager cannot start in two modes at once.');
  }
  if (confirmedLength != null &&
      (confirmedLength < ToolboxCryptoService.minKeyFileBytes ||
          confirmedLength > ToolboxCryptoService.maxKeyFileBytes)) {
    throw ArgumentError.value(confirmedLength, 'confirmedLength');
  }
  return _KeyFileManagerPage(
    deriveWorkerForTesting: deriveWorker,
    initiallyPassphraseMode: initiallyPassphraseMode,
    initiallyCombineMode: initiallyCombineMode,
    initialStrength: initialStrength,
    confirmedLengthForTesting: confirmedLength,
    skipExportForTesting: skipExport,
    admissionControllerForTesting: admissionController,
    keyFilePickerForTesting: keyFilePicker,
    credentialPromptForTesting: credentialPrompt,
  );
}

class _KeyFileManagerPage extends KeyFilesPageConfig {
  const _KeyFileManagerPage({
    super.deriveWorkerForTesting,
    super.initiallyPassphraseMode,
    super.initiallyCombineMode,
    super.initialStrength,
    super.confirmedLengthForTesting,
    super.skipExportForTesting,
    super.admissionControllerForTesting,
    super.keyFilePickerForTesting,
    super.credentialPromptForTesting,
  });

  @override
  ToolboxSecurityWorkAdmissionController get keyFilesAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_KeyFileManagerPage> createState() => _KeyFileManagerPageState();
}

class _KeyFileManagerPageState
    extends KeyFilesPageStateBase<_KeyFileManagerPage>
    with
        KeyFilesPageLifecycle<_KeyFileManagerPage>,
        KeyFilesPageStage<_KeyFileManagerPage>,
        KeyFilesPageInputs<_KeyFileManagerPage>,
        KeyFilesPageResult<_KeyFileManagerPage>,
        KeyFilesPageRandom<_KeyFileManagerPage>,
        KeyFilesPageDerivation<_KeyFileManagerPage>,
        KeyFilesPageCombine<_KeyFileManagerPage>,
        KeyFilesPageExport<_KeyFileManagerPage>,
        KeyFilesPageResultState<_KeyFileManagerPage>,
        KeyFilesPageRisks<_KeyFileManagerPage>,
        KeyFilesPageSession<_KeyFileManagerPage> {}
