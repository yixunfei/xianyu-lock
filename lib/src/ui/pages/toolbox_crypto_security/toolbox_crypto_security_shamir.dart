import '../../features/shamir/shamir_page_base.dart';
import '../../features/shamir/shamir_page_clipboard.dart';
import '../../features/shamir/shamir_page_dependencies.dart';
import '../../features/shamir/shamir_page_inputs.dart';
import '../../features/shamir/shamir_page_lifecycle.dart';
import '../../features/shamir/shamir_page_recover.dart';
import '../../features/shamir/shamir_page_results.dart';
import '../../features/shamir/shamir_page_risks.dart';
import '../../features/shamir/shamir_page_session.dart';
import '../../features/shamir/shamir_page_split.dart';
import '../../features/shamir/shamir_page_stage.dart';
import 'toolbox_security_work_admission.dart';

Widget buildShamirToolPage() => const _ShamirToolPage();

Widget buildShamirToolPageForTesting({
  ShamirSplitWorkerForTesting? splitWorker,
  ShamirRecoverWorkerForTesting? recoverWorker,
  ToolboxSecurityWorkAdmissionController? admissionController,
  VoidCallback? onSplitMaterialized,
  VoidCallback? onRecoverMaterialized,
  NativeCryptoCredentialPrompt? credentialPrompt,
  bool startInRecoverMode = false,
  bool startWithSaltedPassword = false,
  int secretUtf8Limit = ToolboxCryptoExtraService.maxShamirSecretBytes,
  int passwordUtf8Limit = ToolboxCryptoExtraService.maxShamirPasswordUtf8Bytes,
  int saltUtf8Limit = ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes,
  int shareTextCharacterLimit =
      ToolboxCryptoExtraService.maxShamirShareTextCharacters,
  int shareLineLimit = ToolboxCryptoExtraService.maxShamirRecoveryInputLines,
}) {
  if (secretUtf8Limit <= 0 ||
      secretUtf8Limit > ToolboxCryptoExtraService.maxShamirSecretBytes) {
    throw ArgumentError.value(secretUtf8Limit, 'secretUtf8Limit');
  }
  if (passwordUtf8Limit <= 0 ||
      passwordUtf8Limit >
          ToolboxCryptoExtraService.maxShamirPasswordUtf8Bytes) {
    throw ArgumentError.value(passwordUtf8Limit, 'passwordUtf8Limit');
  }
  if (saltUtf8Limit <= 0 ||
      saltUtf8Limit > ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes) {
    throw ArgumentError.value(saltUtf8Limit, 'saltUtf8Limit');
  }
  if (shareTextCharacterLimit <= 0 ||
      shareTextCharacterLimit >
          ToolboxCryptoExtraService.maxShamirShareTextCharacters) {
    throw ArgumentError.value(
      shareTextCharacterLimit,
      'shareTextCharacterLimit',
    );
  }
  if (shareLineLimit <= 0 ||
      shareLineLimit > ToolboxCryptoExtraService.maxShamirRecoveryInputLines) {
    throw ArgumentError.value(shareLineLimit, 'shareLineLimit');
  }
  return _ShamirToolPage(
    splitWorkerForTesting: splitWorker,
    recoverWorkerForTesting: recoverWorker,
    admissionControllerForTesting: admissionController,
    onSplitMaterializedForTesting: onSplitMaterialized,
    onRecoverMaterializedForTesting: onRecoverMaterialized,
    credentialPromptForTesting: credentialPrompt,
    initialMode: startInRecoverMode ? ShamirMode.recover : ShamirMode.split,
    initialSplitSource: startWithSaltedPassword
        ? ShamirSplitSource.saltedPassword
        : ShamirSplitSource.text,
    secretUtf8Limit: secretUtf8Limit,
    passwordUtf8Limit: passwordUtf8Limit,
    saltUtf8Limit: saltUtf8Limit,
    shareTextCharacterLimit: shareTextCharacterLimit,
    shareLineLimit: shareLineLimit,
  );
}

class _ShamirToolPage extends ShamirPageConfig {
  const _ShamirToolPage({
    super.splitWorkerForTesting,
    super.recoverWorkerForTesting,
    super.admissionControllerForTesting,
    super.onSplitMaterializedForTesting,
    super.onRecoverMaterializedForTesting,
    super.credentialPromptForTesting,
    super.initialMode,
    super.initialSplitSource,
    super.secretUtf8Limit,
    super.passwordUtf8Limit,
    super.saltUtf8Limit,
    super.shareTextCharacterLimit,
    super.shareLineLimit,
  });

  @override
  ToolboxSecurityWorkAdmissionController get shamirAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_ShamirToolPage> createState() => _ShamirToolPageState();
}

class _ShamirToolPageState extends ShamirPageStateBase<_ShamirToolPage>
    with
        ShamirPageLifecycle<_ShamirToolPage>,
        ShamirPageStage<_ShamirToolPage>,
        ShamirPageInputs<_ShamirToolPage>,
        ShamirPageResults<_ShamirToolPage>,
        ShamirPageSplit<_ShamirToolPage>,
        ShamirPageRecover<_ShamirToolPage>,
        ShamirPageRisks<_ShamirToolPage>,
        ShamirPageClipboard<_ShamirToolPage>,
        ShamirPageSession<_ShamirToolPage> {}
