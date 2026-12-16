import 'shamir_page_contracts.dart';
import 'shamir_page_dependencies.dart';

export 'shamir_page_contracts.dart';

const Color shamirAccent = Color(0xFF7A4E86);

@internal
abstract class ShamirPageConfig extends StatefulWidget {
  const ShamirPageConfig({
    this.splitWorkerForTesting,
    this.recoverWorkerForTesting,
    this.admissionControllerForTesting,
    this.onSplitMaterializedForTesting,
    this.onRecoverMaterializedForTesting,
    this.credentialPromptForTesting,
    this.initialMode = ShamirMode.split,
    this.initialSplitSource = ShamirSplitSource.text,
    this.secretUtf8Limit = ToolboxCryptoExtraService.maxShamirSecretBytes,
    this.passwordUtf8Limit =
        ToolboxCryptoExtraService.maxShamirPasswordUtf8Bytes,
    this.saltUtf8Limit = ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes,
    this.shareTextCharacterLimit =
        ToolboxCryptoExtraService.maxShamirShareTextCharacters,
    this.shareLineLimit = ToolboxCryptoExtraService.maxShamirRecoveryInputLines,
    super.key,
  });

  final ShamirSplitWorkerForTesting? splitWorkerForTesting;
  final ShamirRecoverWorkerForTesting? recoverWorkerForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final VoidCallback? onSplitMaterializedForTesting;
  final VoidCallback? onRecoverMaterializedForTesting;
  final NativeCryptoCredentialPrompt? credentialPromptForTesting;
  final ShamirMode initialMode;
  final ShamirSplitSource initialSplitSource;
  final int secretUtf8Limit;
  final int passwordUtf8Limit;
  final int saltUtf8Limit;
  final int shareTextCharacterLimit;
  final int shareLineLimit;

  ToolboxSecurityWorkAdmissionController get shamirAdmissionController;
}

abstract interface class ShamirPageOperations {
  void shamirClearSensitiveStateForBoundary();

  Widget shamirBuildStageCard(BuildContext context);

  String shamirStageSubtitle(BuildContext context);

  Widget shamirBuildModePanel(BuildContext context);

  Widget shamirBuildSplitPanel(BuildContext context);

  Widget shamirBuildRecoverPanel(BuildContext context);

  Widget shamirBuildActionButton(BuildContext context);

  Widget shamirBuildResultPanel(BuildContext context);

  Widget shamirBuildSplitResult(
    BuildContext context,
    ToolboxCryptoShamirSplitResult result,
  );

  Widget shamirBuildShareItem(
    BuildContext context,
    ToolboxCryptoShamirShare share,
  );

  Widget shamirBuildRecoverResult(
    BuildContext context,
    ToolboxCryptoShamirRecoverResult result,
  );

  void shamirCancelActiveShamirAdmission();

  void shamirRequireShamirWorkCurrent({
    required int operationToken,
    required int inputRevision,
    required bool recovering,
    required ToolboxSecurityWorkCancellationToken cancellationToken,
  });

  Future<void> shamirSplit();

  Future<void> shamirRecover();

  Future<bool> shamirConfirmShamirRisks({
    required bool weakSecret,
    required int threshold,
    required int shareCount,
  });

  void shamirValidateSplitWorkerResult(ShamirSplitWorkerResult workerResult);

  void shamirWipeSplitWorkerResult(ShamirSplitWorkerResult workerResult);

  void shamirWipeResultBuffers();

  Future<void> shamirCopyAllShares(ToolboxCryptoShamirSplitResult result);

  Future<void> shamirCopyText(String text, {required String actionKey});

  Future<bool> shamirConfirmShamirClipboardRisk({
    required String actionKey,
    bool combinesShares = false,
  });

  Future<void> shamirCopyTextAfterConfirmation(String text);

  void shamirSetError(String key, Object error);

  String shamirFriendlyShamirError(Object error);

  void shamirRefreshSalt();

  void shamirHandleSplitInputChanged(String _);

  void shamirHandleRecoverInputChanged(String _);

  void shamirResetSplitState();
}

@internal
abstract class ShamirPageStateBase<TConfig extends ShamirPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements ShamirPageOperations {
  final TextEditingController shamirSecretController = TextEditingController();
  final TextEditingController shamirSaltController = TextEditingController(
    text: ToolboxCryptoExtraService.generateSaltText(),
  );
  final TextEditingController shamirThresholdController = TextEditingController(
    text: '3',
  );
  final TextEditingController shamirShareCountController =
      TextEditingController(text: '5');
  final TextEditingController shamirSharesController = TextEditingController();

  final SensitiveClipboardCoordinator shamirClipboardClearer =
      SensitiveClipboardCoordinator();
  final ToolboxNativePromptInteractionCoordinator
  shamirNativePromptCoordinator = ToolboxNativePromptInteractionCoordinator();
  final ToolboxNativePromptSoftBoundaryGuard shamirNativePromptBoundaryGuard =
      ToolboxNativePromptSoftBoundaryGuard();
  late final NativeCryptoCredentialCoordinator shamirCredential =
      NativeCryptoCredentialCoordinator(
        promptInteractionCoordinator: shamirNativePromptCoordinator,
        promptForTesting: widget.credentialPromptForTesting,
      );
  final NativeCredentialInputController shamirCredentialInput =
      NativeCredentialInputController();
  ShamirMode shamirMode = ShamirMode.split;
  ShamirSplitSource shamirSplitSource = ShamirSplitSource.text;
  ToolboxCryptoShamirSplitResult? shamirSplitResult;
  ToolboxCryptoShamirRecoverResult? shamirRecoverResult;
  String? shamirRecoverDisplay;
  String? shamirSaltedDefinitionFingerprint;
  String? shamirStatusMessage;
  String? shamirError;
  bool shamirShowTextSecret = false;
  bool shamirShowShares = false;
  bool shamirShowRecoveredSecret = false;
  bool shamirBusy = false;
  bool shamirConfirmNewCredentials = false;
  int shamirOperationToken = 0;
  int shamirSplitInputRevision = 0;
  int shamirRecoverInputRevision = 0;
  ToolboxSecurityWorkCancellationToken? shamirActiveShamirAdmissionCancellation;

  ToolboxSecurityWorkAdmissionController get shamirAdmissionController =>
      widget.shamirAdmissionController;
}
