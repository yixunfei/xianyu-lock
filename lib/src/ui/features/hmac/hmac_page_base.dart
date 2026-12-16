import 'hmac_page_contracts.dart';
import 'hmac_page_dependencies.dart';

export 'hmac_page_contracts.dart';

@internal
abstract class HmacPageConfig extends StatefulWidget {
  const HmacPageConfig({
    this.workerForTesting,
    this.filePickerForTesting,
    this.filePickerTimeoutForTesting = cryptoKeyFilePickerTimeout,
    this.filePickerAdoptionTimeoutForTesting =
        cryptoKeyFilePickerAdoptionTimeout,
    this.admissionControllerForTesting,
    this.admissionHooksForTesting,
    super.key,
  });

  final ToolboxHmacWorkerForTesting? workerForTesting;
  final ToolboxHmacFilePickerForTesting? filePickerForTesting;
  final Duration filePickerTimeoutForTesting;
  final Duration filePickerAdoptionTimeoutForTesting;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final HmacAdmissionHooksForTesting? admissionHooksForTesting;

  ToolboxSecurityWorkAdmissionController get hmacAdmissionController;
}

abstract interface class HmacPageOperations {
  Widget hmacBuildStageCard(BuildContext context);

  Widget hmacBuildInputPanel(BuildContext context);

  Widget hmacBuildFilePicker(BuildContext context);

  Widget hmacBuildSecretPanel(BuildContext context);

  Widget hmacBuildAlgorithmPanel(BuildContext context);

  Widget hmacBuildComparePanel(BuildContext context);

  Widget hmacBuildActionButton(BuildContext context);

  Widget hmacBuildResultPanel(BuildContext context);

  Future<void> hmacPickFile();

  Future<void> hmacCalculate();

  Future<void> hmacCopyText(String text);

  void hmacClearFile();

  void hmacClearResult();

  void hmacSetError(String key, Object error, {required int operationEpoch});

  bool hmacIsOperationCurrent(int operationEpoch);

  String hmacFriendlyHmacError(Object error);

  void hmacHandleTextChanged(String value);

  void hmacClearSensitiveStateForBoundary();

  void hmacCancelActiveHmacAdmission();
}

@internal
abstract class HmacPageStateBase<TConfig extends HmacPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements HmacPageOperations {
  final ToolboxCryptoExtraService hmacService = ToolboxCryptoExtraService();
  final TextEditingController hmacTextController = TextEditingController();
  final TextEditingController hmacSecretController = TextEditingController();
  final TextEditingController hmacExpectedController = TextEditingController();
  final SensitiveClipboardCoordinator hmacClipboardClearer =
      SensitiveClipboardCoordinator();
  final SensitiveUiOperationEpoch hmacOperationEpoch =
      SensitiveUiOperationEpoch();
  late final ToolboxPickerInteractionCoordinator hmacFilePickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        onFocusRecovered: hmacOperationEpoch.restorePickerFocus,
      );
  final ToolboxPickerSoftBoundaryGuard hmacPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();

  HmacInputMode hmacMode = HmacInputMode.text;
  ToolboxCryptoHmacAlgorithm hmacAlgorithm = ToolboxCryptoHmacAlgorithm.sha256;
  CryptoPickedFile? hmacPickedFile;
  ToolboxCryptoHmacResult? hmacResult;
  String? hmacStatusMessage;
  String? hmacError;
  bool hmacBusy = false;
  int hmacTextUtf8Bytes = 0;
  bool hmacTextUtf8ExceedsLimit = false;
  bool hmacTextUtf8SizeExact = true;
  ToolboxSecurityWorkCancellationToken? hmacActiveHmacAdmission;

  ToolboxSecurityWorkAdmissionController get hmacAdmissionController =>
      widget.hmacAdmissionController;
}
