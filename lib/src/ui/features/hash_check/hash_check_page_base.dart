import 'hash_check_page_contracts.dart';
import 'hash_check_page_dependencies.dart';

export 'hash_check_page_contracts.dart';

@internal
abstract class HashCheckPageConfig extends StatefulWidget {
  const HashCheckPageConfig({
    this.service,
    this.file = false,
    this.filePicker,
    this.admissionControllerForTesting,
    this.admissionHooksForTesting,
    this.textUtf8Limit = hashCheckMaxTextUtf8Bytes,
    this.expectedDigestUtf8Limit = hashCheckMaxExpectedDigestUtf8Bytes,
    this.pickerTimeoutForTesting = cryptoKeyFilePickerTimeout,
    this.pickerAdoptionTimeoutForTesting = cryptoKeyFilePickerAdoptionTimeout,
    super.key,
  });

  final bool file;
  final ToolboxCryptoHashStreamService? service;
  final HashCheckFilePickerForTesting? filePicker;
  final ToolboxSecurityWorkAdmissionController? admissionControllerForTesting;
  final HashCheckAdmissionHooksForTesting? admissionHooksForTesting;
  final int textUtf8Limit;
  final int expectedDigestUtf8Limit;
  final Duration pickerTimeoutForTesting;
  final Duration pickerAdoptionTimeoutForTesting;

  ToolboxSecurityWorkAdmissionController get hashCheckAdmissionController;
}

abstract interface class HashCheckPageOperations {
  Widget hashCheckBuildStageCard(BuildContext context);

  Widget hashCheckBuildStatusBlock(BuildContext context, Color accent);

  Widget hashCheckBuildInputPanel(BuildContext context);

  Widget hashCheckBuildFilePicker(BuildContext context);

  Widget hashCheckBuildAlgorithmPanel(BuildContext context);

  Widget hashCheckBuildComparePanel(BuildContext context);

  Widget hashCheckBuildActionPanel(BuildContext context);

  Widget hashCheckBuildResultPanel(BuildContext context);

  Future<void> hashCheckPickFile();

  Future<void> hashCheckCalculateHash();

  Future<bool> hashCheckConfirmCollisionUnsafeHash();

  bool? hashCheckCompareResult(ToolboxCryptoStreamHashResult result);

  Future<void> hashCheckCopyText(String text);

  void hashCheckSetError(
    String key,
    Object error, {
    required int operationEpoch,
  });

  void hashCheckClearFile();

  void hashCheckClearResult();

  void hashCheckCancelHash();

  void hashCheckCancelActiveOperation();

  void hashCheckInvalidateActiveOperation();

  void hashCheckHandleTextChanged(String value);

  bool hashCheckIsOperationCurrent(int operationEpoch);

  void hashCheckClearSensitiveStateForBoundary();

  String hashCheckHashErrorText(Object error);

  bool get hashCheckUsesCollisionUnsafeHash;
}

@internal
abstract class HashCheckPageStateBase<TConfig extends HashCheckPageConfig>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements HashCheckPageOperations {
  final TextEditingController hashCheckTextController = TextEditingController();
  final TextEditingController hashCheckExpectedController =
      TextEditingController();
  final SensitiveClipboardCoordinator hashCheckClipboardClearer =
      SensitiveClipboardCoordinator();
  final SensitiveUiOperationEpoch hashCheckOperationEpoch =
      SensitiveUiOperationEpoch();
  late final ToolboxPickerInteractionCoordinator
  hashCheckFilePickerCoordinator = createCryptoPickerInteractionCoordinator(
    onFocusRecovered: hashCheckOperationEpoch.restorePickerFocus,
  );
  final ToolboxPickerSoftBoundaryGuard hashCheckPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  late final ToolboxCryptoHashStreamService hashCheckService;

  HashInputMode hashCheckMode = HashInputMode.text;
  ToolboxCryptoStreamHashAlgorithm hashCheckAlgorithm =
      ToolboxCryptoStreamHashAlgorithm.sha256;
  HashPickedFile? hashCheckPickedFile;
  ToolboxCryptoStreamHashResult? hashCheckResult;
  String? hashCheckStatusMessage;
  String? hashCheckError;
  bool hashCheckBusy = false;
  ToolboxCryptoHashCancellationToken? hashCheckActiveCancellation;
  ToolboxSecurityWorkCancellationToken? hashCheckActiveHashAdmission;
  int hashCheckTextUtf8Bytes = 0;
  bool hashCheckTextUtf8ExceedsLimit = false;
  bool hashCheckTextUtf8SizeExact = true;

  ToolboxSecurityWorkAdmissionController get hashCheckAdmissionController =>
      widget.hashCheckAdmissionController;
}
