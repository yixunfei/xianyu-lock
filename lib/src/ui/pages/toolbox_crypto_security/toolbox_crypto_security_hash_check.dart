import '../../features/hash_check/hash_check_page_algorithm.dart';
import '../../features/hash_check/hash_check_page_base.dart';
import '../../features/hash_check/hash_check_page_calculation.dart';
import '../../features/hash_check/hash_check_page_clipboard.dart';
import '../../features/hash_check/hash_check_page_dependencies.dart';
import '../../features/hash_check/hash_check_page_input.dart';
import '../../features/hash_check/hash_check_page_lifecycle.dart';
import '../../features/hash_check/hash_check_page_picker.dart';
import '../../features/hash_check/hash_check_page_result.dart';
import '../../features/hash_check/hash_check_page_session.dart';
import '../../features/hash_check/hash_check_page_stage.dart';
import '../../features/hash_check/hash_check_page_warning.dart';
import 'toolbox_security_work_admission.dart';

Widget buildHashCheckToolPage({bool file = false}) =>
    _HashCheckToolPage(file: file);

Widget buildHashCheckToolPageForTesting({
  ToolboxCryptoHashStreamService? service,
  HashCheckFilePickerForTesting? filePicker,
  ToolboxSecurityWorkAdmissionController? admissionController,
  HashCheckAdmissionHooksForTesting? admissionHooks,
  int textUtf8Limit = hashCheckMaxTextUtf8Bytes,
  int expectedDigestUtf8Limit = hashCheckMaxExpectedDigestUtf8Bytes,
  Duration pickerTimeout = cryptoKeyFilePickerTimeout,
  Duration pickerAdoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
}) {
  if (textUtf8Limit <= 0 || textUtf8Limit > hashCheckMaxTextUtf8Bytes) {
    throw ArgumentError.value(textUtf8Limit, 'textUtf8Limit');
  }
  if (expectedDigestUtf8Limit <= 0 ||
      expectedDigestUtf8Limit > hashCheckMaxExpectedDigestUtf8Bytes) {
    throw ArgumentError.value(
      expectedDigestUtf8Limit,
      'expectedDigestUtf8Limit',
    );
  }
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(pickerTimeout, 'pickerTimeout');
  }
  if (pickerAdoptionTimeout <= Duration.zero ||
      pickerAdoptionTimeout > cryptoKeyFilePickerTimeout) {
    throw ArgumentError.value(pickerAdoptionTimeout, 'pickerAdoptionTimeout');
  }
  return _HashCheckToolPage(
    service: service,
    filePicker: filePicker,
    admissionControllerForTesting: admissionController,
    admissionHooksForTesting: admissionHooks,
    textUtf8Limit: textUtf8Limit,
    expectedDigestUtf8Limit: expectedDigestUtf8Limit,
    pickerTimeoutForTesting: pickerTimeout,
    pickerAdoptionTimeoutForTesting: pickerAdoptionTimeout,
  );
}

class _HashCheckToolPage extends HashCheckPageConfig {
  const _HashCheckToolPage({
    super.service,
    super.file,
    super.filePicker,
    super.admissionControllerForTesting,
    super.admissionHooksForTesting,
    super.textUtf8Limit,
    super.expectedDigestUtf8Limit,
    super.pickerTimeoutForTesting,
    super.pickerAdoptionTimeoutForTesting,
  });

  @override
  ToolboxSecurityWorkAdmissionController get hashCheckAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_HashCheckToolPage> createState() => _HashCheckToolPageState();
}

class _HashCheckToolPageState extends HashCheckPageStateBase<_HashCheckToolPage>
    with
        HashCheckPageLifecycle<_HashCheckToolPage>,
        HashCheckPageStage<_HashCheckToolPage>,
        HashCheckPageInput<_HashCheckToolPage>,
        HashCheckPageAlgorithm<_HashCheckToolPage>,
        HashCheckPageResult<_HashCheckToolPage>,
        HashCheckPagePicker<_HashCheckToolPage>,
        HashCheckPageCalculation<_HashCheckToolPage>,
        HashCheckPageWarning<_HashCheckToolPage>,
        HashCheckPageClipboard<_HashCheckToolPage>,
        HashCheckPageSession<_HashCheckToolPage> {}
