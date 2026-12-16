import '../../features/hmac/hmac_page_base.dart';
import '../../features/hmac/hmac_page_calculation.dart';
import '../../features/hmac/hmac_page_clipboard.dart';
import '../../features/hmac/hmac_page_config.dart';
import '../../features/hmac/hmac_page_dependencies.dart';
import '../../features/hmac/hmac_page_input.dart';
import '../../features/hmac/hmac_page_lifecycle.dart';
import '../../features/hmac/hmac_page_picker.dart';
import '../../features/hmac/hmac_page_result.dart';
import '../../features/hmac/hmac_page_session.dart';
import '../../features/hmac/hmac_page_stage.dart';
import 'toolbox_security_work_admission.dart';

Widget buildHmacToolPage() => const _HmacToolPage();

Widget buildHmacToolPageForTesting({
  ToolboxHmacWorkerForTesting? worker,
  ToolboxHmacFilePickerForTesting? filePicker,
  Duration filePickerTimeout = cryptoKeyFilePickerTimeout,
  Duration filePickerAdoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
  ToolboxSecurityWorkAdmissionController? admissionController,
  HmacAdmissionHooksForTesting? admissionHooks,
}) => _HmacToolPage(
  workerForTesting: worker,
  filePickerForTesting: filePicker,
  filePickerTimeoutForTesting: filePickerTimeout,
  filePickerAdoptionTimeoutForTesting: filePickerAdoptionTimeout,
  admissionControllerForTesting: admissionController,
  admissionHooksForTesting: admissionHooks,
);

class _HmacToolPage extends HmacPageConfig {
  const _HmacToolPage({
    super.workerForTesting,
    super.filePickerForTesting,
    super.filePickerTimeoutForTesting,
    super.filePickerAdoptionTimeoutForTesting,
    super.admissionControllerForTesting,
    super.admissionHooksForTesting,
  });

  @override
  ToolboxSecurityWorkAdmissionController get hmacAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_HmacToolPage> createState() => _HmacToolPageState();
}

class _HmacToolPageState extends HmacPageStateBase<_HmacToolPage>
    with
        HmacPageLifecycle<_HmacToolPage>,
        HmacPageStage<_HmacToolPage>,
        HmacPageInput<_HmacToolPage>,
        HmacPageConfigPresentation<_HmacToolPage>,
        HmacPageResult<_HmacToolPage>,
        HmacPagePicker<_HmacToolPage>,
        HmacPageCalculation<_HmacToolPage>,
        HmacPageClipboard<_HmacToolPage>,
        HmacPageSession<_HmacToolPage> {}
