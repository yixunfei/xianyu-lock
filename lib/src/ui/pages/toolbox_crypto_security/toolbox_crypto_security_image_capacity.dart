import '../../features/image_capacity/image_capacity_page_base.dart';
import '../../features/image_capacity/image_capacity_page_config.dart';
import '../../features/image_capacity/image_capacity_page_dependencies.dart';
import '../../features/image_capacity/image_capacity_page_lifecycle.dart';
import '../../features/image_capacity/image_capacity_page_picker.dart';
import '../../features/image_capacity/image_capacity_page_result.dart';
import '../../features/image_capacity/image_capacity_page_save.dart';
import '../../features/image_capacity/image_capacity_page_session.dart';
import '../../features/image_capacity/image_capacity_page_stage.dart';
import '../../features/image_capacity/image_capacity_page_upscale.dart';
import '../../features/image_capacity/image_capacity_page_utilities.dart';
import 'toolbox_security_work_admission.dart';

Widget buildImageCapacityToolPage() => const _ImageCapacityToolPage();

Widget buildImageCapacityToolPageForTesting({
  ImageUpscaleOwnedSourceForTesting? initialSource,
  ImageUpscaleSettingsForTesting? initialSettings,
  ToolboxSecurityWorkAdmissionController? admissionController,
  ImageUpscaleWorkerForTesting? worker,
  CryptoPlatformFilesPickerForTesting? platformPicker,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration pickerAdoptionTimeout = const Duration(seconds: 10),
  CryptoSavePickerForTesting? savePicker,
  CryptoLocalSaveForTesting? localSave,
  bool? platformWritesSaveBytes,
  bool? webDownload,
  Duration savePickerTimeout = const Duration(seconds: 60),
  Duration saveAdoptionTimeout = const Duration(seconds: 10),
  ImageUpscalePreviewDecoderForTesting? previewDecoder,
  ImageUpscaleAdmissionHooksForTesting? admissionHooks,
}) {
  return _ImageCapacityToolPage(
    initialSourceForTesting: initialSource,
    initialSettingsForTesting: initialSettings,
    admissionControllerForTesting: admissionController,
    workerForTesting: worker,
    platformPickerForTesting: platformPicker,
    pickerTimeoutForTesting: pickerTimeout,
    pickerAdoptionTimeoutForTesting: pickerAdoptionTimeout,
    savePickerForTesting: savePicker,
    localSaveForTesting: localSave,
    platformWritesSaveBytesForTesting: platformWritesSaveBytes,
    webDownloadForTesting: webDownload,
    savePickerTimeoutForTesting: savePickerTimeout,
    saveAdoptionTimeoutForTesting: saveAdoptionTimeout,
    previewDecoderForTesting: previewDecoder,
    admissionHooksForTesting: admissionHooks,
  );
}

class _ImageCapacityToolPage extends ImageCapacityPageConfig {
  const _ImageCapacityToolPage({
    super.initialSourceForTesting,
    super.initialSettingsForTesting,
    super.admissionControllerForTesting,
    super.workerForTesting,
    super.platformPickerForTesting,
    super.pickerTimeoutForTesting,
    super.pickerAdoptionTimeoutForTesting,
    super.savePickerForTesting,
    super.localSaveForTesting,
    super.platformWritesSaveBytesForTesting,
    super.webDownloadForTesting,
    super.savePickerTimeoutForTesting,
    super.saveAdoptionTimeoutForTesting,
    super.previewDecoderForTesting,
    super.admissionHooksForTesting,
  });

  @override
  ToolboxSecurityWorkAdmissionController get imageCapacityAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_ImageCapacityToolPage> createState() => _ImageCapacityToolPageState();
}

class _ImageCapacityToolPageState
    extends ImageCapacityPageStateBase<_ImageCapacityToolPage>
    with
        ImageCapacityPageLifecycle<_ImageCapacityToolPage>,
        ImageCapacityPageStage<_ImageCapacityToolPage>,
        ImageCapacityPageConfigPresentation<_ImageCapacityToolPage>,
        ImageCapacityPageResultPresentation<_ImageCapacityToolPage>,
        ImageCapacityPagePicker<_ImageCapacityToolPage>,
        ImageCapacityPageUpscale<_ImageCapacityToolPage>,
        ImageCapacityPageSave<_ImageCapacityToolPage>,
        ImageCapacityPageSession<_ImageCapacityToolPage>,
        ImageCapacityPageUtilities<_ImageCapacityToolPage> {}
