import '../../features/content_media/content_media_page_audio.dart';
import '../../features/content_media/content_media_page_base.dart';
import '../../features/content_media/content_media_page_config_controls.dart';
import '../../features/content_media/content_media_page_config_encryption.dart';
import '../../features/content_media/content_media_page_damage_share.dart';
import '../../features/content_media/content_media_page_decode.dart';
import '../../features/content_media/content_media_page_dependencies.dart';
import '../../features/content_media/content_media_page_encode.dart';
import '../../features/content_media/content_media_page_ingress.dart';
import '../../features/content_media/content_media_page_lifecycle.dart';
import '../../features/content_media/content_media_page_output.dart';
import '../../features/content_media/content_media_page_picker.dart';
import '../../features/content_media/content_media_page_result.dart';
import '../../features/content_media/content_media_page_session.dart';
import '../../features/content_media/content_media_page_source_management.dart';
import '../../features/content_media/content_media_page_stage_overview.dart';
import '../../features/content_media/content_media_page_stage_sources.dart';
import '../../features/content_media/content_media_page_utilities.dart';
import 'toolbox_security_work_admission.dart';

Widget buildContentMediaToolPage({VoidCallback? onManageKeys}) =>
    _ContentMediaToolPage(onManageKeys: onManageKeys);

Widget buildContentMediaToolPageForTesting({
  ContentMediaEncodeWorkerForTesting? encodeWorker,
  ContentMediaDecodeInspectWorkerForTesting? decodeInspectWorker,
  ContentMediaDecodeKdfWorkerForTesting? decodeKdfWorker,
  ContentMediaDamageWorkerForTesting? damageWorker,
  ContentMediaFilePickerForTesting? filePicker,
  ToolboxSecurityWorkAdmissionController? admissionController,
  int textUtf8Limit = contentMediaMaxTextUtf8Bytes,
  int synchronousSizeDisplayCodeUnitLimit =
      contentMediaMaxSynchronousSizeDisplayCodeUnits,
  Duration pickerTimeout = contentMediaPickerInteractionTimeout,
  Duration pickerAdoptionTimeout = contentMediaPickerAdoptionTimeout,
  void Function()? onSizeDisplayExactScan,
  void Function()? onEncodeExactScan,
  VoidCallback? onManageKeys,
  ToolboxAsymmetricKeyRepository? managedKeyRepository,
  NativeCryptoCredentialPrompt? credentialPrompt,
}) {
  if (textUtf8Limit <= 0 || textUtf8Limit > contentMediaMaxTextUtf8Bytes) {
    throw ArgumentError.value(textUtf8Limit, 'textUtf8Limit');
  }
  if (synchronousSizeDisplayCodeUnitLimit <= 0 ||
      synchronousSizeDisplayCodeUnitLimit >
          contentMediaMaxSynchronousSizeDisplayCodeUnits) {
    throw ArgumentError.value(
      synchronousSizeDisplayCodeUnitLimit,
      'synchronousSizeDisplayCodeUnitLimit',
    );
  }
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > contentMediaPickerInteractionTimeout) {
    throw ArgumentError.value(pickerTimeout, 'pickerTimeout');
  }
  if (pickerAdoptionTimeout <= Duration.zero ||
      pickerAdoptionTimeout > contentMediaPickerInteractionTimeout) {
    throw ArgumentError.value(pickerAdoptionTimeout, 'pickerAdoptionTimeout');
  }
  return _ContentMediaToolPage(
    encodeWorkerForTesting: encodeWorker,
    decodeInspectWorkerForTesting: decodeInspectWorker,
    decodeKdfWorkerForTesting: decodeKdfWorker,
    damageWorkerForTesting: damageWorker,
    filePickerForTesting: filePicker,
    admissionControllerForTesting: admissionController,
    textUtf8Limit: textUtf8Limit,
    synchronousSizeDisplayCodeUnitLimit: synchronousSizeDisplayCodeUnitLimit,
    pickerTimeoutForTesting: pickerTimeout,
    pickerAdoptionTimeoutForTesting: pickerAdoptionTimeout,
    onSizeDisplayExactScanForTesting: onSizeDisplayExactScan,
    onEncodeExactScanForTesting: onEncodeExactScan,
    onManageKeys: onManageKeys,
    managedKeyRepositoryForTesting: managedKeyRepository,
    credentialPromptForTesting: credentialPrompt,
  );
}

class _ContentMediaToolPage extends ContentMediaPageConfig {
  const _ContentMediaToolPage({
    super.encodeWorkerForTesting,
    super.decodeInspectWorkerForTesting,
    super.decodeKdfWorkerForTesting,
    super.damageWorkerForTesting,
    super.filePickerForTesting,
    super.admissionControllerForTesting,
    super.textUtf8Limit,
    super.synchronousSizeDisplayCodeUnitLimit,
    super.pickerTimeoutForTesting,
    super.pickerAdoptionTimeoutForTesting,
    super.onSizeDisplayExactScanForTesting,
    super.onEncodeExactScanForTesting,
    super.onManageKeys,
    super.managedKeyRepositoryForTesting,
    super.credentialPromptForTesting,
  });

  @override
  ToolboxSecurityWorkAdmissionController get contentMediaAdmissionController =>
      admissionControllerForTesting ?? toolboxSecurityWorkAdmissionController;

  @override
  State<_ContentMediaToolPage> createState() => _ContentMediaToolPageState();
}

class _ContentMediaToolPageState
    extends ContentMediaPageStateBase<_ContentMediaToolPage>
    with
        ContentMediaPageLifecycle<_ContentMediaToolPage>,
        ContentMediaPagePicker<_ContentMediaToolPage>,
        ContentMediaPageIngress<_ContentMediaToolPage>,
        ContentMediaPageEncode<_ContentMediaToolPage>,
        ContentMediaPageDecode<_ContentMediaToolPage>,
        ContentMediaPageOutput<_ContentMediaToolPage>,
        ContentMediaPageDamageShare<_ContentMediaToolPage>,
        ContentMediaPageAudio<_ContentMediaToolPage>,
        ContentMediaPageSourceManagement<_ContentMediaToolPage>,
        ContentMediaPageSession<_ContentMediaToolPage>,
        ContentMediaPageUtilities<_ContentMediaToolPage>,
        ContentMediaPageConfigEncryption<_ContentMediaToolPage>,
        ContentMediaPageConfigControls<_ContentMediaToolPage>,
        ContentMediaPageStageOverview<_ContentMediaToolPage>,
        ContentMediaPageStageSources<_ContentMediaToolPage>,
        ContentMediaPageResult<_ContentMediaToolPage> {}
