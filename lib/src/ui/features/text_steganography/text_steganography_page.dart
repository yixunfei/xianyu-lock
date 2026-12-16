import 'text_steganography_page_actions.dart';
import 'text_steganography_page_base.dart';
import 'text_steganography_page_dependencies.dart';
import 'text_steganography_page_lifecycle.dart';
import 'text_steganography_page_presentation.dart';

export 'text_steganography_secret_interactor.dart';

/// Standalone text-steganography surface.
///
/// Production uses the frozen passphrase-to-protected-key policy. Tests and
/// alternate hosts may inject a different reviewed protected-key provider.
final class TextSteganographyPage extends TextSteganographyPageConfig {
  const TextSteganographyPage({
    super.initialPublicIdentity,
    super.onExchangeReturn,
    super.initiallyDecode,
    super.keyProvider,
    super.sessionFactory,
    super.carrierImporter,
    super.carrierTextImporter,
    super.admissionPlanner,
    super.initialProfile,
    super.initialPoolBudget,
    super.controllerForTesting,
    super.secretInteractorForTesting,
    super.secureSecretService,
    super.outputWriterForTesting,
    super.openPickerForTesting,
    super.savePickerForTesting,
    super.openPickerTimeout,
    super.openPickerAdoptionTimeout,
    super.savePickerTimeout,
    super.savePickerAdoptionTimeout,
    super.showPageHeader,
    super.key,
  });

  @override
  State<TextSteganographyPage> createState() => _TextSteganographyPageState();
}

final class _TextSteganographyPageState
    extends TextSteganographyPageStateBase<TextSteganographyPage>
    with
        TextSteganographyPageLifecycle<TextSteganographyPage>,
        TextSteganographyPageActions<TextSteganographyPage>,
        TextSteganographyPagePresentation<TextSteganographyPage>,
        TextSteganographyCarrierPresentation<TextSteganographyPage>,
        TextSteganographyResultPresentation<TextSteganographyPage> {}
