import 'text_steganography_page_copy.dart';
import 'text_steganography_page_dependencies.dart';
import 'text_steganography_secret_interactor.dart';
import '../../../features/secure_communication/application/secure_communication_exchange.dart';

abstract class TextSteganographyPageConfig extends StatefulWidget {
  const TextSteganographyPageConfig({
    this.initialPublicIdentity,
    this.onExchangeReturn,
    this.initiallyDecode = false,
    this.keyProvider,
    this.sessionFactory = const NativeTextSteganographySessionFactory(),
    this.carrierImporter = const StreamingTextSteganographyCarrierImporter(),
    this.carrierTextImporter =
        const BoundedTextSteganographyCarrierTextImporter(),
    this.admissionPlanner =
        const DeterministicTextSteganographyCarrierAdmissionPlanner(),
    this.initialProfile = TextSteganographyProfileId.defaultForPublicLongform,
    this.initialPoolBudget = TextSteganographyCarrierPoolBudget.defaultBudget,
    this.controllerForTesting,
    this.secretInteractorForTesting,
    this.secureSecretService,
    this.outputWriterForTesting,
    this.openPickerForTesting,
    this.savePickerForTesting,
    this.openPickerTimeout = cryptoKeyFilePickerTimeout,
    this.openPickerAdoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
    this.savePickerTimeout = cryptoKeyFilePickerTimeout,
    this.savePickerAdoptionTimeout = cryptoKeyFilePickerAdoptionTimeout,
    this.showPageHeader = true,
    super.key,
  }) : assert(openPickerTimeout > Duration.zero),
       assert(openPickerAdoptionTimeout > Duration.zero),
       assert(savePickerTimeout > Duration.zero),
       assert(savePickerAdoptionTimeout > Duration.zero);

  final TextSteganographyKeyProvider? keyProvider;
  final SecureCommunicationPublicIdentity? initialPublicIdentity;
  final ValueChanged<SecureCommunicationExchangePayload>? onExchangeReturn;
  final bool initiallyDecode;
  final TextSteganographySessionFactory sessionFactory;
  final TextSteganographyCarrierImporter carrierImporter;
  final TextSteganographyCarrierTextImporter carrierTextImporter;
  final TextSteganographyCarrierAdmissionPlanner admissionPlanner;
  final TextSteganographyProfileId initialProfile;
  final TextSteganographyCarrierPoolBudget initialPoolBudget;
  final TextSteganographyController? controllerForTesting;
  final TextSteganographySecretInteractor? secretInteractorForTesting;
  final ToolboxSecureSecretService? secureSecretService;
  final TextSteganographyPublicOutputWriter? outputWriterForTesting;
  final CryptoPlatformFilesPickerForTesting? openPickerForTesting;
  final CryptoSavePathPickerForTesting? savePickerForTesting;
  final Duration openPickerTimeout;
  final Duration openPickerAdoptionTimeout;
  final Duration savePickerTimeout;
  final Duration savePickerAdoptionTimeout;
  final bool showPageHeader;
}

enum TextSteganographyCarrierInputMode { file, text }

abstract interface class TextSteganographyPageOperations {
  Widget textSteganographyBuildWorkflow(BuildContext context);

  Widget textSteganographyBuildCarrierImport(BuildContext context);

  Widget textSteganographyBuildActions(BuildContext context);

  Widget textSteganographyBuildEvidence(BuildContext context);

  Future<void> textSteganographyPickCarriers();

  Future<void> textSteganographyImportCarrierText();

  Future<void> textSteganographyEncode();

  Future<void> textSteganographyDecode();

  Future<void> textSteganographyReveal();

  Future<void> textSteganographySave();

  void textSteganographySetMode(TextSteganographyMode mode);

  void textSteganographySetBucket(TextSteganographyBucket bucket);

  void textSteganographySetProfile(TextSteganographyProfileId profile);

  void textSteganographySetCarrierInputMode(
    TextSteganographyCarrierInputMode mode,
  );

  void textSteganographySetPoolBudget(
    TextSteganographyCarrierPoolBudget budget,
  );

  void textSteganographyCancel();

  void textSteganographyClearCarriers();

  void textSteganographyClearForBoundary();

  void textSteganographySetIssue(TextSteganographyUiIssue? issue);

  bool textSteganographyIsCurrent(int epoch);
}

abstract class TextSteganographyPageStateBase<
  TConfig extends TextSteganographyPageConfig
>
    extends State<TConfig>
    with WidgetsBindingObserver
    implements TextSteganographyPageOperations {
  late final TextSteganographyController textSteganographyController;
  late final TextSteganographySecretInteractor textSteganographySecrets;
  final TextEditingController textSteganographyCarrierTextController =
      TextEditingController();

  final SensitiveUiOperationEpoch textSteganographyOperationEpoch =
      SensitiveUiOperationEpoch();
  final ToolboxPickerInteractionGate textSteganographyPickerGate =
      ToolboxPickerInteractionGate();
  final ToolboxPickerSoftBoundaryGuard textSteganographyPickerBoundaryGuard =
      ToolboxPickerSoftBoundaryGuard();
  final ToolboxNativePromptSoftBoundaryGuard
  textSteganographyPromptBoundaryGuard = ToolboxNativePromptSoftBoundaryGuard();
  final ToolboxExternalOperationDomain textSteganographyExternalDomain =
      ToolboxExternalOperationDomain(
        scope: 'text-steganography',
        allowsConcurrentOperations: false,
      );
  late final ToolboxNativePromptInteractionCoordinator
  textSteganographyPromptCoordinator =
      ToolboxNativePromptInteractionCoordinator(
        operationDomain: textSteganographyExternalDomain,
      );
  late final ToolboxPickerInteractionCoordinator
  textSteganographyOpenPickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        gate: textSteganographyPickerGate,
        operationDomain: textSteganographyExternalDomain,
        onFocusRecovered: textSteganographyOperationEpoch.restorePickerFocus,
      );
  late final ToolboxPickerInteractionCoordinator
  textSteganographySavePickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        gate: textSteganographyPickerGate,
        operationDomain: textSteganographyExternalDomain,
        onFocusRecovered: textSteganographyOperationEpoch.restorePickerFocus,
      );

  TextSteganographyUiIssue? textSteganographyIssue;
  SecureCommunicationPublicIdentity? textSteganographyDecodedIdentity;
  String? get textSteganographyInitialPayload =>
      widget.initialPublicIdentity == null
      ? null
      : SecureCommunicationExchangeCodec.encodePublicIdentityToken(
          widget.initialPublicIdentity!,
        );
  String? textSteganographySavedName;
  bool textSteganographyPromptBusy = false;
  bool textSteganographySaveBusy = false;
  TextSteganographyCarrierInputMode textSteganographyCarrierInputMode =
      TextSteganographyCarrierInputMode.file;
  late TextSteganographyCarrierPoolBudget textSteganographyPoolBudget;

  TextSteganographyPublicState get textSteganographyState =>
      textSteganographyController.state;

  bool get textSteganographyUiBusy =>
      textSteganographyState.isBusy ||
      textSteganographyPromptBusy ||
      textSteganographySaveBusy;

  List<ToolboxPickerInteractionCoordinator>
  get textSteganographyPickerCoordinators =>
      <ToolboxPickerInteractionCoordinator>[
        textSteganographyOpenPickerCoordinator,
        textSteganographySavePickerCoordinator,
      ];

  @override
  void initState() {
    super.initState();
    textSteganographyPoolBudget = widget.initialPoolBudget;
  }
}
