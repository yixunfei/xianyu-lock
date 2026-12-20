import 'password_vault_v1_page_dependencies.dart';

typedef PasswordVaultV1PageMutationCoordinator =
    PasswordVaultV1MutationCoordinator<
      PasswordVaultV1Session,
      PasswordVaultV1LocalEntry,
      ToolboxPasswordVaultFileVersion
    >;

typedef PasswordVaultV1PageMutationLease =
    PasswordVaultV1MutationLease<
      PasswordVaultV1Session,
      PasswordVaultV1LocalEntry,
      ToolboxPasswordVaultFileVersion
    >;

typedef PasswordVaultV1PageMutationContext =
    PasswordVaultV1MutationContext<
      PasswordVaultV1Session,
      PasswordVaultV1LocalEntry,
      ToolboxPasswordVaultFileVersion
    >;

/// Internal capability contract shared by the Password Vault page mixins.
///
/// The concrete State remains private to the page library. Feature mixins see
/// only the dependencies and mutable view state they need to collaborate.
@internal
abstract class PasswordVaultV1PageState<TWidget extends StatefulWidget>
    extends State<TWidget> {
  Color get passwordVaultV1Accent;
  int get passwordVaultV1MaximumSecretBytes;
  int get passwordVaultV1MaximumRecipientTransferBytes;
  Duration get passwordVaultV1RevealTtl;

  PasswordVaultV1Store get passwordVaultV1Store;
  ToolboxSecureSecretService get passwordVaultV1SecureSecret;
  SensitiveClipboardCoordinator get passwordVaultV1Clipboard;
  SecureMemoryConsentController get passwordVaultV1Consent;
  AuthenticationAttemptLimiter get passwordVaultV1AttemptLimiter;
  PasswordVaultV1RollbackCoordinator get passwordVaultV1RollbackCoordinator;
  ToolboxNativePromptInteractionCoordinator
  get passwordVaultV1NativePromptCoordinator;
  ToolboxNativePromptSoftBoundaryGuard
  get passwordVaultV1NativePromptBoundaryGuard;
  PasswordVaultV1ImportStager get passwordVaultV1ImportStager;
  PasswordVaultBiometricBindingService get passwordVaultV1BiometricBinding;
  PasswordVaultV1SecuritySettingsStore get passwordVaultV1SecuritySettingsStore;
  PasswordVaultV1RecipientTransferCodec
  get passwordVaultV1RecipientTransferCodec;
  NativePrivateKeyCredentialCoordinator get passwordVaultV1PrivateKeyCredential;
  PasswordVaultV1CommitCoordinator get passwordVaultV1CommitCoordinator;
  PasswordVaultV1CreateOperationCoordinator
  get passwordVaultV1CreateOperationCoordinator;
  PasswordVaultV1ErrorMapper get passwordVaultV1ErrorMapper;
  PasswordVaultV1BiometricIdentityPolicy
  get passwordVaultV1BiometricIdentityPolicy;
  PasswordVaultV1PageMutationCoordinator get passwordVaultV1MutationCoordinator;
  SensitiveUiOperationEpoch get passwordVaultV1OperationEpoch;
  ValueNotifier<bool> get passwordVaultV1SessionActiveNotifier;
  PasswordVaultV1IdleLockController get passwordVaultV1IdleLockController;
  PasswordVaultV1AccessAuthorizationController
  get passwordVaultV1AccessAuthorizationController;
  PasswordVaultV1DataEntrySessionController
  get passwordVaultV1DataEntrySessionController;
  PasswordVaultV1TransferPolicy get passwordVaultV1TransferPolicy;
  ToolboxPickerInteractionCoordinator
  get passwordVaultV1TransferPickerCoordinator;
  ToolboxPickerSoftBoundaryGuard get passwordVaultV1TransferPickerBoundaryGuard;

  List<PasswordVaultV1LocalEntry> get passwordVaultV1Vaults;
  set passwordVaultV1Vaults(List<PasswordVaultV1LocalEntry> value);
  List<PasswordVaultV1CatalogStorageItem> get passwordVaultV1StorageItems;
  set passwordVaultV1StorageItems(
    List<PasswordVaultV1CatalogStorageItem> value,
  );
  Map<String, PasswordVaultBiometricBindingStatus>
  get passwordVaultV1BiometricBindings;
  set passwordVaultV1BiometricBindings(
    Map<String, PasswordVaultBiometricBindingStatus> value,
  );
  List<PasswordVaultV1RecordMetadata> get passwordVaultV1Records;
  set passwordVaultV1Records(List<PasswordVaultV1RecordMetadata> value);
  String get passwordVaultV1RecordQuery;
  set passwordVaultV1RecordQuery(String value);
  PasswordVaultV1RecordSort get passwordVaultV1RecordSort;
  set passwordVaultV1RecordSort(PasswordVaultV1RecordSort value);
  PasswordVaultV1LocalEntry? get passwordVaultV1ActiveEntry;
  set passwordVaultV1ActiveEntry(PasswordVaultV1LocalEntry? value);
  ToolboxPasswordVaultFileVersion? get passwordVaultV1ActiveVersion;
  set passwordVaultV1ActiveVersion(ToolboxPasswordVaultFileVersion? value);
  PasswordVaultV1Session? get passwordVaultV1Session;
  set passwordVaultV1Session(PasswordVaultV1Session? value);
  PasswordVaultV1View? get passwordVaultV1ActiveView;
  set passwordVaultV1ActiveView(PasswordVaultV1View? value);
  PasswordVaultV1KdfParameters get passwordVaultV1ActiveKdf;
  set passwordVaultV1ActiveKdf(PasswordVaultV1KdfParameters value);
  PasswordVaultV1CryptoSuite get passwordVaultV1ActiveCryptoSuite;
  set passwordVaultV1ActiveCryptoSuite(PasswordVaultV1CryptoSuite value);
  PasswordVaultV1SecuritySettings get passwordVaultV1SecuritySettings;
  set passwordVaultV1SecuritySettings(PasswordVaultV1SecuritySettings value);
  bool get passwordVaultV1Loading;
  set passwordVaultV1Loading(bool value);
  bool get passwordVaultV1Busy;
  set passwordVaultV1Busy(bool value);
  int get passwordVaultV1BusyDepth;
  set passwordVaultV1BusyDepth(int value);
  bool get passwordVaultV1Unsupported;
  set passwordVaultV1Unsupported(bool value);
  ToolboxSecureSecretCapabilities? get passwordVaultV1SecureInputFailure;
  set passwordVaultV1SecureInputFailure(ToolboxSecureSecretCapabilities? value);
  bool get passwordVaultV1ConfirmNewEncryptionCredentials;
  set passwordVaultV1ConfirmNewEncryptionCredentials(bool value);
  PasswordVaultBiometricCapability get passwordVaultV1BiometricCapability;
  set passwordVaultV1BiometricCapability(
    PasswordVaultBiometricCapability value,
  );
  PasswordVaultV1RollbackTrust get passwordVaultV1RollbackTrust;
  set passwordVaultV1RollbackTrust(PasswordVaultV1RollbackTrust value);
  PasswordVaultV1UserStatus? get passwordVaultV1LastStatus;
  set passwordVaultV1LastStatus(PasswordVaultV1UserStatus? value);
  String? get passwordVaultV1BusyMessage;
  set passwordVaultV1BusyMessage(String? value);

  bool get passwordVaultV1Unlocked;
  bool get passwordVaultV1DataEntrySessionActive;
  bool get passwordVaultV1ActiveBiometricBindingEnrolled;
  bool get passwordVaultV1BiometricStrongBindingAvailable;
  ToolboxAsymmetricKeyRepository?
  get passwordVaultV1ManagedKeyRepositoryForTesting;
  VoidCallback? get passwordVaultV1OnManageKeys;

  void passwordVaultV1UpdateState(VoidCallback update);
  void passwordVaultV1LockVault({bool silent = false});
  void passwordVaultV1BeginBusy(String messageKey);
  void passwordVaultV1EndBusy();
  void passwordVaultV1ShowError(Object error);
  void passwordVaultV1ShowMessage(
    String key, {
    required PasswordVaultV1StatusKind kind,
    Map<String, Object?>? params,
  });
  void passwordVaultV1ShowUserStatus(PasswordVaultV1UserStatus status);
  void passwordVaultV1ReportUnlocked(PasswordVaultV1RollbackTrust trust);
  void passwordVaultV1ShowLockout(Duration remaining);
  void passwordVaultV1ShowCommitStatuses<TAnchor>(
    PasswordVaultV1CommitResult<TAnchor> result, {
    required String successKey,
    bool includeSuccess = true,
  });

  Future<void> passwordVaultV1LoadVaults();
  Future<void> passwordVaultV1CreateVault();
  Future<void> passwordVaultV1UnlockVault(PasswordVaultV1LocalEntry entry);
  void passwordVaultV1AdoptOpenedSession({
    required PasswordVaultV1OpenResult opened,
    required PasswordVaultV1LocalEntry entry,
    required ToolboxPasswordVaultFileVersion version,
    required PasswordVaultV1KdfParameters kdf,
    required PasswordVaultV1RollbackTrust rollbackTrust,
  });
  Future<CryptoNativeCredentialHandle?> passwordVaultV1PromptCredential({
    required String titleKey,
    required String messageKey,
    String confirmLabelKey = 'toolbox.crypto.password_vault.v1_native_confirm',
    int? maximumUtf8Bytes,
    bool allowEmpty = false,
  });
  Future<CryptoNativeCredentialHandle?>
  passwordVaultV1PromptConfirmedCredential({required bool decoy});
  Future<bool> passwordVaultV1EnsureKdfProtection(
    PasswordVaultV1KdfParameters kdf,
  );
  Widget passwordVaultV1SectionCard({
    required BuildContext context,
    required IconData icon,
    required Widget child,
    String? title,
    String? titleKey,
  });
  String passwordVaultV1ViewLabel(BuildContext context);
  void passwordVaultV1ReportActionResult(
    ToolboxSecureSecretActionResult result,
  );
  Future<bool> passwordVaultV1EnsureCredentialProtection();
  Future<bool> passwordVaultV1AuthorizeRollbackAction({required bool write});
  Future<void> passwordVaultV1ReanchorCurrent();

  Future<Map<String, PasswordVaultBiometricBindingStatus>>
  passwordVaultV1InspectBiometricBindings(
    List<PasswordVaultV1LocalEntry> entries,
  );
  bool passwordVaultV1HasBiometricBinding(PasswordVaultV1LocalEntry entry);
  Future<void> passwordVaultV1PerformBiometricEnrollment(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1Lineage lineage,
    CryptoNativeCredentialHandle credential,
  );
  Future<void> passwordVaultV1RemoveBiometricAfterCredentialCommit(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1Lineage expectedLineage,
  );
  Future<void> passwordVaultV1RemoveDeletedVaultBiometricBinding(
    PasswordVaultV1LocalEntry entry,
  );
  Future<void> passwordVaultV1UnlockVaultWithBiometrics(
    PasswordVaultV1LocalEntry entry,
  );
  Future<void> passwordVaultV1ManageActiveBiometricBinding();
  Future<bool?> passwordVaultV1AuthorizeSecretAccessWithBiometrics({
    required PasswordVaultV1Session session,
    required PasswordVaultV1LocalEntry entry,
    required PasswordVaultV1View view,
    required PasswordVaultV1Lineage expectedLineage,
  });
  Future<void> passwordVaultV1ReportBiometricCredentialFailure(
    PasswordVaultV1LocalEntry entry,
    CryptoNativeException error,
  );
  void passwordVaultV1SetBiometricStatus(
    String localVaultId,
    PasswordVaultBiometricBindingStatus status,
  );
  bool passwordVaultV1IsActiveBiometricSnapshot(
    PasswordVaultV1Session session,
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultFileVersion version,
    PasswordVaultV1View view,
  );

  Future<PasswordVaultV1CommitResult<PasswordVaultV1RollbackDecision>>
  passwordVaultV1RunSerializedCommit({
    required PasswordVaultV1Session expectedSession,
    required String successKey,
    required FutureOr<void> Function(PasswordVaultV1PageMutationLease lease)
    mutate,
    bool Function()? shouldCommit,
    PasswordVaultV1UserStatus Function()? resultStatus,
    String busyKey = 'toolbox.crypto.common.working',
  });
  PasswordVaultV1PageMutationContext passwordVaultV1CaptureMutationContext(
    PasswordVaultV1Session expectedSession,
  );
  bool passwordVaultV1IsMutationLeaseCurrent(
    PasswordVaultV1PageMutationLease lease,
  );

  Future<bool> passwordVaultV1ApproveNewCredentialStrength(
    CryptoNativeCredentialHandle credential,
  );
  Future<bool> passwordVaultV1ReauthenticateActiveVault();
  Future<bool> passwordVaultV1AuthorizeSecretAccess();
  void passwordVaultV1InvalidateSecretAuthorization();
  void passwordVaultV1RegisterVaultActivity();
  void passwordVaultV1ScheduleIdleLock();
  Future<void> passwordVaultV1ShowSecuritySettings();
  Future<void> passwordVaultV1StartDataEntrySession();
  void passwordVaultV1EndDataEntrySession({bool announce = false});
  bool passwordVaultV1CanUseDataEntrySession(
    PasswordVaultV1Session expectedSession,
  );
  bool passwordVaultV1GuardRestrictedDuringDataEntry();

  Future<void> passwordVaultV1OpenRecordDetails(
    PasswordVaultV1RecordMetadata record,
  );
  Future<void> passwordVaultV1EditRecord([
    PasswordVaultV1RecordMetadata? record,
  ]);
  Future<bool> passwordVaultV1DeleteRecord(
    PasswordVaultV1RecordMetadata record,
  );
  Future<void> passwordVaultV1ImportPlainRecords();
  Future<void> passwordVaultV1RevealRecord(
    PasswordVaultV1RecordMetadata record,
  );
  Future<void> passwordVaultV1RevealRecordField(
    PasswordVaultV1RecordMetadata record,
    PasswordVaultV1RecordField field,
  );
  Future<void> passwordVaultV1CopyRecord(PasswordVaultV1RecordMetadata record);
  Future<void> passwordVaultV1ChangeCredential();
  Future<void> passwordVaultV1DeleteActiveVault();
  bool passwordVaultV1IsActiveDestructiveSnapshot(
    int operationEpoch,
    PasswordVaultV1Session session,
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultFileVersion version,
  );
  void passwordVaultV1OnRecordAction(
    String action,
    PasswordVaultV1RecordMetadata record,
  );

  String passwordVaultV1StorageStatusLabel(
    BuildContext context,
    PasswordVaultV1LocalStorageStatus status,
  );
  Future<void> passwordVaultV1EditVaultMetadata(
    PasswordVaultV1LocalEntry entry,
  );
  Future<void> passwordVaultV1DiscardManagedLockedVault(
    PasswordVaultV1CatalogStorageItem item,
  );
  Future<void> passwordVaultV1ManageRecovery(PasswordVaultV1LocalEntry entry);

  Future<void> passwordVaultV1ImportEncryptedVault();
  Future<({Uint8List sourceBytes, Uint8List? ownedUnwrappedBytes})?>
  passwordVaultV1ResolveRecipientProtectedImport(
    Uint8List sourceBytes,
    int operationEpoch,
  );
  Future<void> passwordVaultV1PrepareAndResolveEncryptedImport({
    required Uint8List sourceBytes,
    required CryptoNativeCredentialHandle credential,
    required int operationEpoch,
  });
  bool passwordVaultV1IsLockedTransferCurrent(int operationEpoch);
  Future<void> passwordVaultV1ExportActiveEncryptedVault();
  Future<void> passwordVaultV1ShareActiveEncryptedVault();
  Future<void> passwordVaultV1SaveRecipientProtectedCopy({
    required Uint8List encryptedContainer,
    required ToolboxManagedAsymmetricKeySelection recipient,
    required String suggestedFileName,
    required String purpose,
    required bool Function() isCurrent,
  });
}
