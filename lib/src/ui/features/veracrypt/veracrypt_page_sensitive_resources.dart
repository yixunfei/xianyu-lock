import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_session_close.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageSensitiveResources<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  void veraCryptDisposeKeyFileInspection() {
    final inspection = veraCryptKeyFileInspection;
    veraCryptKeyFileInspection = null;
    veraCryptKeyFileName = null;
    inspection?.disposeSensitive();
  }

  @override
  void veraCryptDisposeCreateSources() {
    for (final source in veraCryptCreateSources) {
      source.disposeSensitive();
    }
    veraCryptCreateSources = const <VeraCryptCreateSource>[];
  }

  @override
  void veraCryptDisposeHiddenCreateSources() {
    for (final source in veraCryptHiddenCreateSources) {
      source.disposeSensitive();
    }
    veraCryptHiddenCreateSources = const <VeraCryptCreateSource>[];
  }

  @override
  void veraCryptDisposeHiddenCreateKeyFileInspection() {
    final inspection = veraCryptHiddenCreateKeyFileInspection;
    veraCryptHiddenCreateKeyFileInspection = null;
    veraCryptHiddenCreateKeyFileName = null;
    inspection?.disposeSensitive();
  }

  @override
  void veraCryptClearSelectedFilePreview() {
    veraCryptFsSelectedFileReady = false;
  }

  @override
  bool get veraCryptProviderWritesSaveBytes =>
      widget.platformWritesSaveBytesForTesting ?? cryptoPickerWritesSaveBytes;

  @override
  bool get veraCryptIsWebDownload => widget.webDownloadForTesting ?? kIsWeb;

  @override
  void veraCryptRecordSaveIndeterminate() {
    veraCryptPendingSaveIndeterminate = true;
    veraCryptPresentPendingSaveIndeterminateIfReady();
  }

  @override
  void veraCryptPresentPendingSaveIndeterminateIfReady() {
    if (!veraCryptPendingSaveIndeterminate ||
        !mounted ||
        !veraCryptSavePickerCoordinator.hostReady) {
      return;
    }
    veraCryptPendingSaveIndeterminate = false;
    setState(() {
      veraCryptCreateBusy = false;
      veraCryptCreateProgress = null;
      veraCryptFsExportBusy = false;
      veraCryptCreateStatus = null;
      veraCryptFsStatus = null;
      veraCryptError = cryptoToolText(
        context,
        'toolbox.crypto.common.export_indeterminate',
      );
    });
  }

  @override
  void veraCryptClearPreparedSession() {
    veraCryptPreparedSessionTimer?.cancel();
    veraCryptPreparedSessionTimer = null;
    final session = veraCryptPreparedSession;
    veraCryptPreparedSession = null;
    if (session != null && !session.isClosed) {
      closeVeraCryptSessionBestEffort(session, reason: 'prepared_clear');
    }
  }

  @override
  void veraCryptRestartPreparedSessionTimer(
    ToolboxVeraCryptUnlockedSession session,
  ) {
    veraCryptPreparedSessionTimer?.cancel();
    if (!identical(veraCryptPreparedSession, session) || session.isClosed) {
      return;
    }
    veraCryptPreparedSessionTimer = Timer(veraCryptPreparedSessionTtl, () {
      if (!identical(veraCryptPreparedSession, session)) {
        return;
      }
      veraCryptPreparedSession = null;
      veraCryptCredential.memoryConsent.clearWorkspace();
      veraCryptPreparedSessionTimer = null;
      if (!session.isClosed) {
        closeVeraCryptSessionBestEffort(session, reason: 'prepared_expired');
      }
    });
  }

  @override
  void veraCryptStorePreparedSession(ToolboxVeraCryptUnlockedSession session) {
    if (identical(veraCryptPreparedSession, session)) {
      veraCryptRestartPreparedSessionTimer(session);
      return;
    }
    veraCryptClearPreparedSession();
    veraCryptPreparedSession = session;
    veraCryptRestartPreparedSessionTimer(session);
  }

  @override
  ToolboxVeraCryptUnlockedSession? veraCryptTakePreparedSession() {
    veraCryptPreparedSessionTimer?.cancel();
    veraCryptPreparedSessionTimer = null;
    final session = veraCryptPreparedSession;
    veraCryptPreparedSession = null;
    return session;
  }

  @override
  void veraCryptHandleCreateConfirmationChanged() {
    if (!mounted || veraCryptSuppressUnlockMaterialListener) {
      return;
    }
    setState(() {});
  }
}
