import 'veracrypt_page_base.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_source_picker.dart';

mixin VeraCryptPageKeyFile<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  Future<void> veraCryptPickKeyFile() => _pickKeyFile(forHiddenCreate: false);

  @override
  Future<void> veraCryptPickHiddenCreateKeyFile() =>
      _pickKeyFile(forHiddenCreate: true);

  Future<void> _pickKeyFile({required bool forHiddenCreate}) async {
    final pickerTrustEpoch = veraCryptOpenPickerTrustEpoch;
    var operationEpoch = veraCryptOperationEpoch;
    setState(() {
      if (forHiddenCreate) {
        veraCryptHiddenCreateKeyFileBusy = true;
      } else {
        veraCryptKeyFileBusy = true;
      }
      veraCryptError = null;
    });
    try {
      final file = await pickVeraCryptOpenFilePurposeBound(
        interactionCoordinator: veraCryptOpenPickerCoordinator,
        purpose: forHiddenCreate
            ? 'veracrypt-hidden-create-key-file-open'
            : 'veracrypt-key-file-open',
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeoutForTesting,
        adoptionTimeout: widget.openAdoptionTimeoutForTesting,
      );
      if (file == null) {
        if (veraCryptIsOpenPickerTrustCurrent(pickerTrustEpoch)) {
          setState(() {
            if (forHiddenCreate) {
              veraCryptHiddenCreateKeyFileBusy = false;
            } else {
              veraCryptKeyFileBusy = false;
            }
          });
        }
        return;
      }
      if (!veraCryptIsOpenPickerTrustCurrent(pickerTrustEpoch)) {
        return;
      }
      operationEpoch = veraCryptBeginSensitiveOperation();
      final inspection = await veraCryptService.inspectKeyFile(
        file: File(file.path),
        fileName: file.name,
        fileSize: file.size,
      );
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        inspection.disposeSensitive();
        return;
      }
      setState(() {
        if (forHiddenCreate) {
          veraCryptDisposeHiddenCreateKeyFileInspection();
          veraCryptHiddenCreateKeyFileName = file.name;
          veraCryptHiddenCreateKeyFileInspection = inspection;
          veraCryptHiddenCreateKeyFileBusy = false;
        } else {
          veraCryptDisposeKeyFileInspection();
          veraCryptKeyFileName = file.name;
          veraCryptKeyFileInspection = inspection;
          veraCryptKeyFileBusy = false;
        }
        veraCryptUnlockResult = null;
        veraCryptDataProbeResult = null;
        veraCryptResetFilesystemState();
      });
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      if (!veraCryptIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        veraCryptError = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.keyfile_pick_failed',
          params: <String, Object?>{
            'error': veraCryptFriendlyVeraCryptError(error),
          },
        );
        if (forHiddenCreate) {
          veraCryptHiddenCreateKeyFileBusy = false;
        } else {
          veraCryptKeyFileBusy = false;
        }
      });
    }
  }

  @override
  void veraCryptClearKeyFile() {
    setState(() {
      veraCryptCancelActiveKdfOperation();
      veraCryptOperationEpoch += 1;
      veraCryptDisposeKeyFileInspection();
      veraCryptUnlockResult = null;
      veraCryptDataProbeResult = null;
      veraCryptResetFilesystemState();
    });
  }

  @override
  void veraCryptClearHiddenCreateKeyFile() {
    setState(() {
      veraCryptCancelActiveKdfOperation();
      veraCryptOperationEpoch += 1;
      veraCryptDisposeHiddenCreateKeyFileInspection();
    });
  }

  @override
  void veraCryptHandleUnlockMaterialChanged() {
    if (!mounted || veraCryptSuppressUnlockMaterialListener) {
      return;
    }
    setState(() {
      veraCryptCancelActiveKdfOperation();
      veraCryptOperationEpoch += 1;
      veraCryptUnlockResult = null;
      veraCryptDataProbeResult = null;
      veraCryptResetFilesystemState();
    });
  }
}
