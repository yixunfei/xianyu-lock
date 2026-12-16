import 'package:path/path.dart' as path;

import 'veracrypt_page_base.dart';
import 'veracrypt_page_contracts.dart';
import 'veracrypt_page_dependencies.dart';
import 'veracrypt_source_picker.dart';

String? normalizeVeraCryptCreateFileName(String raw) {
  if (raw.isEmpty || raw != raw.trim()) {
    return null;
  }
  var candidate = raw;
  if (path.extension(candidate).isEmpty) {
    candidate = '$candidate.hc';
  }
  final safeCandidate = sanitizeCryptoFallbackFileName(candidate);
  if (safeCandidate != candidate || path.basename(candidate) != candidate) {
    return null;
  }
  try {
    ToolboxCryptoService.validateKeyFileNameResource(candidate);
  } on Object {
    return null;
  }
  return candidate;
}

String suggestedVeraCryptCreateFileName(
  Iterable<VeraCryptCreateSource> sources,
) {
  final sourceList = sources.toList(growable: false);
  if (sourceList.length != 1) {
    return 'veracrypt_container.hc';
  }
  final sourceName = path.basenameWithoutExtension(sourceList.single.name);
  return normalizeVeraCryptCreateFileName('$sourceName.hc') ??
      'veracrypt_container.hc';
}

final class _VeraCryptCreateDestinationFailure implements Exception {
  const _VeraCryptCreateDestinationFailure(this.statusKey);

  final String statusKey;
}

mixin VeraCryptPageCreateDestination<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  bool get veraCryptCreateUsesDeferredProviderDestination =>
      widget.savePathPickerForTesting == null &&
      (veraCryptProviderWritesSaveBytes || veraCryptIsWebDownload);

  @override
  String? get veraCryptNormalizedCreateFileName =>
      normalizeVeraCryptCreateFileName(veraCryptCreateFileNameController.text);

  @override
  void veraCryptHandleCreateFileNameChanged() {
    if (!mounted || veraCryptSuppressCreateFileNameListener) {
      return;
    }
    final normalized = veraCryptNormalizedCreateFileName;
    setState(() {
      final destination = veraCryptCreateDestination;
      if (destination != null &&
          (normalized == null || destination.fileName != normalized)) {
        veraCryptCreateDestination = null;
      }
    });
  }

  @override
  void veraCryptClearCreateDestination() {
    veraCryptCreateDestination = null;
    _veraCryptSetCreateFileName('veracrypt_container.hc');
  }

  @override
  Future<void> veraCryptPickCreateDestination() async {
    final fileName = veraCryptNormalizedCreateFileName;
    if (fileName == null) {
      _veraCryptSetDestinationStatus(
        'toolbox.crypto.veracrypt.create.destination_invalid_name',
      );
      return;
    }
    if (veraCryptCreateUsesDeferredProviderDestination) {
      setState(() {
        veraCryptCreateDestination = VeraCryptCreateDestination(
          fileName: fileName,
        );
        veraCryptCreateStatus = null;
      });
      return;
    }

    final saveEpoch = veraCryptBeginSaveOperation();
    setState(() {
      veraCryptCreateBusy = true;
      veraCryptCreateStatus = null;
    });
    try {
      final selected = await pickCryptoSavePathPurposeBound(
        interactionCoordinator: veraCryptSavePickerCoordinator,
        purpose: 'veracrypt-create-container-destination',
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.create.save_dialog',
        ),
        fileName: fileName,
        extension: 'hc',
        isCurrent: () => veraCryptIsSaveOperationCurrent(saveEpoch),
        pickerForTesting: widget.savePathPickerForTesting,
        pickerTimeout: widget.savePickerTimeoutForTesting,
        adoptionTimeout: widget.saveAdoptionTimeoutForTesting,
      );
      if (!veraCryptIsSaveOperationCurrent(saveEpoch)) {
        return;
      }
      if (selected.outcome ==
          ToolboxPickerSavePathOutcome.cancelledBeforeCommit) {
        setState(() => veraCryptCreateBusy = false);
        return;
      }
      if (selected.outcome != ToolboxPickerSavePathOutcome.selected ||
          selected.path == null) {
        throw const _VeraCryptCreateDestinationFailure(
          'toolbox.crypto.veracrypt.create.destination_picker_unavailable',
        );
      }
      final destination = await _validateVeraCryptCreateDestination(
        selected.path!,
      );
      if (!veraCryptIsSaveOperationCurrent(saveEpoch)) {
        return;
      }
      _veraCryptSetCreateFileName(path.basename(destination.path));
      setState(() {
        veraCryptCreateDestination = VeraCryptCreateDestination(
          fileName: path.basename(destination.path),
          localPath: destination.path,
        );
        veraCryptCreateBusy = false;
        veraCryptCreateStatus = null;
      });
    } on _VeraCryptCreateDestinationFailure catch (error) {
      if (veraCryptIsSaveOperationCurrent(saveEpoch)) {
        _veraCryptSetDestinationStatus(error.statusKey);
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      if (!veraCryptIsSaveOperationCurrent(saveEpoch)) {
        return;
      }
      setState(() {
        veraCryptCreateBusy = false;
        veraCryptCreateStatus = cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.create.failed',
          params: <String, Object?>{
            'error': veraCryptFriendlyVeraCryptError(error),
          },
        );
      });
    }
  }

  Future<File> _validateVeraCryptCreateDestination(String selectedPath) async {
    validateCryptoProviderPathResource(selectedPath);
    if (!path.isAbsolute(selectedPath) || selectedPath != selectedPath.trim()) {
      throw const _VeraCryptCreateDestinationFailure(
        'toolbox.crypto.veracrypt.create.destination_invalid_path',
      );
    }
    final absolutePath = path.normalize(File(selectedPath).absolute.path);
    final target = File(absolutePath);
    final parentType = await FileSystemEntity.type(
      target.parent.path,
      followLinks: false,
    );
    if (parentType != FileSystemEntityType.directory) {
      throw const _VeraCryptCreateDestinationFailure(
        'toolbox.crypto.veracrypt.create.destination_invalid_path',
      );
    }
    final targetType = await FileSystemEntity.type(
      target.path,
      followLinks: false,
    );
    if (targetType != FileSystemEntityType.notFound) {
      throw const _VeraCryptCreateDestinationFailure(
        'toolbox.crypto.veracrypt.create.destination_exists',
      );
    }
    final normalizedName = normalizeVeraCryptCreateFileName(
      path.basename(absolutePath),
    );
    if (normalizedName == null ||
        normalizedName != path.basename(absolutePath)) {
      throw const _VeraCryptCreateDestinationFailure(
        'toolbox.crypto.veracrypt.create.destination_invalid_name',
      );
    }
    return target;
  }

  void _veraCryptSetCreateFileName(String value) {
    veraCryptSuppressCreateFileNameListener = true;
    veraCryptCreateFileNameController.value = TextEditingValue(
      text: value,
      selection: TextSelection.collapsed(offset: value.length),
    );
    veraCryptSuppressCreateFileNameListener = false;
  }

  void _veraCryptSetDestinationStatus(String key) {
    if (!mounted) {
      return;
    }
    setState(() {
      veraCryptCreateBusy = false;
      veraCryptCreateDestination = null;
      veraCryptCreateStatus = cryptoToolText(context, key);
    });
  }
}
