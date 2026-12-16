import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageSourceDeletion<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  bool get steganographyLocalSourceDeletionSupported {
    final override = widget.localSourceDeletionSupportedForTesting;
    if (override != null) {
      return override;
    }
    return !kIsWeb && Platform.isWindows;
  }

  @override
  String? steganographyLocalSourcePathForDeletion(CryptoPickedFile file) {
    if (!steganographyLocalSourceDeletionSupported) {
      return null;
    }
    final selectedPath = file.path;
    if (selectedPath == null ||
        selectedPath.isEmpty ||
        selectedPath.trim() != selectedPath ||
        selectedPath.length > 4096 ||
        !path.isAbsolute(selectedPath)) {
      return null;
    }
    try {
      validateCryptoProviderPathResource(selectedPath);
      if (selectedPath
          .split(RegExp(r'[\\/]'))
          .any((segment) => segment == '.' || segment == '..')) {
        return null;
      }
      final normalized = path.normalize(selectedPath);
      final pickedBaseName = path.basename(normalized);
      final namesMatch = Platform.isWindows
          ? pickedBaseName.toLowerCase() == file.name.toLowerCase()
          : pickedBaseName == file.name;
      if (!namesMatch) {
        return null;
      }
      return File(normalized).absolute.path;
    } on Object {
      return null;
    }
  }

  @override
  bool get steganographyCanDeleteOriginalCarrier {
    final source = steganographySourceBytes;
    final fingerprint = steganographySourceFingerprint;
    return steganographyLocalSourceDeletionSupported &&
        steganographySourcePath != null &&
        source != null &&
        fingerprint != null &&
        (steganographyRevealResult != null ||
            steganographyFileRevealResult != null) &&
        source.length == fingerprint.byteLength &&
        source.length <=
            ToolboxPlatformSecureFileHandleProvider.maximumFileBytes;
  }
}
