import '../../../core/security/opaque_crypto_key.dart';
import '../domain/text_steganography_application_models.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_session.dart';

abstract interface class TextSteganographyCarrierAdmissionPlanner {
  Future<TextSteganographyCarrierAdmissionPlan> plan(
    List<String> carriers, {
    required TextSteganographyProfileId profile,
    required int oversizedCarrierCount,
    required TextSteganographyCancellationSignal cancellation,
  });
}

final class TextSteganographyCarrierAdmissionPlan {
  TextSteganographyCarrierAdmissionPlan({
    required this.profile,
    required this.sourceCount,
    required List<int> admittedIndices,
    required this.compatibleCarrierCount,
    required this.oversizedCarrierCount,
  }) : admittedIndices = List<int>.unmodifiable(admittedIndices) {
    if (sourceCount < 0 ||
        compatibleCarrierCount < 0 ||
        compatibleCarrierCount > sourceCount ||
        oversizedCarrierCount < 0 ||
        oversizedCarrierCount > sourceCount ||
        this.admittedIndices.length >
            TextSteganographyProfile.maximumCarriers ||
        this.admittedIndices.any(
          (index) => index < 0 || index >= sourceCount,
        ) ||
        _hasDuplicate(this.admittedIndices)) {
      throw ArgumentError('Invalid text-steganography admission facts.');
    }
  }

  final int sourceCount;
  final TextSteganographyProfileId profile;
  final List<int> admittedIndices;
  final int compatibleCarrierCount;
  final int oversizedCarrierCount;

  int get admittedCount => admittedIndices.length;

  int get passthroughCount => sourceCount - admittedCount;

  bool get usesAdaptiveAdmission => passthroughCount > 0;

  List<String> select(List<String> carriers) {
    _validateSource(carriers);
    return List<String>.unmodifiable(
      admittedIndices.map((index) => carriers[index]),
    );
  }

  List<String> merge(List<String> carriers, List<String> transformed) {
    _validateSource(carriers);
    if (transformed.length != admittedCount) {
      throw ArgumentError('Native output does not match admission facts.');
    }
    if (admittedCount == sourceCount && _isIdentitySelection(admittedIndices)) {
      return transformed;
    }
    final output = List<String>.of(carriers);
    for (var index = 0; index < admittedCount; index += 1) {
      output[admittedIndices[index]] = transformed[index];
    }
    return List<String>.unmodifiable(output);
  }

  void _validateSource(List<String> carriers) {
    if (carriers.length != sourceCount) {
      throw ArgumentError('Carrier source changed after admission.');
    }
  }
}

bool _hasDuplicate(List<int> values) {
  return values.length != values.toSet().length;
}

bool _isIdentitySelection(List<int> values) {
  for (var index = 0; index < values.length; index += 1) {
    if (values[index] != index) {
      return false;
    }
  }
  return true;
}

abstract interface class TextSteganographyKeyProvider {
  /// Returns an owned 32-byte protected key handle.
  ///
  /// The controller disposes the handle after the native session duplicates
  /// it. Implementations must never expose or reconstruct the key in Dart.
  Future<CryptoNativeKeyHandle?> acquireKey(TextSteganographyProfileId profile);
}

abstract interface class TextSteganographySessionFactory {
  TextSteganographySession create(
    CryptoNativeKeyHandle key,
    TextSteganographyProfileId profile,
  );
}

abstract interface class TextSteganographyCarrierImporter {
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  });
}

abstract interface class TextSteganographyCarrierTextImporter {
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierTextImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  });
}

final class TextSteganographyCancellationSignal {
  bool _cancelled = false;

  bool get isCancelled => _cancelled;

  void cancel() {
    _cancelled = true;
  }

  void throwIfCancelled() {
    if (_cancelled) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.cancelled,
      );
    }
  }
}
