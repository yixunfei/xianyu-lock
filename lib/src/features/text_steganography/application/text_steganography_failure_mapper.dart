import '../domain/text_steganography_application_models.dart';
import 'text_steganography_job_runner.dart';
import 'text_steganography_session.dart';
import 'text_steganography_session_owner.dart';

enum TextSteganographyFailureDisposition { failed, cancelled, timedOut }

final class TextSteganographyFailureResolution {
  const TextSteganographyFailureResolution({
    required this.disposition,
    this.failure,
    this.nativeCode,
  });

  final TextSteganographyFailureDisposition disposition;
  final TextSteganographyFailureCode? failure;
  final int? nativeCode;
}

abstract final class TextSteganographyFailureMapper {
  static TextSteganographyFailureResolution operation(
    Object error, {
    required bool encode,
  }) {
    if (error is TextSteganographyJobFailure) {
      return _job(error, encode: encode);
    }
    if (error is TextSteganographyNativeException) {
      return TextSteganographyFailureResolution(
        disposition: TextSteganographyFailureDisposition.failed,
        failure: native(error.code, encode: encode),
        nativeCode: error.code,
      );
    }
    if (error is TextSteganographyKeyAcquisitionCancelledException) {
      return const TextSteganographyFailureResolution(
        disposition: TextSteganographyFailureDisposition.cancelled,
      );
    }
    final failure = switch (error) {
      TextSteganographyKeyUnavailableException() =>
        TextSteganographyFailureCode.keyUnavailable,
      UnsupportedError() => TextSteganographyFailureCode.nativeUnavailable,
      ArgumentError() ||
      FormatException() => TextSteganographyFailureCode.invalidCarrierProfile,
      _ => TextSteganographyFailureCode.internalFailure,
    };
    return TextSteganographyFailureResolution(
      disposition: TextSteganographyFailureDisposition.failed,
      failure: failure,
    );
  }

  static TextSteganographyFailureResolution _job(
    TextSteganographyJobFailure error, {
    required bool encode,
  }) {
    if (error.kind == TextSteganographyJobFailureKind.cancelled) {
      return const TextSteganographyFailureResolution(
        disposition: TextSteganographyFailureDisposition.cancelled,
      );
    }
    if (error.kind == TextSteganographyJobFailureKind.timedOut) {
      return const TextSteganographyFailureResolution(
        disposition: TextSteganographyFailureDisposition.timedOut,
        failure: TextSteganographyFailureCode.operationTimedOut,
      );
    }
    final nativeCode = error.nativeCode ?? 5;
    return TextSteganographyFailureResolution(
      disposition: TextSteganographyFailureDisposition.failed,
      failure: native(nativeCode, encode: encode),
      nativeCode: nativeCode,
    );
  }

  static TextSteganographyFailureCode native(int code, {required bool encode}) {
    return switch (code) {
      2 =>
        encode
            ? TextSteganographyFailureCode.probabilityCapacity
            : TextSteganographyFailureCode.insufficientCarrierCount,
      4 => TextSteganographyFailureCode.invalidCarrierProfile,
      6 => TextSteganographyFailureCode.nativeBusy,
      7 => TextSteganographyFailureCode.authenticationFailed,
      11 => TextSteganographyFailureCode.memoryProtection,
      _ => TextSteganographyFailureCode.internalFailure,
    };
  }

  static TextSteganographyFailureCode carrierImport(
    TextSteganographyCarrierImportErrorCode code,
  ) {
    return switch (code) {
      TextSteganographyCarrierImportErrorCode.invalidFile =>
        TextSteganographyFailureCode.invalidFile,
      TextSteganographyCarrierImportErrorCode.malformedUtf8 =>
        TextSteganographyFailureCode.malformedUtf8,
      TextSteganographyCarrierImportErrorCode.invalidLineEnding =>
        TextSteganographyFailureCode.invalidLineEnding,
      TextSteganographyCarrierImportErrorCode.emptyCarrier =>
        TextSteganographyFailureCode.emptyCarrier,
      TextSteganographyCarrierImportErrorCode.carrierTooLarge =>
        TextSteganographyFailureCode.carrierTooLarge,
      TextSteganographyCarrierImportErrorCode.carrierLimit =>
        TextSteganographyFailureCode.carrierLimit,
      TextSteganographyCarrierImportErrorCode.fileChanged =>
        TextSteganographyFailureCode.fileChanged,
      TextSteganographyCarrierImportErrorCode.cancelled =>
        TextSteganographyFailureCode.internalFailure,
    };
  }
}
