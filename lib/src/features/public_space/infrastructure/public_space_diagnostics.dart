import '../../../services/app_log_service.dart';
import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';

final class ToolboxPublicShareDiagnostics {
  const ToolboxPublicShareDiagnostics._();

  static const String _tag = 'PublicShare';
  static final RegExp _stagePattern = RegExp(
    r'(?:^|\n)stage=([A-Za-z0-9._-]{1,96})(?:\n|$)',
  );

  static void uploadStarted(
    ToolboxPublicShareProviderInfo provider,
    ToolboxPublicSharePayload payload,
  ) {
    AppLogService.instance.i(
      _tag,
      'upload_started',
      data: <String, Object?>{
        'provider': provider.id.name,
        'payload': payload.bytes == null ? 'stream' : 'bytes',
        'sizeBand': _sizeBand(payload.sizeBytes),
      },
    );
  }

  static void uploadSucceeded(ToolboxPublicShareProviderId provider) {
    AppLogService.instance.i(
      _tag,
      'upload_succeeded',
      data: <String, Object?>{'provider': provider.name},
    );
  }

  static void uploadFailed(
    ToolboxPublicShareProviderId provider,
    Object error,
  ) {
    final shareError = error is ToolboxPublicShareException ? error : null;
    AppLogService.instance.w(
      _tag,
      'upload_failed',
      data: <String, Object?>{
        'provider': provider.name,
        'failureKind': shareError?.kind.name ?? 'unexpected',
        'httpStatus': ?shareError?.statusCode,
        'stage': ?_technicalStage(shareError?.technicalDetails),
        'errorType': error.runtimeType.toString(),
      },
    );
  }

  static void downloadStarted(
    ToolboxPublicShareProviderId provider,
    int maximumBytes,
  ) {
    AppLogService.instance.i(
      _tag,
      'download_started',
      data: <String, Object?>{
        'provider': provider.name,
        'maximumSizeBand': _sizeBand(maximumBytes),
      },
    );
  }

  static void downloadSucceeded(
    ToolboxPublicShareProviderId provider,
    int bytes,
  ) {
    AppLogService.instance.i(
      _tag,
      'download_succeeded',
      data: <String, Object?>{
        'provider': provider.name,
        'sizeBand': _sizeBand(bytes),
      },
    );
  }

  static void downloadFailed(
    ToolboxPublicShareProviderId provider,
    Object error,
  ) {
    final downloadError = error is ToolboxPublicSpaceDownloadException
        ? error
        : null;
    AppLogService.instance.w(
      _tag,
      'download_failed',
      data: <String, Object?>{
        'provider': provider.name,
        'failureKind': downloadError?.kind.name ?? 'unexpected',
        'httpStatus': ?downloadError?.statusCode,
        'stage': ?_technicalStage(downloadError?.technicalDetails),
        'errorType': error.runtimeType.toString(),
      },
    );
  }

  static String _sizeBand(int bytes) {
    if (bytes < 1024 * 1024) {
      return 'under_1_mib';
    }
    if (bytes < 16 * 1024 * 1024) {
      return 'under_16_mib';
    }
    if (bytes < 128 * 1024 * 1024) {
      return 'under_128_mib';
    }
    return 'at_least_128_mib';
  }

  static String? _technicalStage(String? details) {
    if (details == null) {
      return null;
    }
    return _stagePattern.firstMatch(details)?.group(1);
  }
}
