import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'image_to_web/image_to_web_file_names.dart';
import 'image_to_web/image_to_web_html_builder.dart';
import 'image_to_web/image_to_web_image_policy.dart';
import 'image_to_web/image_to_web_models.dart';
import 'image_to_web/image_to_web_uguu_limits.dart';
import 'image_to_web/image_to_web_uguu_response.dart';
import 'image_to_web/image_to_web_uguu_uploader.dart';

export 'image_to_web/image_to_web_models.dart';

/// Cooperative upload cancellation that also force-closes the active client.
///
/// Cancellation can stop queued/local work and an in-flight HTTP exchange, but
/// it cannot retract bytes that have already reached the third-party server.
class ToolboxImageToWebCancellationToken {
  bool _cancelled = false;
  final Set<void Function()> _listeners = <void Function()>{};

  bool get isCancelled => _cancelled;

  void cancel() {
    if (_cancelled) {
      return;
    }
    _cancelled = true;
    final listeners = List<void Function()>.of(_listeners);
    _listeners.clear();
    for (final listener in listeners) {
      listener();
    }
  }

  void throwIfCancelled() {
    if (_cancelled) {
      throw const ToolboxImageToWebCancelledException();
    }
  }

  void Function() _listen(void Function() listener) {
    if (_cancelled) {
      listener();
      return () {};
    }
    _listeners.add(listener);
    return () => _listeners.remove(listener);
  }
}

class ToolboxImageToWebService {
  const ToolboxImageToWebService._();

  static const String uguuUploadEndpoint = ImageToWebUguuLimits.uploadEndpoint;
  static const Duration uguuResponseTimeout =
      ImageToWebUguuLimits.responseTimeout;
  static const Duration uguuResponseIdleTimeout =
      ImageToWebUguuLimits.responseIdleTimeout;
  static const int maxUguuUploadBytes = ImageToWebUguuLimits.maxUploadBytes;
  static const int maxUguuUploadPixels = ImageToWebUguuLimits.maxUploadPixels;
  static const int maxUguuResponseBytes = ImageToWebUguuLimits.maxResponseBytes;
  static const int maxUguuResponseEvents =
      ImageToWebUguuLimits.maxResponseEvents;

  static String buildHtml(ToolboxImageToWebRequest request) {
    return ImageToWebHtmlBuilder.build(request);
  }

  static Future<ToolboxImageToWebUploadResult> uploadToUguu({
    required Uint8List imageBytes,
    required String fileName,
    http.Client? client,
    Duration responseTimeout = uguuResponseTimeout,
    Duration responseIdleTimeout = uguuResponseIdleTimeout,
    Duration sendTimeout = const Duration(seconds: 30),
    ToolboxImageToWebCancellationToken? cancellationToken,
  }) {
    return ImageToWebUguuUploader.upload(
      imageBytes: imageBytes,
      fileName: fileName,
      client: client,
      responseTimeout: responseTimeout,
      responseIdleTimeout: responseIdleTimeout,
      sendTimeout: sendTimeout,
      checkCancellation: cancellationToken?.throwIfCancelled,
      listenForCancellation: cancellationToken?._listen,
    );
  }

  static void validateUguuUploadPng(Uint8List imageBytes) {
    ImageToWebImagePolicy.validateUploadPng(imageBytes);
  }

  static String randomUploadPngFileName() {
    return ImageToWebFileNames.randomUploadPng();
  }

  static ToolboxImageToWebUploadResult parseUguuUploadResponse(String body) {
    return ImageToWebUguuResponseParser.parse(body);
  }

  static String detectImageMimeType(String fileName, Uint8List bytes) {
    return ImageToWebImagePolicy.detectMimeType(fileName, bytes);
  }

  static String suggestedHtmlFileName(String sourceName) {
    return ImageToWebFileNames.suggestedHtml(sourceName);
  }

  static String safeBaseName(String value, {String fallback = 'image_page'}) {
    return ImageToWebFileNames.safeBaseName(value, fallback: fallback);
  }
}
