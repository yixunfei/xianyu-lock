import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart';

import 'image_to_web_bounded_response_reader.dart';
import 'image_to_web_file_names.dart';
import 'image_to_web_image_policy.dart';
import 'image_to_web_models.dart';
import 'image_to_web_uguu_limits.dart';
import 'image_to_web_uguu_response.dart';

final class ImageToWebUguuUploader {
  const ImageToWebUguuUploader._();

  static Future<ToolboxImageToWebUploadResult> upload({
    required Uint8List imageBytes,
    required String fileName,
    http.Client? client,
    Duration responseTimeout = ImageToWebUguuLimits.responseTimeout,
    Duration responseIdleTimeout = ImageToWebUguuLimits.responseIdleTimeout,
    Duration sendTimeout = const Duration(seconds: 30),
    void Function()? checkCancellation,
    ImageToWebCancellationListener? listenForCancellation,
  }) async {
    ImageToWebImagePolicy.validateUploadPng(imageBytes);
    checkCancellation?.call();
    final request = http.MultipartRequest(
      'POST',
      Uri.parse(ImageToWebUguuLimits.uploadEndpoint),
    );
    request.followRedirects = false;
    request.maxRedirects = 0;
    request.headers.addAll(const <String, String>{
      'Accept': 'application/json,text/plain,*/*',
    });
    request.files.add(
      http.MultipartFile.fromBytes(
        'files[]',
        imageBytes,
        filename: ImageToWebFileNames.randomUploadPng(),
        contentType: MediaType('image', 'png'),
      ),
    );

    final activeClient = client ?? http.Client();
    final detachCancellation = listenForCancellation?.call(activeClient.close);
    try {
      checkCancellation?.call();
      final response = await activeClient.send(request).timeout(sendTimeout);
      checkCancellation?.call();
      if (response.statusCode < 200 || response.statusCode >= 300) {
        await _cancelResponseBody(response.stream);
        throw http.ClientException(
          'Uguu upload failed: HTTP ${response.statusCode}',
          Uri.parse(ImageToWebUguuLimits.uploadEndpoint),
        );
      }
      final body = await ImageToWebBoundedResponseReader(
        stream: response.stream,
        timeout: responseTimeout,
        idleTimeout: responseIdleTimeout,
        checkCancellation: checkCancellation,
        listenForCancellation: listenForCancellation,
      ).read();
      checkCancellation?.call();
      return ImageToWebUguuResponseParser.parse(body);
    } on Object {
      checkCancellation?.call();
      rethrow;
    } finally {
      detachCancellation?.call();
      if (client == null) {
        activeClient.close();
      }
    }
  }

  static Future<void> _cancelResponseBody(Stream<List<int>> stream) async {
    final subscription = stream.listen((_) {});
    await subscription.cancel();
  }
}
