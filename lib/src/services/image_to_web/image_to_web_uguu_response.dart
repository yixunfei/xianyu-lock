import 'dart:convert';

import '../toolbox_content_media_codec_service.dart';
import 'image_to_web_models.dart';

final class ImageToWebUguuResponseParser {
  const ImageToWebUguuResponseParser._();

  static ToolboxImageToWebUploadResult parse(String body) {
    final decoded = jsonDecode(body);
    if (decoded is! Map) {
      throw const FormatException('Uguu response is not a JSON map.');
    }
    final files = decoded['files'];
    final success = decoded['success'] == true || decoded['success'] == 'true';
    if (!success || files is! List || files.isEmpty) {
      final description =
          decoded['description']?.toString() ??
          decoded['error']?.toString() ??
          'Uguu did not return uploaded files.';
      throw FormatException(description);
    }
    final first = files.first;
    if (first is! Map) {
      throw const FormatException('Uguu file info is malformed.');
    }
    final rawUrl = first['url']?.toString().trim() ?? '';
    final uri = Uri.tryParse(rawUrl);
    if (uri == null || uri.host.isEmpty || uri.scheme != 'https') {
      throw const FormatException('Uguu returned an invalid URL.');
    }
    if (!_isAllowedResultHost(uri.host) || _isBlockedResultHost(uri.host)) {
      throw const FormatException('Uguu returned a blocked URL.');
    }
    return ToolboxImageToWebUploadResult(
      url: uri,
      name: first['name']?.toString() ?? '',
      hash: first['hash']?.toString() ?? '',
      sizeBytes: _parseInt(first['size']),
    );
  }

  static bool _isAllowedResultHost(String host) {
    final normalized = host.trim().toLowerCase();
    return normalized == 'uguu.se' || normalized.endsWith('.uguu.se');
  }

  static bool _isBlockedResultHost(String host) {
    return ToolboxContentMediaCodecService.isBlockedNetworkImageHost(host);
  }

  static int? _parseInt(Object? value) {
    if (value is int) {
      return value;
    }
    if (value is num) {
      return value.round();
    }
    if (value is String) {
      return int.tryParse(value);
    }
    return null;
  }
}
