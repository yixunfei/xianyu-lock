import 'dart:typed_data';

enum ToolboxImageToWebFit { contain, cover, natural }

enum ToolboxImageToWebBackground { light, dark, checker }

class ToolboxImageToWebRequest {
  const ToolboxImageToWebRequest({
    required this.imageBytes,
    required this.fileName,
    required this.width,
    required this.height,
    required this.title,
    required this.altText,
    required this.fit,
    required this.background,
  });

  final Uint8List imageBytes;
  final String fileName;
  final int width;
  final int height;
  final String title;
  final String altText;
  final ToolboxImageToWebFit fit;
  final ToolboxImageToWebBackground background;
}

class ToolboxImageToWebUploadResult {
  const ToolboxImageToWebUploadResult({
    required this.url,
    required this.name,
    required this.hash,
    required this.sizeBytes,
  });

  final Uri url;
  final String name;
  final String hash;
  final int? sizeBytes;
}

class ToolboxImageToWebCancelledException implements Exception {
  const ToolboxImageToWebCancelledException();

  @override
  String toString() => 'Image upload cancelled.';
}
