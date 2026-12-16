import 'dart:convert';

import 'image_to_web_image_policy.dart';
import 'image_to_web_models.dart';

const _imagePageStyles = '''
    :root {
      color-scheme: light dark;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      min-height: 100vh;
      margin: 0;
      display: grid;
      grid-template-rows: auto 1fr auto;
      color: #182034;
    }
    .bg-light { background: #f7f4ee; }
    .bg-dark { background: #141821; color: #f6f3ea; }
    .bg-checker {
      background-color: #f7f4ee;
      background-image:
        linear-gradient(45deg, #dde2ea 25%, transparent 25%),
        linear-gradient(-45deg, #dde2ea 25%, transparent 25%),
        linear-gradient(45deg, transparent 75%, #dde2ea 75%),
        linear-gradient(-45deg, transparent 75%, #dde2ea 75%);
      background-size: 24px 24px;
      background-position: 0 0, 0 12px, 12px -12px, -12px 0;
    }
    header, footer {
      width: min(960px, calc(100vw - 32px));
      margin: 0 auto;
      padding: 20px 0;
    }
    h1 {
      margin: 0 0 6px;
      font-size: clamp(22px, 4vw, 42px);
      line-height: 1.08;
      letter-spacing: 0;
    }
    .meta {
      margin: 0;
      color: currentColor;
      opacity: .72;
      font-size: 14px;
      overflow-wrap: anywhere;
    }
    main {
      width: min(1120px, calc(100vw - 24px));
      margin: 0 auto;
      display: grid;
      place-items: center;
      padding: 8px 0 24px;
    }
    .stage {
      width: 100%;
      min-height: min(72vh, 760px);
      display: grid;
      place-items: center;
      padding: 12px;
      border: 1px solid rgb(145 153 170 / .38);
      border-radius: 22px;
      background: rgb(255 255 255 / .64);
      box-shadow: 0 18px 48px rgb(24 32 52 / .14);
      backdrop-filter: blur(16px);
    }
    .bg-dark .stage {
      background: rgb(255 255 255 / .08);
      border-color: rgb(255 255 255 / .22);
      box-shadow: 0 18px 54px rgb(0 0 0 / .36);
    }
    img {
      display: block;
      border-radius: 14px;
      box-shadow: 0 12px 34px rgb(24 32 52 / .22);
    }
    .fit-contain {
      max-width: 100%;
      max-height: min(70vh, 720px);
      object-fit: contain;
    }
    .fit-cover {
      width: 100%;
      height: min(70vh, 720px);
      object-fit: cover;
    }
    .fit-natural {
      max-width: 100%;
      height: auto;
    }
    footer {
      font-size: 12px;
      opacity: .62;
    }
''';

final class ImageToWebHtmlBuilder {
  const ImageToWebHtmlBuilder._();

  static String build(ToolboxImageToWebRequest request) {
    final title = _escapeHtml(_fallback(request.title, request.fileName));
    final alt = _escapeHtml(_fallback(request.altText, request.fileName));
    final fileName = _escapeHtml(request.fileName);
    final mimeType = ImageToWebImagePolicy.detectMimeType(
      request.fileName,
      request.imageBytes,
    );
    final dataUri = 'data:$mimeType;base64,${base64Encode(request.imageBytes)}';
    final backgroundClass = switch (request.background) {
      ToolboxImageToWebBackground.light => 'bg-light',
      ToolboxImageToWebBackground.dark => 'bg-dark',
      ToolboxImageToWebBackground.checker => 'bg-checker',
    };
    final imageClass = switch (request.fit) {
      ToolboxImageToWebFit.contain => 'fit-contain',
      ToolboxImageToWebFit.cover => 'fit-cover',
      ToolboxImageToWebFit.natural => 'fit-natural',
    };
    final width = request.width <= 0 ? 'unknown' : '${request.width}px';
    final height = request.height <= 0 ? 'unknown' : '${request.height}px';

    return '''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'none'; base-uri 'none'; form-action 'none'">
  <title>$title</title>
  <style>
$_imagePageStyles  </style>
</head>
<body class="$backgroundClass">
  <header>
    <h1>$title</h1>
    <p class="meta">$fileName - $width x $height - embedded $mimeType</p>
  </header>
  <main>
    <section class="stage" aria-label="$alt">
      <img class="$imageClass" src="$dataUri" alt="$alt">
    </section>
  </main>
  <footer>Single-file image page generated locally.</footer>
</body>
</html>
''';
  }

  static String _escapeHtml(String value) {
    return const HtmlEscape(HtmlEscapeMode.attribute).convert(value);
  }

  static String _fallback(String value, String fallback) {
    final trimmed = value.trim();
    return trimmed.isEmpty ? fallback : trimmed;
  }
}
