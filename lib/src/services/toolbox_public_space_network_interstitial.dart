import 'dart:io';

import 'package:html/dom.dart';
import 'package:html/parser.dart' as html_parser;

import 'app_log_service.dart';

enum ToolboxPublicShareInterstitialKind { filebinSafetyConfirmation }

final class ToolboxPublicShareInterstitialResolution {
  const ToolboxPublicShareInterstitialResolution({
    required this.kind,
    required this.uri,
    this.cookies = const <Cookie>[],
  });

  final ToolboxPublicShareInterstitialKind kind;
  final Uri uri;
  final List<Cookie> cookies;
}

final class ToolboxPublicShareNetworkInterstitial {
  const ToolboxPublicShareNetworkInterstitial._();

  static const int maxBodyBytes = 128 * 1024;

  static final RegExp _filebinVerifiedValue = RegExp(r'^\d{4}-\d{2}-\d{2}$');
  static final RegExp _whitespace = RegExp(r'\s+');

  static bool isCandidate(Uri uri, String? mimeType) {
    if (mimeType?.trim().toLowerCase() != 'text/html' ||
        uri.scheme != 'https' ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort ||
        uri.query.isNotEmpty ||
        uri.fragment.isNotEmpty ||
        uri.pathSegments.length != 2) {
      return false;
    }
    return uri.host.toLowerCase() == 'filebin.net';
  }

  static ToolboxPublicShareInterstitialResolution? resolve({
    required Uri requestUri,
    required String html,
    required List<Cookie> responseCookies,
  }) {
    final resolution = requestUri.host.toLowerCase() == 'filebin.net'
        ? _resolveFilebin(requestUri, html, responseCookies)
        : null;
    if (resolution != null) {
      AppLogService.instance.i(
        'PublicShare',
        'network_interstitial_resolved',
        data: <String, Object?>{'kind': resolution.kind.name},
      );
    }
    return resolution;
  }

  static ToolboxPublicShareInterstitialResolution? _resolveFilebin(
    Uri requestUri,
    String html,
    List<Cookie> responseCookies,
  ) {
    final Document document;
    try {
      document = html_parser.parse(html);
    } on Object {
      return null;
    }
    final titles = document.getElementsByTagName('title');
    if (titles.length != 1 || _normalizedText(titles.single) != 'Please read') {
      return null;
    }
    final matchingLinks = document
        .getElementsByTagName('a')
        .where((anchor) => _normalizedText(anchor) == 'Proceed to download')
        .toList(growable: false);
    if (matchingLinks.length != 1) {
      return null;
    }
    final href = matchingLinks.single.attributes['href']?.trim();
    final target = href == null ? null : _validatedHref(requestUri, href);
    final verifiedCookies = responseCookies
        .where((cookie) => cookie.name.toLowerCase() == 'verified')
        .toList(growable: false);
    if (target == null ||
        !_sameResource(target, requestUri) ||
        verifiedCookies.length != 1) {
      return null;
    }
    final cookie = verifiedCookies.single;
    if (!_filebinVerifiedValue.hasMatch(cookie.value) ||
        !cookie.secure ||
        !cookie.httpOnly ||
        (cookie.path != null && cookie.path != '/')) {
      return null;
    }
    return ToolboxPublicShareInterstitialResolution(
      kind: ToolboxPublicShareInterstitialKind.filebinSafetyConfirmation,
      uri: requestUri,
      cookies: <Cookie>[cookie],
    );
  }

  static String _normalizedText(Element element) =>
      element.text.replaceAll(_whitespace, ' ').trim();

  static Uri? _validatedHref(Uri source, String rawHref) {
    final target = Uri.tryParse(rawHref);
    if (target == null) {
      return null;
    }
    final resolved = source.resolveUri(target);
    if (resolved.scheme != 'https' ||
        resolved.userInfo.isNotEmpty ||
        resolved.hasPort ||
        resolved.query.isNotEmpty ||
        resolved.fragment.isNotEmpty ||
        resolved.pathSegments.any((segment) => segment == '..')) {
      return null;
    }
    return resolved;
  }

  static bool _sameResource(Uri first, Uri second) {
    return first.scheme == second.scheme &&
        first.host.toLowerCase() == second.host.toLowerCase() &&
        first.path == second.path &&
        first.query == second.query;
  }
}
