import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/public_space/domain/public_space_download_models.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_interstitial_tracker.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_public_space_network_interstitial.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('ToolboxPublicShareNetworkInterstitial', () {
    _registerFilebinTests();
    _registerFilebinRejectionTests();
    _registerRepeatedConfirmationTest();
    _registerCandidateTest();
  });
}

void _registerRepeatedConfirmationTest() {
  test('rejects a repeated Filebin safety confirmation', () {
    final tracker = ToolboxPublicSpaceInterstitialTracker();
    tracker.record(
      ToolboxPublicShareInterstitialKind.filebinSafetyConfirmation,
    );

    expect(
      () => tracker.record(
        ToolboxPublicShareInterstitialKind.filebinSafetyConfirmation,
      ),
      throwsA(
        isA<ToolboxPublicSpaceDownloadException>().having(
          (error) => error.kind,
          'kind',
          ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
        ),
      ),
    );
  });
}

void _registerFilebinTests() {
  test('resolves a bound Filebin safety confirmation', () {
    final uri = Uri.parse('https://filebin.net/0123456789abcdef/file.png');
    final cookie = _filebinCookie();

    final result = ToolboxPublicShareNetworkInterstitial.resolve(
      requestUri: uri,
      html: _filebinHtml(),
      responseCookies: <Cookie>[cookie],
    );

    expect(
      result?.kind,
      ToolboxPublicShareInterstitialKind.filebinSafetyConfirmation,
    );
    expect(result?.uri, uri);
    expect(result?.cookies, <Cookie>[cookie]);
  });

  test('parses nested Filebin confirmation markup structurally', () {
    final uri = Uri.parse('https://filebin.net/0123456789abcdef/file.png');
    final result = ToolboxPublicShareNetworkInterstitial.resolve(
      requestUri: uri,
      html:
          '''
        <!doctype html>
        <html>
          <head><title> Please\n read </title></head>
          <body>
            <a data-purpose="download" href="$uri">
              <span>Proceed</span> to <strong>download</strong>
            </a>
          </body>
        </html>
      ''',
      responseCookies: <Cookie>[_filebinCookie()],
    );

    expect(
      result?.kind,
      ToolboxPublicShareInterstitialKind.filebinSafetyConfirmation,
    );
  });
}

void _registerFilebinRejectionTests() {
  test('rejects each invalid Filebin confirmation property', () {
    final uri = Uri.parse('https://filebin.net/0123456789abcdef/file.png');
    final invalidCases = <({String html, List<Cookie> cookies, String reason})>[
      (
        html: _filebinHtml(title: 'Unexpected'),
        cookies: <Cookie>[_filebinCookie()],
        reason: 'title',
      ),
      (
        html: _filebinHtml(href: 'https://attacker.example/file.png'),
        cookies: <Cookie>[_filebinCookie()],
        reason: 'cross-domain link',
      ),
      (
        html: _filebinHtml(
          href: 'https://filebin.net/0123456789abcdef/other.png',
        ),
        cookies: <Cookie>[_filebinCookie()],
        reason: 'different resource',
      ),
      (
        html: _filebinHtml(),
        cookies: <Cookie>[_filebinCookie(secure: false)],
        reason: 'insecure cookie',
      ),
      (
        html: _filebinHtml(),
        cookies: <Cookie>[_filebinCookie(httpOnly: false)],
        reason: 'script-readable cookie',
      ),
      (
        html: _filebinHtml(),
        cookies: <Cookie>[_filebinCookie(value: 'not-a-date')],
        reason: 'malformed cookie value',
      ),
      (
        html: _filebinHtml(),
        cookies: <Cookie>[_filebinCookie(), _filebinCookie()],
        reason: 'duplicate verification cookies',
      ),
      (
        html:
            '${_filebinHtml()}'
            '<a href="https://filebin.net/0123456789abcdef/file.png">'
            'Proceed to download</a>',
        cookies: <Cookie>[_filebinCookie()],
        reason: 'duplicate confirmation links',
      ),
    ];

    for (final invalidCase in invalidCases) {
      expect(
        ToolboxPublicShareNetworkInterstitial.resolve(
          requestUri: uri,
          html: invalidCase.html,
          responseCookies: invalidCase.cookies,
        ),
        isNull,
        reason: invalidCase.reason,
      );
    }
  });
}

String _filebinHtml({
  String title = 'Please read',
  String href = 'https://filebin.net/0123456789abcdef/file.png',
}) {
  return '''
    <html>
      <head><title>$title</title></head>
      <body><a href="$href">Proceed to download</a></body>
    </html>
  ''';
}

Cookie _filebinCookie({
  String value = '2024-05-24',
  bool secure = true,
  bool httpOnly = true,
}) {
  return Cookie('verified', value)
    ..path = '/'
    ..secure = secure
    ..httpOnly = httpOnly;
}

void _registerCandidateTest() {
  test('only classifies known HTTPS share pages with HTML responses', () {
    expect(
      ToolboxPublicShareNetworkInterstitial.isCandidate(
        Uri.parse('https://filebin.net/bin/file.png'),
        'text/html',
      ),
      isTrue,
    );
    expect(
      ToolboxPublicShareNetworkInterstitial.isCandidate(
        Uri.parse('https://filebin.net/bin/file.png'),
        'image/png',
      ),
      isFalse,
    );
    expect(
      ToolboxPublicShareNetworkInterstitial.isCandidate(
        Uri.parse('https://attacker.example/bin/file.png'),
        'text/html',
      ),
      isFalse,
    );
    expect(
      ToolboxPublicShareNetworkInterstitial.isCandidate(
        Uri.parse('https://tmpfiles.org/share123/file.png'),
        'text/html',
      ),
      isFalse,
    );
  });
}
