import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

http.Client createSecureMailboxPinnedClient({
  required List<Uint8List> trustAnchorsPem,
  required Duration connectionTimeout,
}) {
  final context = SecurityContext(withTrustedRoots: false);
  for (final certificate in trustAnchorsPem) {
    context.setTrustedCertificatesBytes(certificate);
  }
  final native = HttpClient(context: context)
    ..autoUncompress = false
    ..connectionTimeout = connectionTimeout
    ..idleTimeout = connectionTimeout
    ..maxConnectionsPerHost = 2
    ..userAgent = null
    ..findProxy = ((_) => 'DIRECT')
    ..badCertificateCallback = (_, _, _) => false;
  return IOClient(native);
}
