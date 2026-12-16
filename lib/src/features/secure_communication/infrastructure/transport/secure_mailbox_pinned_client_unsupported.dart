import 'dart:typed_data';

import 'package:http/http.dart' as http;

http.Client createSecureMailboxPinnedClient({
  required List<Uint8List> trustAnchorsPem,
  required Duration connectionTimeout,
}) => throw UnsupportedError(
  'Pinned secure-mailbox transport is unavailable on this platform.',
);
