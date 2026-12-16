import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/relay_authorization.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/authorized_relay_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ciphertext_relay.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

String relayEncoding(int size, int value) =>
    base64Url.encode(List.filled(size, value)).replaceAll('=', '');

String relayCredentials({
  String permission = 'send',
  int generation = 9,
  int binding = 9,
  int lifetime = 300,
  int objectBytes = 4,
}) => jsonEncode({
  'version': 1,
  'type': 'cvt-relay-authorization',
  'route': relayEncoding(16, 2),
  'token': relayEncoding(32, 3),
  'permission': permission,
  'generation': relayEncoding(16, generation),
  'bindingDigest': relayEncoding(32, binding),
  'objectBytes': objectBytes,
  'expiresAt': DateTime.now().millisecondsSinceEpoch ~/ 1000 + lifetime,
});

class RelayClientFixture {
  RelayClientFixture({String permission = 'send', int objectBytes = 4})
    : authorization = RelayAuthorization.decode(
        relayCredentials(permission: permission, objectBytes: objectBytes),
      );
  final RelayAuthorization authorization;
  bool current = true;
  bool protocolSupported = true;
  bool serverAuthorized = true;
  final requests = <http.Request>[];
  Uint8List? stored;
  late final capability = BlindMailboxCapability(
    endpoint: Uri.parse('https://relay.example/relay/v1/objects'),
    routeTag: authorization.routeTag,
    bucketBytes: authorization.objectBytes,
  );
  late final client = AuthorizedRelayClient(
    MockClient((request) async {
      requests.add(request);
      if (request.method == 'HEAD') {
        return http.Response(
          '',
          serverAuthorized ? 204 : 403,
          headers: {
            'content-length': '0',
            'cache-control': 'no-store',
            'x-cvt-mailbox-protocol': '1',
            'x-cvt-mailbox-max-object-bytes': '786432',
            if (protocolSupported) 'x-cvt-authorized-relay-protocol': '1',
          },
        );
      }
      if (request.method == 'PUT') {
        stored = Uint8List.fromList(request.bodyBytes);
        return http.Response('', 201, headers: {'content-length': '0'});
      }
      if (request.method == 'DELETE') {
        stored = null;
        return http.Response('', 204, headers: {'content-length': '0'});
      }
      return http.Response.bytes(
        stored ?? [],
        stored == null ? 404 : 200,
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': (stored?.length ?? 0).toString(),
        },
      );
    }),
    authorization: authorization,
    capability: capability,
    isCurrent: () => current,
  );

  Future<SecureCiphertextRelayAdapter> connect() async {
    final verifier = BlindMailboxDeploymentVerifier.withClient(client);
    try {
      final mailbox = await verifier.verifyAndCreateAdapter(
        capability: capability,
      );
      return SecureCiphertextRelayAdapter.authorized(
        mailbox,
        authorization,
        () => current,
      );
    } finally {
      verifier.close();
    }
  }
}
