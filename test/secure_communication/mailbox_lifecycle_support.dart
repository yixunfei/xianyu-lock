import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

final mailboxCapsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4]));
final mailboxCapability = BlindMailboxCapability(
  endpoint: Uri.parse('https://mailbox.example/v1/objects'),
  routeTag: Uint8List.fromList(List.filled(16, 42)),
  bucketBytes: 4,
);
const mailboxSelection = SecureTransportSelection(
  kind: SecureTransportKind.mailbox,
  explicitUserChoice: true,
);

http.StreamedResponse mailboxResponse(
  int status, {
  List<int> body = const [],
}) => http.StreamedResponse(Stream.value(body), status);

final class LifecycleMailboxClient extends http.BaseClient {
  LifecycleMailboxClient(this.handler);
  final Future<http.StreamedResponse> Function(http.BaseRequest) handler;
  int calls = 0;
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (request.url.path == '/v1/status') {
      return http.StreamedResponse(
        const Stream.empty(),
        204,
        headers: {
          'x-cvt-mailbox-protocol': '1',
          'x-cvt-mailbox-max-object-bytes': '4',
          'cache-control': 'no-store',
        },
      );
    }
    calls++;
    return handler(request);
  }

  @override
  void close() => closed = true;
}

Future<BlindMailboxHttpAdapter> admittedMailbox(
  LifecycleMailboxClient client,
) =>
    BlindMailboxDeploymentVerifier.withClient(client)
        .verifyAndCreateAdapter(capability: mailboxCapability);

Future<TransportDispatchReceipt> dispatchMailbox(
  BlindMailboxHttpAdapter adapter, {
  Duration total = const Duration(seconds: 2),
  Duration idle = const Duration(seconds: 1),
}) => adapter.sendExact(
  capsule: mailboxCapsule,
  selection: mailboxSelection,
  totalTimeout: total,
  idleTimeout: idle,
);
