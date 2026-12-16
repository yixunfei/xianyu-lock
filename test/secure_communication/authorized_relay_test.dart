import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/relay_authorization.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_relay_settings.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

import 'authorized_relay_support.dart';
import 'product_flow_support.dart';
import 'loopback_tls.dart';

void main() {
  _configurationTests();
  _transportTests();
  _ownershipTests();
}

void _configurationTests() {
  test('relay configuration matches native peer binding and conversation', () {
    final pem = File('$loopbackTlsRoot/localhost_certificate.pem')
        .readAsStringSync();
    SecureCommunicationRelaySettings parse(String value) =>
        SecureCommunicationRelaySettings.parse(
          endpoint: 'https://relay.example/relay/v1/objects',
          certificatePem: pem,
          credentials: value,
          admission: FlowAdmission(),
          generation: flowBytes(16, 9),
        );
    expect(parse(relayCredentials()).authorization.canSend, isTrue);
    for (final value in [
      relayCredentials(binding: 8),
      relayCredentials(generation: 8),
    ]) {
      expect(() => parse(value), throwsFormatException);
    }
  });
  test('expiry, overlong lifetimes, extra fields and noncanonical credentials fail closed', () {
    for (final value in [
      relayCredentials(lifetime: 0),
      relayCredentials(lifetime: 602),
      relayCredentials().replaceFirst(jsonEncode('send'), jsonEncode('both')),
      relayCredentials().replaceFirst(
        relayEncoding(32, 3),
        '${relayEncoding(32, 3)}=',
      ),
      relayCredentials().replaceFirst('{', '{${jsonEncode('extra')}:0,'),
    ]) {
      expect(() => RelayAuthorization.decode(value), throwsFormatException);
    }
    final grant = RelayAuthorization.decode(relayCredentials());
    expect(() => grant.generation[0] = 7, throwsUnsupportedError);
    expect(grant.toString(), isNot(contains(relayEncoding(32, 3))));
  });
  for (final failure in ['protocol', 'authorization']) {
    test('server $failure is verified before relay admission', () async {
      final fixture = RelayClientFixture();
      addTearDown(fixture.client.close);
      fixture.protocolSupported = failure != 'protocol';
      fixture.serverAuthorized = failure != 'authorization';
      await expectLater(
        fixture.connect(),
        throwsA(isA<SecureMailboxException>()),
      );
      expect(fixture.requests.single.method, 'HEAD');
      expect(fixture.requests.single.url, fixture.capability.objectUri());
    });
  }
}

void _transportTests() {
  test(
    'authorized PUT retains exact bytes, receipt and credential headers',
    () async {
      final fixture = RelayClientFixture();
      addTearDown(fixture.client.close);
      final adapter = await fixture.connect();
      addTearDown(adapter.close);
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4]));
      final operation = adapter.operationIdFor(capsule);
      final receipt = await adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.relay,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
      );
      expect(receipt.operationId, operation);
      expect(receipt.transport, SecureTransportKind.relay);
      expect(fixture.stored, capsule.bytes);
      for (final request in fixture.requests) {
        expect(
          request.headers['authorization'],
          fixture.authorization.headers['authorization'],
        );
        expect(request.headers['x-cvt-generation'], relayEncoding(16, 9));
        expect(request.url, fixture.capability.objectUri());
        expect(request.followRedirects, isFalse);
      }
      await expectLater(
        adapter.receive(timeout: const Duration(seconds: 1)),
        throwsStateError,
      );
    },
  );
  test('receive grant can GET but never advertise a send capability', () async {
    final fixture = RelayClientFixture(permission: 'receive')
      ..stored = Uint8List.fromList([1, 2, 3, 4]);
    addTearDown(fixture.client.close);
    final adapter = await fixture.connect();
    addTearDown(adapter.close);
    expect((await adapter.capability()).usable, isFalse);
    expect(adapter.canReceive, isTrue);
    expect(
      (await adapter.receive(timeout: const Duration(seconds: 1)))!.bytes,
      [1, 2, 3, 4],
    );
    expect(
      () => adapter.operationIdFor(
        OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4])),
      ),
      throwsStateError,
    );
    expect(fixture.requests.map((r) => r.method), ['HEAD', 'GET']);
  });
}

void _ownershipTests() {
  test('scope revocation stops network use and explicit revoke closes both directions', () async {
    final fixture = RelayClientFixture();
    addTearDown(fixture.client.close);
    final adapter = await fixture.connect();
    fixture.current = false;
    expect((await adapter.capability()).usable, isFalse);
    expect(
      () => adapter.operationIdFor(
        OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4])),
      ),
      throwsStateError,
    );
    expect(fixture.requests, hasLength(1));
    await adapter.revokeAuthorization();
    expect(fixture.requests.map((r) => r.method), ['HEAD', 'DELETE']);
    expect((await adapter.capability()).usable, isFalse);
  });
  test(
    'credentials cannot be redirected or forwarded to another route',
    () async {
      final fixture = RelayClientFixture();
      addTearDown(fixture.client.close);
      for (final uri in [
        Uri.parse('https://elsewhere.example/relay/v1/objects/x'),
        fixture.capability.objectUri().replace(query: 'alias=1'),
      ]) {
        final request = http.AbortableRequest('PUT', uri)
          ..followRedirects = false
          ..persistentConnection = false;
        expect(
          () => fixture.client.send(request),
          throwsA(isA<SecureMailboxException>()),
        );
      }
      expect(fixture.requests, isEmpty);
    },
  );
}
