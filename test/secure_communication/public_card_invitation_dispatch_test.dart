import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_card_invitation_dispatch.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List _bytes(int count, int value) =>
    Uint8List.fromList(List.filled(count, value));

final entry = PublicContactCardIngressEntry(
  entryId: _bytes(16, 1),
  routeTag: _bytes(16, 2),
  keyPackageReference: _bytes(32, 3),
  createdAtSlot: 10,
  expiresAtSlot: 20,
);

SecureCommunicationArtifact artifact({
  String kind = 'invitation',
  int role = 1,
  int id = 1,
}) => SecureCommunicationArtifact(
  kind: kind,
  generation: _bytes(16, id),
  senderRole: role,
  slot: 11,
  bytes: _bytes(64, 4),
);

void main() {
  _dispatchBindingTests();
  _dispatchLifecycleTests();
}

void _dispatchBindingTests() {
  test('explicit dispatch forwards the original invitation only after configuration', () async {
    final events = <String>[];
    final original = artifact();
    await const PublicCardInvitationDispatch().send(
      entry: entry,
      artifact: original,
      configuredRoute: entry.routeTag,
      configuredBytes: original.encode().length,
      currentSlot: () => 12,
      revalidate: () async => events.add('admit'),
      configure: () async => events.add('configure'),
      sendRecorded: (sent) async {
        expect(identical(sent, original), isTrue);
        events.add('recorded-send');
      },
    );
    expect(events, ['admit', 'configure', 'admit', 'recorded-send', 'admit']);
  });

  test(
    'wrong kind, role, generation, route or length never reaches the provider',
    () async {
      for (final value in [
        (artifact(kind: 'message'), entry.routeTag, 0),
        (artifact(role: 2), entry.routeTag, 0),
        (artifact(id: 5), entry.routeTag, 0),
        (artifact(), _bytes(16, 9), 0),
        (artifact(), entry.routeTag, 1),
      ]) {
        var configured = false;
        await expectLater(
          const PublicCardInvitationDispatch().send(
            entry: entry,
            artifact: value.$1,
            configuredRoute: value.$2,
            configuredBytes: value.$1.encode().length + value.$3,
            currentSlot: () => 12,
            revalidate: () async {},
            configure: () async => configured = true,
            sendRecorded: (_) async => fail('Invalid invitation sent'),
          ),
          throwsFormatException,
        );
        expect(configured, isFalse);
      }
    },
  );
}

void _dispatchLifecycleTests() {
  test(
    'expiry or session withdrawal during configuration prevents all sends',
    () async {
      for (final withdraw in [false, true]) {
        var now = 12;
        var current = true;
        final original = artifact();
        await expectLater(
          const PublicCardInvitationDispatch().send(
            entry: entry,
            artifact: original,
            configuredRoute: entry.routeTag,
            configuredBytes: original.encode().length,
            currentSlot: () => now,
            revalidate: () async {
              if (!current) throw StateError('withdrawn');
            },
            configure: () async {
              if (withdraw) {
                current = false;
              } else {
                now = 20;
              }
            },
            sendRecorded: (_) async => fail('Late invitation sent'),
          ),
          withdraw ? throwsStateError : throwsFormatException,
        );
      }
    },
  );

  test('recorded-send rejection propagates without regenerating or retrying ciphertext', () async {
    final original = artifact();
    var calls = 0;
    await expectLater(
      const PublicCardInvitationDispatch().send(
        entry: entry,
        artifact: original,
        configuredRoute: entry.routeTag,
        configuredBytes: original.encode().length,
        currentSlot: () => 12,
        revalidate: () async {},
        configure: () async {},
        sendRecorded: (sent) async {
          calls++;
          expect(identical(sent, original), isTrue);
          throw StateError('Pending original send requires reconciliation');
        },
      ),
      throwsStateError,
    );
    expect(calls, 1);
  });
}
