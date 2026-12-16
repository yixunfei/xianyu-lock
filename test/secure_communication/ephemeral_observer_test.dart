import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/software_ephemeral_session.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('an observer failure cannot prevent other owners seeing revocation', () {
    final lifecycle = SoftwareEphemeralSessionController()..acknowledgeRisk();
    final failures = <Object>[];
    var revoked = false;
    lifecycle.addListener(() => throw StateError('observer failed'));
    lifecycle.addListener(() => revoked = !lifecycle.riskAcknowledged);
    runZonedGuarded(
      () => lifecycle.revoke(reason: 'test'),
      (error, _) => failures.add(error),
    );
    expect(revoked, isTrue);
    expect(failures, hasLength(1));
    // Remove the deliberately broken observer before normal disposal.
    runZonedGuarded(lifecycle.dispose, (error, _) {});
  });

  test(
    'removed observers do not receive later callbacks in a notification',
    () {
      final lifecycle = SoftwareEphemeralSessionController();
      var called = false;
      void removed() => called = true;
      lifecycle.addListener(() => lifecycle.removeListener(removed));
      lifecycle.addListener(removed);
      lifecycle.acknowledgeRisk();
      expect(called, isFalse);
      lifecycle.dispose();
    },
  );

  test(
    'disposed lifecycle cannot acknowledge risk or advance generations again',
    () {
      final lifecycle = SoftwareEphemeralSessionController()..acknowledgeRisk();
      lifecycle.dispose();
      final generation = lifecycle.generation;
      lifecycle.dispose();
      lifecycle.onLifecycle(SoftwareEphemeralHostLifecycle.resumed);
      expect(lifecycle.acknowledgeRisk(), isFalse);
      expect(lifecycle.generation, generation);
    },
  );
}
