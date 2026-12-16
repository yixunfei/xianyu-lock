import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_data_entry_session_controller.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('lease permits data generations but rejects credential changes', () {
    var now = Duration.zero;
    final timers = <_FakeTimer>[];
    final controller = PasswordVaultV1DataEntrySessionController(
      clock: () => now,
      timerFactory: (duration, callback) {
        final timer = _FakeTimer(duration, callback);
        timers.add(timer);
        return timer;
      },
    );
    addTearDown(controller.dispose);
    final session = Object();
    controller.start(
      sessionIdentity: session,
      lineage: _lineage(),
      onExpired: () {},
    );

    expect(
      controller.allowsNewRecord(
        sessionIdentity: session,
        lineage: _lineage(generation: 9, commitIdHex: 'next'),
      ),
      isTrue,
    );
    expect(
      controller.allowsNewRecord(
        sessionIdentity: session,
        lineage: _lineage(credentialGeneration: 4),
      ),
      isFalse,
    );
    expect(
      controller.lastEndReason,
      PasswordVaultV1DataEntrySessionEndReason.identityChanged,
    );
    expect(timers.every((timer) => !timer.isActive), isTrue);
  });

  test('fixed deadline expires and invokes the lock callback once', () {
    var now = Duration.zero;
    final timers = <_FakeTimer>[];
    var expirations = 0;
    final controller = PasswordVaultV1DataEntrySessionController(
      clock: () => now,
      timerFactory: (duration, callback) {
        final timer = _FakeTimer(duration, callback);
        timers.add(timer);
        return timer;
      },
    );
    addTearDown(controller.dispose);
    controller.start(
      sessionIdentity: Object(),
      lineage: _lineage(),
      onExpired: () => expirations++,
    );

    now = const Duration(minutes: 10);
    timers.first.fire();
    timers.skip(1).forEach((timer) => timer.fire());

    expect(controller.isActive, isFalse);
    expect(expirations, 1);
    expect(
      controller.lastEndReason,
      PasswordVaultV1DataEntrySessionEndReason.expired,
    );
  });

  test('maximum duration cannot be extended', () {
    final controller = PasswordVaultV1DataEntrySessionController();

    expect(
      () => controller.start(
        sessionIdentity: Object(),
        lineage: _lineage(),
        duration: const Duration(minutes: 11),
        onExpired: () {},
      ),
      throwsArgumentError,
    );
    controller.dispose();
  });
}

PasswordVaultV1Lineage _lineage({
  int generation = 7,
  int credentialGeneration = 3,
  String commitIdHex = 'commit',
}) => PasswordVaultV1Lineage(
  vaultId: 'vault',
  viewId: 'view',
  generation: generation,
  credentialGeneration: credentialGeneration,
  commitIdHex: commitIdHex,
  parentCommitIdHex: 'parent',
  partitionRootHex: 'root',
  partitionLength: 4,
);

final class _FakeTimer implements Timer {
  _FakeTimer(this.duration, this.callback);

  final Duration duration;
  final void Function() callback;
  bool _active = true;

  void fire() {
    if (!_active) {
      return;
    }
    _active = false;
    callback();
  }

  @override
  bool get isActive => _active;

  @override
  int get tick => _active ? 0 : 1;

  @override
  void cancel() => _active = false;
}
