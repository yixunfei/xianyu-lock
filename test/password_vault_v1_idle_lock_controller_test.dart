import 'dart:async';

import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_idle_lock_controller.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('activity replaces the previous timeout lease', () {
    final timers = <_FakeTimer>[];
    final controller = PasswordVaultV1IdleLockController(
      timerFactory: (duration, callback) {
        final timer = _FakeTimer(duration, callback);
        timers.add(timer);
        return timer;
      },
    );
    var locks = 0;

    controller.reset(
      unlocked: true,
      timeout: const Duration(minutes: 5),
      onTimeout: () => locks++,
    );
    controller.reset(
      unlocked: true,
      timeout: const Duration(minutes: 5),
      onTimeout: () => locks++,
    );
    timers.first.fire();
    expect(locks, 0);
    timers.last.fire();
    expect(locks, 1);
  });

  test('lock and dispose cancel all pending callbacks', () {
    final timers = <_FakeTimer>[];
    final controller = PasswordVaultV1IdleLockController(
      timerFactory: (duration, callback) {
        final timer = _FakeTimer(duration, callback);
        timers.add(timer);
        return timer;
      },
    );
    var locks = 0;
    controller.reset(
      unlocked: true,
      timeout: const Duration(minutes: 1),
      onTimeout: () => locks++,
    );
    controller.cancel();
    timers.last.fire();
    controller.reset(
      unlocked: true,
      timeout: const Duration(minutes: 1),
      onTimeout: () => locks++,
    );
    controller.dispose();
    timers.last.fire();
    expect(locks, 0);
  });
}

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
