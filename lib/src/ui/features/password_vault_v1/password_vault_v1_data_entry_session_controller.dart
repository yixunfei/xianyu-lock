import 'dart:async';

import 'package:flutter/foundation.dart';

import '../../../services/secure_input/controlled_external_operation.dart';
import '../../../services/password_vault_v1/password_vault_v1_models.dart';

typedef PasswordVaultV1DataEntryTimerFactory = Timer Function(
  Duration duration,
  void Function() callback,
);
typedef PasswordVaultV1MonotonicClock = Duration Function();

enum PasswordVaultV1DataEntrySessionEndReason {
  user,
  expired,
  identityChanged,
  locked,
  detached,
  disposed,
}

/// Grants a short, identity-bound window for repeatedly adding new records.
///
/// The lease deliberately ignores data-generation changes so successful adds
/// can continue, but it remains bound to the same in-memory session, vault,
/// view, and credential generation.
final class PasswordVaultV1DataEntrySessionController extends ChangeNotifier {
  PasswordVaultV1DataEntrySessionController({
    PasswordVaultV1MonotonicClock? clock,
    PasswordVaultV1DataEntryTimerFactory? timerFactory,
  }) : _clock = clock ?? _defaultClock,
       _timerFactory = timerFactory ?? Timer.new;

  static const Duration maximumDuration = Duration(minutes: 10);
  static const Duration _tickInterval = Duration(seconds: 1);
  static final Stopwatch _processClock = Stopwatch()..start();

  final PasswordVaultV1MonotonicClock _clock;
  final PasswordVaultV1DataEntryTimerFactory _timerFactory;

  Timer? _expiryTimer;
  Timer? _tickTimer;
  ControlledExternalOperationLease? _focusBoundaryLease;
  Object? _sessionIdentity;
  String? _vaultId;
  String? _viewId;
  int? _credentialGeneration;
  Duration? _deadline;
  VoidCallback? _onExpired;
  bool _active = false;
  bool _disposed = false;
  PasswordVaultV1DataEntrySessionEndReason? _lastEndReason;

  static Duration _defaultClock() => _processClock.elapsed;

  bool get isActive => _active && !_disposed;

  Duration get remaining {
    final deadline = _deadline;
    if (!isActive || deadline == null) {
      return Duration.zero;
    }
    final value = deadline - _clock();
    return value > Duration.zero ? value : Duration.zero;
  }

  PasswordVaultV1DataEntrySessionEndReason? get lastEndReason => _lastEndReason;

  void start({
    required Object sessionIdentity,
    required PasswordVaultV1Lineage lineage,
    Duration duration = maximumDuration,
    required VoidCallback onExpired,
  }) {
    if (_disposed) {
      throw StateError('The data-entry session controller is disposed.');
    }
    if (duration <= Duration.zero || duration > maximumDuration) {
      throw ArgumentError.value(duration, 'duration');
    }
    _cancelTimers();
    _releaseFocusBoundaryLease();
    _sessionIdentity = sessionIdentity;
    _vaultId = lineage.vaultId;
    _viewId = lineage.viewId;
    _credentialGeneration = lineage.credentialGeneration;
    _deadline = _clock() + duration;
    _onExpired = onExpired;
    _lastEndReason = null;
    _active = true;
    // The bounded mode intentionally permits a soft focus departure while
    // the user copies source data from another application.
    _focusBoundaryLease = ControlledExternalOperationRegistry.acquire(
      purpose: 'password-vault-v1-continuous-entry',
    );
    _expiryTimer = _timerFactory(duration, _expire);
    _scheduleTick();
    notifyListeners();
  }

  bool allowsNewRecord({
    required Object sessionIdentity,
    required PasswordVaultV1Lineage lineage,
  }) {
    if (!_reconcileExpiry()) {
      return false;
    }
    final matches =
        identical(_sessionIdentity, sessionIdentity) &&
        _vaultId == lineage.vaultId &&
        _viewId == lineage.viewId &&
        _credentialGeneration == lineage.credentialGeneration;
    if (!matches) {
      end(PasswordVaultV1DataEntrySessionEndReason.identityChanged);
    }
    return matches;
  }

  bool reconcile({
    required Object sessionIdentity,
    required PasswordVaultV1Lineage lineage,
  }) => allowsNewRecord(sessionIdentity: sessionIdentity, lineage: lineage);

  void end(PasswordVaultV1DataEntrySessionEndReason reason) {
    if (!_active) {
      return;
    }
    _cancelTimers();
    _clearLease();
    _lastEndReason = reason;
    notifyListeners();
  }

  bool _reconcileExpiry() {
    if (!isActive) {
      return false;
    }
    if (remaining <= Duration.zero) {
      _expire();
      return false;
    }
    return true;
  }

  void _expire() {
    if (!_active || _disposed) {
      return;
    }
    final callback = _onExpired;
    _cancelTimers();
    _clearLease();
    _lastEndReason = PasswordVaultV1DataEntrySessionEndReason.expired;
    notifyListeners();
    callback?.call();
  }

  void _scheduleTick() {
    if (!isActive) {
      return;
    }
    final delay = remaining < _tickInterval ? remaining : _tickInterval;
    if (delay <= Duration.zero) {
      _expire();
      return;
    }
    _tickTimer = _timerFactory(delay, () {
      _tickTimer = null;
      if (!_reconcileExpiry()) {
        return;
      }
      notifyListeners();
      _scheduleTick();
    });
  }

  void _cancelTimers() {
    _expiryTimer?.cancel();
    _tickTimer?.cancel();
    _expiryTimer = null;
    _tickTimer = null;
  }

  void _clearLease() {
    _releaseFocusBoundaryLease();
    _active = false;
    _sessionIdentity = null;
    _vaultId = null;
    _viewId = null;
    _credentialGeneration = null;
    _deadline = null;
    _onExpired = null;
  }

  void _releaseFocusBoundaryLease() {
    _focusBoundaryLease?.release();
    _focusBoundaryLease = null;
  }

  @override
  void dispose() {
    if (_disposed) {
      return;
    }
    _cancelTimers();
    _clearLease();
    _lastEndReason = PasswordVaultV1DataEntrySessionEndReason.disposed;
    _disposed = true;
    super.dispose();
  }
}
