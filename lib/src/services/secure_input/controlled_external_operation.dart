import 'package:flutter/foundation.dart';

/// Process-wide accounting for application-initiated operations that can
/// temporarily transfer focus to an operating-system surface.
///
/// Every operation owns a distinct token. This lets one module replace or
/// overlap picker calls without one completion accidentally releasing another
/// operation's soft-boundary allowance.
abstract final class ControlledExternalOperationRegistry {
  static final Map<Object, ControlledExternalOperationLease> _tokens =
      <Object, ControlledExternalOperationLease>{};
  static final Set<VoidCallback> _listeners = <VoidCallback>{};
  static int _pickerRevocationGeneration = 0;
  static int get pickerRevocationGeneration => _pickerRevocationGeneration;

  static bool get hasActiveOperations => _tokens.isNotEmpty;

  /// A deferred blur belongs only to the leases active when it arrived.
  static bool Function() captureSoftBoundaryAllowance() {
    final leases = _tokens.values
        .where(
          (lease) =>
              !lease._pickerBlurConsumed &&
              (lease._canDeferNativeHostBlur?.call() ?? true),
        )
        .toList(growable: false);
    for (final lease in leases) {
      if (lease._onPickerRevoked != null) lease._pickerBlurConsumed = true;
    }
    return () => leases.any((lease) => _tokens.containsKey(lease._token));
  }

  /// Cancels picker admission synchronously on route and security boundaries.
  /// Other external operation types retain their own invalidation rules.
  static void revokePickers() {
    _pickerRevocationGeneration++;
    for (final lease in _tokens.values.toList(growable: false)) {
      if (lease.isActive) lease._onPickerRevoked?.call();
    }
  }

  /// Registers an observer for a token-set transition.
  ///
  /// The registry deliberately exposes no token identities: callers only need
  /// to know whether an application-owned external surface is still active.
  /// This keeps process-level boundary handling independent from individual
  /// feature modules and prevents one module from releasing another's lease.
  static VoidCallback addListener(VoidCallback listener) {
    _listeners.add(listener);
    return () => _listeners.remove(listener);
  }

  static ControlledExternalOperationLease acquire({
    required String purpose,
    VoidCallback? onPickerRevoked,
    bool Function()? canDeferNativeHostBlur,
  }) {
    if (purpose.isEmpty || purpose.length > 128) {
      throw ArgumentError.value(purpose, 'purpose');
    }
    final token = Object();
    final lease = ControlledExternalOperationLease._(
      token,
      purpose,
      onPickerRevoked,
      canDeferNativeHostBlur,
    );
    _tokens[token] = lease;
    _notifyChanged();
    return lease;
  }

  static void _release(Object token) {
    if (!_tokens.containsKey(token)) return;
    _tokens.remove(token);
    _notifyChanged();
  }

  static void _notifyChanged() {
    for (final listener in _listeners.toList(growable: false)) {
      listener();
    }
  }

  @visibleForTesting
  static void resetForTesting() {
    _tokens.clear();
    _notifyChanged();
  }
}

final class ControlledExternalOperationLease {
  ControlledExternalOperationLease._(
    this._token,
    this.purpose,
    this._onPickerRevoked,
    this._canDeferNativeHostBlur,
  );

  final Object _token;
  final String purpose;
  final VoidCallback? _onPickerRevoked;
  final bool Function()? _canDeferNativeHostBlur;
  bool _released = false;
  bool _pickerBlurConsumed = false;

  bool get isActive => !_released;

  void release() {
    if (_released) {
      return;
    }
    _released = true;
    ControlledExternalOperationRegistry._release(_token);
  }
}
