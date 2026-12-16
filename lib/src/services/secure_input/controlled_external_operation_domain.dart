import 'controlled_external_operation.dart';

/// Page-scoped ownership for an application-initiated operating-system UI.
///
/// The process registry records every operation independently, while this
/// domain prevents one page from treating a different page's lease as its own
/// focus-loss allowance. Every operation keeps an independent lease so stale
/// completion from one platform surface cannot release a newer or overlapping
/// operation owned by the same page.
final class ToolboxExternalOperationDomain {
  ToolboxExternalOperationDomain({
    required this.scope,
    this.allowsConcurrentOperations = true,
  }) {
    if (scope.isEmpty || scope.length > 48) {
      throw ArgumentError.value(scope, 'scope');
    }
  }

  final String scope;
  final bool allowsConcurrentOperations;
  final Set<ToolboxExternalOperationLease> _active =
      <ToolboxExternalOperationLease>{};
  bool _disposed = false;

  bool get hasActiveOperation => _active.isNotEmpty;

  /// Returns null after this page domain has been disposed.
  ToolboxExternalOperationLease? tryAcquire({
    required String purpose,
    void Function()? onPickerRevoked,
    bool Function()? canDeferNativeHostBlur,
  }) {
    if (_disposed || !allowsConcurrentOperations && _active.isNotEmpty) {
      return null;
    }
    if (purpose.isEmpty || purpose.length > 64) {
      throw ArgumentError.value(purpose, 'purpose');
    }
    final lease = ToolboxExternalOperationLease._(
      domain: this,
      purpose: purpose,
      onPickerRevoked: onPickerRevoked,
      registryLease: ControlledExternalOperationRegistry.acquire(
        purpose: 'external:$scope:$purpose',
        onPickerRevoked: onPickerRevoked,
        canDeferNativeHostBlur: canDeferNativeHostBlur,
      ),
    );
    _active.add(lease);
    return lease;
  }

  bool isCurrent(ToolboxExternalOperationLease lease) =>
      !_disposed && _active.contains(lease) && lease.isActive;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    for (final lease in _active.toList(growable: false)) {
      lease._onPickerRevoked?.call();
      lease.release();
    }
  }

  void _release(ToolboxExternalOperationLease lease) {
    _active.remove(lease);
  }
}

/// One non-reusable page ownership capability.
///
/// Releasing a stale lease is harmless and cannot release a newer operation
/// owned by the same page.
final class ToolboxExternalOperationLease {
  ToolboxExternalOperationLease._({
    required this._domain,
    required this.purpose,
    required this._onPickerRevoked,
    required this._registryLease,
  });

  final ToolboxExternalOperationDomain _domain;
  final ControlledExternalOperationLease _registryLease;
  final void Function()? _onPickerRevoked;
  final String purpose;
  bool _released = false;

  bool get isActive => !_released;

  bool get isCurrent => !_released && _domain.isCurrent(this);

  void release() {
    if (_released) {
      return;
    }
    _released = true;
    _domain._release(this);
    _registryLease.release();
  }
}
