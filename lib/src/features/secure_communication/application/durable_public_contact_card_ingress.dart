import 'dart:async';
import 'dart:typed_data';

import 'public_contact_card_catalog.dart';
import 'public_contact_card_ingress.dart';

/// The production ingress owns a persisted native reservation before GET.
/// It accepts success only after rereading the native terminal MLS aggregate.
/// Timed-out I/O continues to own this executor until the underlying future
/// settles or the owner confirms quiescence and durable-state recovery.
final class DurablePublicContactCardIngress {
  DurablePublicContactCardIngress({
    required this.catalog,
    required this.objects,
    required this.admission,
    required this.recoverOperations,
    this.storageTimeout = const Duration(seconds: 5),
    this.networkTimeout = const Duration(seconds: 30),
    this.admissionTimeout = const Duration(seconds: 180),
  }) {
    for (final duration in [storageTimeout, networkTimeout, admissionTimeout]) {
      if (duration <= Duration.zero) throw ArgumentError.value(duration);
    }
  }

  final PublicContactCardCatalogGateway catalog;
  final PublicContactCardObjectPort objects;
  final PublicContactCardSessionAdmission admission;
  final Duration storageTimeout;
  final Duration networkTimeout;
  final Duration admissionTimeout;

  /// Must cancel/quiesce all three ports and reconcile native durable state
  /// before completing. A timeout alone is never cancellation evidence.
  final Future<void> Function() recoverOperations;
  bool _busy = false;
  int _operationGeneration = 0;
  Future<void>? _recovery;
  bool get recoveryRequired => _hasUnsettledOperation || _recovery != null;

  /// Retryable recovery for a hung port. Late futures from the abandoned
  /// generation cannot release ownership of a subsequent operation.
  Future<void> recover() async {
    if (_busy) throw StateError('Public card ingress is still active.');
    if (!recoveryRequired) return;
    _busy = true;
    try {
      final pending = _recovery ??= Future<void>.sync(recoverOperations).then(
        (_) {
          _operationGeneration++;
          _hasUnsettledOperation = false;
          _recovery = null;
        },
        onError: (Object error, StackTrace stack) {
          _hasUnsettledOperation = true;
          _recovery = null;
          Error.throwWithStackTrace(error, stack);
        },
      );
      // A timed-out recovery still owns the ports until it actually settles.
      // Repeated requests observe it; they never start overlapping recovery.
      await pending.timeout(storageTimeout);
    } finally {
      _busy = false;
    }
  }

  Future<PublicContactCardIngressOutcome> process({
    required DurablePublicContactCard card,
    required Uint8List entryId,
    required int currentSlot,
  }) async {
    if (_busy) throw StateError('Public card ingress is still active.');
    if (recoveryRequired) {
      await recover();
      if (_busy) throw StateError('Public card ingress is still active.');
    }
    _busy = true;
    try {
      return await _process(card, Uint8List.fromList(entryId), currentSlot);
    } finally {
      _busy = false;
    }
  }

  bool _hasUnsettledOperation = false;

  Future<T> _bounded<T>(Future<T> operation, Duration timeout) async {
    final generation = _operationGeneration;
    var settled = false;
    final observed = operation.whenComplete(() {
      settled = true;
      if (generation == _operationGeneration && _hasUnsettledOperation) {
        _hasUnsettledOperation = false;
      }
    });
    try {
      return await observed.timeout(timeout);
    } on TimeoutException {
      if (!settled) _hasUnsettledOperation = true;
      rethrow;
    }
  }

  Future<PublicContactCardIngressOutcome> _process(
    DurablePublicContactCard card,
    Uint8List entryId,
    int currentSlot,
  ) async {
    if (currentSlot < 0) throw ArgumentError.value(currentSlot);
    final matching = card.entries.where(
      (entry) => _equal(entry.binding.entryId, entryId),
    );
    if (matching.length != 1) {
      return _outcome(PublicContactCardIngressOutcomeKind.unknownEntry);
    }
    final entry = matching.single.binding;
    final reserved = await _bounded(
      catalog.reserve(
        cardId: card.cardId,
        entryId: entryId,
        currentSlot: currentSlot,
      ),
      storageTimeout,
    );
    if (reserved.result != PublicContactCardReservationResult.reserved) {
      return _outcome(switch (reserved.result) {
        PublicContactCardReservationResult.capacityExhausted =>
          PublicContactCardIngressOutcomeKind.capacityExhausted,
        PublicContactCardReservationResult.unknownEntry =>
          PublicContactCardIngressOutcomeKind.unknownEntry,
        _ => PublicContactCardIngressOutcomeKind.alreadyBurned,
      });
    }
    // Use only the exact binding returned by the native reservation, so a
    // stale/mutated caller card cannot substitute a provider route.
    final authoritative = reserved.card.entries.singleWhere(
      (value) => _equal(value.binding.entryId, entryId),
    );
    if (!_equal(
          authoritative.binding.keyPackageReference,
          entry.keyPackageReference,
        ) ||
        !_equal(authoritative.binding.routeTag, entry.routeTag) ||
        !_equal(reserved.card.cardId, card.cardId)) {
      throw StateError('Public card reservation binding changed.');
    }
    return _readAndAdmit(reserved.card, authoritative.binding);
  }

  Future<PublicContactCardIngressOutcome> _readAndAdmit(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
  ) async {
    Uint8List? bytes;
    try {
      bytes = await _bounded(
        objects.read(routeTag: entry.routeTag, maximumBytes: 256 * 1024),
        networkTimeout,
      );
    } on Object {
      if (_hasUnsettledOperation) {
        return _outcome(
          PublicContactCardIngressOutcomeKind.readFailed,
          indeterminate: true,
        );
      }
      return _rejectAndDelete(
        card,
        entry,
        PublicContactCardBurnReason.readFailed,
      );
    }
    if (bytes == null) {
      return _rejectAndDelete(
        card,
        entry,
        PublicContactCardBurnReason.notFound,
      );
    }
    if (bytes.isEmpty || bytes.length > 256 * 1024) {
      return _rejectAndDelete(
        card,
        entry,
        PublicContactCardBurnReason.malformed,
      );
    }
    PublicContactCardSessionAdmissionResult result;
    try {
      result = await _bounded(
        admission.admit(objectBytes: Uint8List.fromList(bytes), entry: entry),
        admissionTimeout,
      );
    } on Object {
      // The MLS transaction may have committed. Never turn this into a
      // rejection or repeat the command; recover the original native result.
      return _outcome(
        PublicContactCardIngressOutcomeKind.consumptionRejected,
        indeterminate: true,
      );
    }
    if (result == PublicContactCardSessionAdmissionResult.indeterminate) {
      return _outcome(
        PublicContactCardIngressOutcomeKind.consumptionRejected,
        indeterminate: true,
      );
    }
    if (result == PublicContactCardSessionAdmissionResult.rejected) {
      return _rejectAndDelete(
        card,
        entry,
        PublicContactCardBurnReason.authenticationRejected,
      );
    }
    return _verifyAcceptedAndDelete(card, entry);
  }

  Future<PublicContactCardIngressOutcome> _verifyAcceptedAndDelete(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
  ) async {
    try {
      final current = await _bounded(catalog.read(), storageTimeout);
      final committed = current?.entries.where(
        (value) => _equal(value.binding.entryId, entry.entryId),
      );
      if (current == null ||
          !_equal(current.cardId, card.cardId) ||
          committed?.length != 1 ||
          committed!.single.reason != PublicContactCardBurnReason.accepted ||
          current.checkpointGeneration <= card.checkpointGeneration) {
        return _outcome(
          PublicContactCardIngressOutcomeKind.consumptionRejected,
          indeterminate: true,
        );
      }
    } on Object {
      return _outcome(
        PublicContactCardIngressOutcomeKind.consumptionRejected,
        indeterminate: true,
      );
    }
    return _delete(entry, PublicContactCardIngressOutcomeKind.accepted);
  }

  Future<PublicContactCardIngressOutcome> _rejectAndDelete(
    DurablePublicContactCard card,
    PublicContactCardIngressEntry entry,
    PublicContactCardBurnReason reason,
  ) async {
    try {
      await _bounded(
        catalog.reject(
          cardId: card.cardId,
          entryId: entry.entryId,
          reason: reason,
        ),
        storageTimeout,
      );
    } on Object {
      return _outcome(
        PublicContactCardIngressOutcomeKind.consumptionRejected,
        indeterminate: true,
      );
    }
    return _delete(entry, switch (reason) {
      PublicContactCardBurnReason.notFound =>
        PublicContactCardIngressOutcomeKind.notFound,
      PublicContactCardBurnReason.malformed =>
        PublicContactCardIngressOutcomeKind.malformed,
      PublicContactCardBurnReason.authenticationRejected =>
        PublicContactCardIngressOutcomeKind.authenticationRejected,
      _ => PublicContactCardIngressOutcomeKind.readFailed,
    });
  }

  Future<PublicContactCardIngressOutcome> _delete(
    PublicContactCardIngressEntry entry,
    PublicContactCardIngressOutcomeKind kind,
  ) async {
    var deleted = false;
    try {
      await _bounded(objects.delete(routeTag: entry.routeTag), networkTimeout);
      deleted = true;
    } on Object {
      /* Native terminal state does not depend on remote DELETE. */
    }
    return PublicContactCardIngressOutcome(
      kind: kind,
      deleteAttempted: true,
      deleteSucceeded: deleted,
      rotationRequested: false,
    );
  }

  static PublicContactCardIngressOutcome _outcome(
    PublicContactCardIngressOutcomeKind kind, {
    bool indeterminate = false,
  }) => PublicContactCardIngressOutcome(
    kind: kind,
    deleteAttempted: false,
    deleteSucceeded: false,
    rotationRequested: false,
    commitIndeterminate: indeterminate,
  );
}

bool _equal(Uint8List left, Uint8List right) {
  if (left.length != right.length) return false;
  for (var index = 0; index < left.length; index++) {
    if (left[index] != right[index]) return false;
  }
  return true;
}
