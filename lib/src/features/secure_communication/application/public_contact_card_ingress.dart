// Public named parameters intentionally map to private implementation fields.
// ignore_for_file: prefer_initializing_formals

import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../domain/secure_communication_limits.dart';
import 'public_contact_card_rate_limiter.dart';

const _publicCardObjectMaximumBytes = 256 * 1024;
const _publicCardIdentifierBytes = 16;
const _publicCardKeyPackageReferenceBytes = 32;

abstract final class PublicContactCardLifecycleLimits {
  static const int maximumEntries = 8;
}

/// A single public-card ingress slot. Route tags and entry ids are copied so
/// an adapter cannot mutate the executor's replay/burn key after admission.
final class PublicContactCardIngressEntry {
  PublicContactCardIngressEntry({
    required Uint8List entryId,
    required Uint8List routeTag,
    required Uint8List keyPackageReference,
    this.createdAtSlot = 0,
    required this.expiresAtSlot,
  }) : _entryId = _copyIdentifier(entryId, 'entryId'),
       _routeTag = _copyIdentifier(routeTag, 'routeTag'),
       _keyPackageReference = _copyKeyPackageReference(keyPackageReference) {
    SecureCommunicationLimits.requireUint64(createdAtSlot, 'createdAtSlot');
    SecureCommunicationLimits.requireUint64(expiresAtSlot, 'expiresAtSlot');
    if (createdAtSlot >= expiresAtSlot) {
      throw ArgumentError('Public-card entry validity window is invalid.');
    }
  }

  final Uint8List _entryId;
  final Uint8List _routeTag;
  final Uint8List _keyPackageReference;
  final int createdAtSlot;
  final int expiresAtSlot;

  Uint8List get entryId => Uint8List.fromList(_entryId);

  Uint8List get routeTag => Uint8List.fromList(_routeTag);

  Uint8List get keyPackageReference => Uint8List.fromList(_keyPackageReference);
}

/// Only an exact route read and an idempotent best-effort delete belong in the
/// public-card adapter. Authentication and one-time state stay above it.
abstract interface class PublicContactCardObjectPort {
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  });

  Future<void> delete({required Uint8List routeTag});
}

/// The local burn ledger must be backed by the same durable transaction as the
/// key-package/session consumption in a production adapter. The in-memory
/// implementation below is intentionally a test/reference implementation.
abstract interface class PublicContactCardLifecycleStore {
  /// Atomically reserves and permanently retires an ingress entry before any
  /// asynchronous provider operation starts. Implementations must persist the
  /// reservation in the same crash-safe burn ledger used by [burn].
  PublicContactCardReservationResult reserve(Uint8List entryId);

  /// Returns whether the entry has already been reserved or burned. This is
  /// an observation helper only; callers must use [reserve] for admission.
  bool isBurned(Uint8List entryId);

  /// Re-records the terminal reason for an already reserved entry. This must
  /// be idempotent because a crash can occur between any two ingress steps.
  void burn(Uint8List entryId, PublicContactCardBurnReason reason);

  void markAccepted(Uint8List entryId);

  int get capacity;

  int activeEntryCount();
}

/// Optional registration capability for a lifecycle store. A production
/// adapter should register the entry ids from a locally authenticated card
/// before accepting ingress. This keeps an attacker from spending the local
/// quota with arbitrary identifiers.
abstract interface class PublicContactCardEntryRegistration {
  void registerEntries(Iterable<Uint8List> entryIds);
}

/// Optional stronger registration boundary. A production ingress should
/// register the signed card's complete entry objects, not just ids, so a
/// provider callback cannot substitute another KeyPackage reference after
/// reservation.
abstract interface class PublicContactCardBindingRegistration {
  void registerEntryBindings(Iterable<PublicContactCardIngressEntry> entries);

  /// Returns whether [entryId] belongs to the locally authenticated card.
  ///
  /// This membership check is intentionally separate from
  /// [matchesKeyPackageReference].  A caller presenting an unknown id must be
  /// reported as `unknownEntry`, while a known id paired with a substituted
  /// KeyPackage reference must be rejected as an authentication failure.  The
  /// distinction lets the executor avoid burning a legitimate slot for a
  /// request that was never part of the card.
  bool containsEntry(Uint8List entryId);

  bool matchesKeyPackageReference(
    Uint8List entryId,
    Uint8List keyPackageReference,
  );
}

/// Readiness signal for a production binding registry.
///
/// Merely implementing [PublicContactCardBindingRegistration] is not enough:
/// an id-only registry can still return `false` for every package reference.
/// Production construction therefore requires an implementation to attest
/// that every registered id has an exact KeyPackage binding.  This is kept as
/// a separate interface so lightweight/reference registries do not need to
/// expose a misleading default.
abstract interface class PublicContactCardBindingReadiness {
  bool get hasExactEntryBindings;
}

/// Optional atomic terminal transition. Implementations must consume the
/// exact entry/reference pair in the same durable transaction as the MLS
/// bootstrap/session admission. Returning false means the pair was not
/// committed and the executor will retire the entry as a failure.
abstract interface class PublicContactCardAtomicConsumption {
  bool consumeReserved(Uint8List entryId, Uint8List keyPackageReference);
}

/// Outcome of the single durable transaction that admits a public-card
/// object into an MLS session. An indeterminate result is deliberately
/// terminal for the public entry: the caller must reconcile durable session
/// state before any recovery workflow and must never replay the object.
enum PublicContactCardSessionAdmissionResult {
  committed,
  rejected,
  indeterminate,
}

/// Production boundary joining public-card consumption with MLS/session
/// admission.
///
/// An implementation must authenticate and consume the exact KeyPackage
/// binding, update the MLS provider/session, enqueue any bootstrap/control
/// message, and mark the card entry terminally in one durable aggregate. It
/// may return [indeterminate] when a commit outcome cannot be observed. A
/// `committed` result is not valid for an in-memory-only ledger.
abstract interface class PublicContactCardSessionAdmission {
  Future<PublicContactCardSessionAdmissionResult> admit({
    required Uint8List objectBytes,
    required PublicContactCardIngressEntry entry,
  });
}

enum PublicContactCardReservationResult {
  reserved,
  alreadyBurned,
  capacityExhausted,
  unknownEntry,
}

enum PublicContactCardBurnReason {
  reserved,
  accepted,
  notFound,
  expired,
  malformed,
  authenticationRejected,
  consumptionRejected,
  readFailed,
}

enum PublicContactCardIngressOutcomeKind {
  accepted,
  capacityExhausted,
  alreadyBurned,
  unknownEntry,
  notFound,
  expired,
  malformed,
  authenticationRejected,
  consumptionRejected,
  readFailed,

  /// The process-level anti-abuse limiter rejected the attempt before any
  /// reservation/burn state changed. The entry remains fully usable; the
  /// caller may retry after the limiter window resets.
  rateLimited,
}

final class PublicContactCardIngressOutcome {
  const PublicContactCardIngressOutcome({
    required this.kind,
    required this.deleteAttempted,
    required this.deleteSucceeded,
    required this.rotationRequested,
    this.commitIndeterminate = false,
  });

  final PublicContactCardIngressOutcomeKind kind;
  final bool deleteAttempted;
  final bool deleteSucceeded;
  final bool rotationRequested;

  /// True when the session coordinator could not report whether its durable
  /// commit completed. The entry remains burned and is not retryable.
  final bool commitIndeterminate;

  bool get terminal =>
      kind != PublicContactCardIngressOutcomeKind.alreadyBurned;
}

typedef PublicContactCardAuthenticator = Future<bool> Function(
  Uint8List objectBytes,
  PublicContactCardIngressEntry entry,
);

typedef PublicContactCardConsumer = Future<bool> Function(
  Uint8List objectBytes,
  PublicContactCardIngressEntry entry,
);

/// Executes the public-card one-time ingress protocol independently from any
/// particular HTTP, mailbox, or card-signature implementation.
final class PublicContactCardIngressExecutor {
  PublicContactCardIngressExecutor({
    required PublicContactCardObjectPort objectPort,
    required PublicContactCardLifecycleStore lifecycleStore,
    required PublicContactCardAuthenticator authenticate,
    required PublicContactCardConsumer consume,
    required this.lowWaterMark,
    this.rotateCard,
    this.requireAtomicConsumption = false,
    this.requireExactBinding = false,
    PublicContactCardSessionAdmission? transactionalAdmission,
    this.requireTransactionalAdmission = false,
    PublicContactCardRateLimiter? rateLimiter,
  }) : _rateLimiter = rateLimiter,
       _objectPort = objectPort,
       _lifecycleStore = lifecycleStore,
       _authenticate = authenticate,
       _consume = consume,
       _transactionalAdmission = transactionalAdmission {
    if (lowWaterMark < 0 || lowWaterMark > _lifecycleStore.capacity) {
      throw ArgumentError.value(lowWaterMark, 'lowWaterMark');
    }
    if (requireAtomicConsumption &&
        _lifecycleStore is! PublicContactCardAtomicConsumption) {
      throw ArgumentError(
        'Production public-card ingress requires atomic consumption.',
      );
    }
    if (requireExactBinding &&
        _lifecycleStore is! PublicContactCardBindingRegistration) {
      throw ArgumentError(
        'Production public-card ingress requires exact entry bindings.',
      );
    }
    if (requireExactBinding &&
        _lifecycleStore is! PublicContactCardBindingReadiness) {
      throw ArgumentError(
        'Production public-card ingress requires binding readiness evidence.',
      );
    }
    if (requireExactBinding &&
        !(_lifecycleStore as PublicContactCardBindingReadiness)
            .hasExactEntryBindings) {
      throw ArgumentError(
        'Production public-card ingress requires complete registered bindings.',
      );
    }
    if (requireTransactionalAdmission && transactionalAdmission == null) {
      throw ArgumentError(
        'Production public-card ingress requires an MLS transaction coordinator.',
      );
    }
  }

  /// Production constructor.  It refuses reference stores that cannot bind
  /// the signed entry's exact KeyPackage reference and consume that pair in
  /// the same durable transaction as MLS admission.
  factory PublicContactCardIngressExecutor.production({
    required PublicContactCardObjectPort objectPort,
    required PublicContactCardLifecycleStore lifecycleStore,
    required PublicContactCardAuthenticator authenticate,
    required PublicContactCardConsumer consume,
    required int lowWaterMark,
    Future<void> Function()? rotateCard,
    PublicContactCardRateLimiter? rateLimiter,
  }) => PublicContactCardIngressExecutor(
    objectPort: objectPort,
    lifecycleStore: lifecycleStore,
    authenticate: authenticate,
    consume: consume,
    lowWaterMark: lowWaterMark,
    rotateCard: rotateCard,
    requireAtomicConsumption: true,
    requireExactBinding: true,
    // Fail-closed: production wiring always carries the anti-abuse limiter.
    rateLimiter:
        rateLimiter ?? PublicContactCardRateLimiter.productionDefaults(),
  );

  /// Strict production constructor for the complete ingress/session path.
  /// The coordinator owns the exact card-entry transition and MLS/session
  /// durable commit; the legacy callback is intentionally unreachable here.
  factory PublicContactCardIngressExecutor.productionTransactional({
    required PublicContactCardObjectPort objectPort,
    required PublicContactCardLifecycleStore lifecycleStore,
    required PublicContactCardAuthenticator authenticate,
    required PublicContactCardSessionAdmission admission,
    required int lowWaterMark,
    Future<void> Function()? rotateCard,
    PublicContactCardRateLimiter? rateLimiter,
  }) => PublicContactCardIngressExecutor(
    objectPort: objectPort,
    lifecycleStore: lifecycleStore,
    authenticate: authenticate,
    consume: (_, _) async => false,
    lowWaterMark: lowWaterMark,
    rotateCard: rotateCard,
    transactionalAdmission: admission,
    requireAtomicConsumption: true,
    requireExactBinding: true,
    requireTransactionalAdmission: true,
    rateLimiter:
        rateLimiter ?? PublicContactCardRateLimiter.productionDefaults(),
  );

  final PublicContactCardObjectPort _objectPort;
  final PublicContactCardLifecycleStore _lifecycleStore;
  final PublicContactCardAuthenticator _authenticate;
  final PublicContactCardConsumer _consume;
  final PublicContactCardSessionAdmission? _transactionalAdmission;
  final PublicContactCardRateLimiter? _rateLimiter;
  final int lowWaterMark;
  final Future<void> Function()? rotateCard;

  /// Reference/test adapters may leave this false.  A production executor is
  /// constructed through [PublicContactCardIngressExecutor.production], which
  /// makes a non-atomic fallback impossible.
  final bool requireAtomicConsumption;

  /// Requires registration of complete signed entry objects (including the
  /// exact KeyPackage reference) before a provider read is attempted.
  final bool requireExactBinding;

  /// Requires an explicit transaction coordinator that joins MLS/session and
  /// public-card durable state. Kept separate from the legacy atomic ledger
  /// refinement so reference adapters remain source-compatible.
  final bool requireTransactionalAdmission;

  Future<PublicContactCardIngressOutcome> process(
    PublicContactCardIngressEntry entry, {
    required int currentSlot,
  }) async {
    SecureCommunicationLimits.requireUint64(currentSlot, 'currentSlot');
    // Anti-abuse gates run strictly before any reservation/burn mutation: a
    // limited attempt must never consume an entry or observe binding state.
    final reserveGate = _checkRateLimit(
      PublicContactCardRateLimitOperation.reserve,
    );
    if (reserveGate != null) return reserveGate;
    final early = _validateBinding(entry);
    if (early != null) return early;
    final reserved = _reserve(entry.entryId);
    if (reserved != null) return reserved;
    final pullGate = _checkRateLimit(PublicContactCardRateLimitOperation.pull);
    if (pullGate != null) return pullGate;
    final consumeGate = _checkRateLimit(
      PublicContactCardRateLimitOperation.consume,
    );
    if (consumeGate != null) return consumeGate;
    final evaluation = await _evaluate(entry, currentSlot);
    final finalization = await _finalize(entry, evaluation);
    if (finalization.kind == PublicContactCardIngressOutcomeKind.accepted &&
        !requireAtomicConsumption) {
      try {
        _lifecycleStore.markAccepted(entry.entryId);
      } on Object {
        // The burned entry remains reconciliable from durable storage.
      }
    }
    return PublicContactCardIngressOutcome(
      kind: finalization.kind,
      deleteAttempted: finalization.deleteAttempted,
      deleteSucceeded: finalization.deleteSucceeded,
      rotationRequested: await _rotateIfLowWater(),
      commitIndeterminate: evaluation.commitIndeterminate,
    );
  }

  /// Returns a non-consuming rejection when the process-level limiter is
  /// over its bound. The outcome mirrors the other pre-reservation gates:
  /// no delete attempt, no rotation, no lifecycle mutation. A limiter that
  /// throws is fail-closed (treated as limited).
  PublicContactCardIngressOutcome? _checkRateLimit(
    PublicContactCardRateLimitOperation operation,
  ) {
    final limiter = _rateLimiter;
    if (limiter == null) return null;
    var limited = true;
    try {
      limited = limiter.check(operation).limited;
    } on Object {
      // A broken limiter must fail closed.
    }
    if (!limited) return null;
    return const PublicContactCardIngressOutcome(
      kind: PublicContactCardIngressOutcomeKind.rateLimited,
      deleteAttempted: false,
      deleteSucceeded: false,
      rotationRequested: false,
    );
  }

  PublicContactCardIngressOutcome? _validateBinding(
    PublicContactCardIngressEntry entry,
  ) {
    final binding = _lifecycleStore;
    if (binding is! PublicContactCardBindingRegistration) return null;
    final exactBinding = binding as PublicContactCardBindingRegistration;
    if (!exactBinding.containsEntry(entry.entryId)) {
      return const PublicContactCardIngressOutcome(
        kind: PublicContactCardIngressOutcomeKind.unknownEntry,
        deleteAttempted: false,
        deleteSucceeded: false,
        rotationRequested: false,
      );
    }
    if (!exactBinding.matchesKeyPackageReference(
      entry.entryId,
      entry.keyPackageReference,
    )) {
      return const PublicContactCardIngressOutcome(
        kind: PublicContactCardIngressOutcomeKind.authenticationRejected,
        deleteAttempted: false,
        deleteSucceeded: false,
        rotationRequested: false,
      );
    }
    return null;
  }

  PublicContactCardIngressOutcome? _reserve(Uint8List entryId) {
    final reservation = _lifecycleStore.reserve(entryId);
    if (reservation == PublicContactCardReservationResult.reserved) return null;
    final kind = switch (reservation) {
      PublicContactCardReservationResult.capacityExhausted =>
        PublicContactCardIngressOutcomeKind.capacityExhausted,
      PublicContactCardReservationResult.unknownEntry =>
        PublicContactCardIngressOutcomeKind.unknownEntry,
      PublicContactCardReservationResult.alreadyBurned =>
        PublicContactCardIngressOutcomeKind.alreadyBurned,
      PublicContactCardReservationResult.reserved =>
        PublicContactCardIngressOutcomeKind.unknownEntry,
    };
    return PublicContactCardIngressOutcome(
      kind: kind,
      deleteAttempted: false,
      deleteSucceeded: false,
      rotationRequested: false,
    );
  }

  Future<_PublicContactCardIngressEvaluation> _evaluate(
    PublicContactCardIngressEntry entry,
    int currentSlot,
  ) async {
    if (currentSlot < entry.createdAtSlot ||
        currentSlot >= entry.expiresAtSlot) {
      return const _PublicContactCardIngressEvaluation(
        kind: PublicContactCardIngressOutcomeKind.expired,
      );
    }
    Uint8List? bytes;
    try {
      bytes = await _objectPort.read(
        routeTag: entry.routeTag,
        maximumBytes: _publicCardObjectMaximumBytes,
      );
      if (bytes == null) {
        return _PublicContactCardIngressEvaluation(
          kind: PublicContactCardIngressOutcomeKind.notFound,
          objectBytes: bytes,
        );
      }
      if (bytes.isEmpty || bytes.length > _publicCardObjectMaximumBytes) {
        return _PublicContactCardIngressEvaluation(
          kind: PublicContactCardIngressOutcomeKind.malformed,
          objectBytes: bytes,
        );
      }
      if (!await _authenticateObject(bytes, entry)) {
        return _PublicContactCardIngressEvaluation(
          kind: PublicContactCardIngressOutcomeKind.authenticationRejected,
          objectBytes: bytes,
        );
      }
      return await _consumeObject(bytes, entry);
    } on Object {
      return _PublicContactCardIngressEvaluation(
        kind: PublicContactCardIngressOutcomeKind.readFailed,
        objectBytes: bytes,
      );
    }
  }

  Future<bool> _authenticateObject(
    Uint8List bytes,
    PublicContactCardIngressEntry entry,
  ) async {
    try {
      return await _authenticate(Uint8List.fromList(bytes), entry);
    } on Object {
      return false;
    }
  }

  Future<_PublicContactCardIngressEvaluation> _consumeObject(
    Uint8List bytes,
    PublicContactCardIngressEntry entry,
  ) async {
    final admission = _transactionalAdmission;
    if (admission == null) {
      try {
        final consumed = await _consume(Uint8List.fromList(bytes), entry);
        return _PublicContactCardIngressEvaluation(
          kind: consumed
              ? PublicContactCardIngressOutcomeKind.accepted
              : PublicContactCardIngressOutcomeKind.consumptionRejected,
          objectBytes: bytes,
        );
      } on Object {
        return _PublicContactCardIngressEvaluation(
          kind: PublicContactCardIngressOutcomeKind.consumptionRejected,
          objectBytes: bytes,
        );
      }
    }
    try {
      final result = await admission.admit(
        objectBytes: Uint8List.fromList(bytes),
        entry: entry,
      );
      return _PublicContactCardIngressEvaluation(
        kind: result == PublicContactCardSessionAdmissionResult.committed
            ? PublicContactCardIngressOutcomeKind.accepted
            : PublicContactCardIngressOutcomeKind.consumptionRejected,
        objectBytes: bytes,
        commitIndeterminate:
            result == PublicContactCardSessionAdmissionResult.indeterminate,
      );
    } on Object {
      return _PublicContactCardIngressEvaluation(
        kind: PublicContactCardIngressOutcomeKind.consumptionRejected,
        objectBytes: bytes,
        commitIndeterminate: true,
      );
    }
  }

  Future<_PublicContactCardIngressFinalization> _finalize(
    PublicContactCardIngressEntry entry,
    _PublicContactCardIngressEvaluation evaluation,
  ) async {
    var kind = evaluation.kind;
    if (kind == PublicContactCardIngressOutcomeKind.accepted &&
        !_commitAccepted(entry)) {
      kind = PublicContactCardIngressOutcomeKind.consumptionRejected;
    }
    if (kind != PublicContactCardIngressOutcomeKind.accepted) {
      try {
        _lifecycleStore.burn(entry.entryId, _burnReason(kind));
      } on Object {
        // Reservation already retires the entry.
      }
    }
    var deleted = false;
    try {
      await _objectPort.delete(routeTag: entry.routeTag);
      deleted = true;
    } on Object {
      // Deletion remains best effort.
    }
    wipeSensitiveListBestEffort(evaluation.objectBytes);
    return _PublicContactCardIngressFinalization(
      kind: kind,
      deleteSucceeded: deleted,
    );
  }

  Future<bool> _rotateIfLowWater() async {
    final rotate = rotateCard;
    if (rotate == null || _lifecycleStore.activeEntryCount() > lowWaterMark) {
      return false;
    }
    try {
      await rotate();
      return true;
    } on Object {
      // Rotation failure is observable through the next capability/health
      // probe, but must not resurrect or retry a burned entry.
      return false;
    }
  }

  bool _commitAccepted(PublicContactCardIngressEntry entry) {
    // The transactional coordinator already committed the exact card entry
    // and session state. A second local mutation would split the aggregate.
    if (_transactionalAdmission != null) {
      return true;
    }
    final atomic = _lifecycleStore;
    try {
      if (atomic is PublicContactCardAtomicConsumption) {
        return (atomic as PublicContactCardAtomicConsumption).consumeReserved(
          entry.entryId,
          entry.keyPackageReference,
        );
      }
      // Legacy/reference stores have no way to carry the KeyPackage binding.
      // Keep the compatibility path only for explicitly non-production
      // reference executors.  A production executor rejects this branch.
      if (requireAtomicConsumption) {
        return false;
      }
      _lifecycleStore.markAccepted(entry.entryId);
      return true;
    } on Object {
      return false;
    }
  }

  static PublicContactCardBurnReason _burnReason(
    PublicContactCardIngressOutcomeKind kind,
  ) => switch (kind) {
    PublicContactCardIngressOutcomeKind.capacityExhausted =>
      PublicContactCardBurnReason.reserved,
    PublicContactCardIngressOutcomeKind.alreadyBurned =>
      PublicContactCardBurnReason.reserved,
    PublicContactCardIngressOutcomeKind.unknownEntry =>
      PublicContactCardBurnReason.reserved,
    PublicContactCardIngressOutcomeKind.accepted =>
      PublicContactCardBurnReason.accepted,
    PublicContactCardIngressOutcomeKind.notFound =>
      PublicContactCardBurnReason.notFound,
    PublicContactCardIngressOutcomeKind.expired =>
      PublicContactCardBurnReason.expired,
    PublicContactCardIngressOutcomeKind.malformed =>
      PublicContactCardBurnReason.malformed,
    PublicContactCardIngressOutcomeKind.authenticationRejected =>
      PublicContactCardBurnReason.authenticationRejected,
    PublicContactCardIngressOutcomeKind.consumptionRejected =>
      PublicContactCardBurnReason.consumptionRejected,
    PublicContactCardIngressOutcomeKind.readFailed =>
      PublicContactCardBurnReason.readFailed,
    // Unreachable: a rate-limited attempt returns before reservation and is
    // never burned. Mapped defensively so the exhaustive switch stays total.
    PublicContactCardIngressOutcomeKind.rateLimited =>
      PublicContactCardBurnReason.reserved,
  };
}

final class _PublicContactCardIngressEvaluation {
  const _PublicContactCardIngressEvaluation({
    required this.kind,
    this.objectBytes,
    this.commitIndeterminate = false,
  });

  final PublicContactCardIngressOutcomeKind kind;
  final Uint8List? objectBytes;
  final bool commitIndeterminate;
}

final class _PublicContactCardIngressFinalization {
  const _PublicContactCardIngressFinalization({
    required this.kind,
    required this.deleteSucceeded,
  });

  final PublicContactCardIngressOutcomeKind kind;
  final bool deleteAttempted = true;
  final bool deleteSucceeded;
}

final class MemoryPublicContactCardLifecycleStore
    implements
        PublicContactCardLifecycleStore,
        PublicContactCardEntryRegistration,
        PublicContactCardBindingRegistration,
        PublicContactCardBindingReadiness,
        PublicContactCardAtomicConsumption {
  MemoryPublicContactCardLifecycleStore({
    this.capacity = PublicContactCardLifecycleLimits.maximumEntries,
    Iterable<Uint8List>? registeredEntries,
  }) {
    if (capacity <= 0 ||
        capacity > PublicContactCardLifecycleLimits.maximumEntries) {
      throw ArgumentError.value(capacity, 'capacity');
    }
    if (registeredEntries != null) {
      _registrationRequired = true;
      registerEntries(registeredEntries);
    }
  }

  /// Creates a strict in-memory ledger for one authenticated public card.
  /// Unlike the legacy no-argument constructor, unknown ids are rejected and
  /// cannot consume capacity.
  factory MemoryPublicContactCardLifecycleStore.forRegisteredCard({
    required Iterable<Uint8List> entryIds,
    int capacity = PublicContactCardLifecycleLimits.maximumEntries,
  }) => MemoryPublicContactCardLifecycleStore(
    capacity: capacity,
    registeredEntries: entryIds,
  );

  @override
  final int capacity;
  bool _registrationRequired = false;
  // Keep the admission domain separate from terminal state. A provider or
  // replayed callback must not be able to burn an arbitrary identifier and
  // consume one of the bounded local slots.
  final Set<String> _knownEntries = <String>{};
  final Map<String, String> _keyPackageByEntry = <String, String>{};
  final Set<String> _reserved = <String>{};
  final Set<String> _burned = <String>{};
  final Set<String> _accepted = <String>{};

  /// True only after a non-empty, complete card entry set has been registered
  /// with an exact KeyPackage reference for every id.  The no-registration and
  /// id-only reference modes intentionally remain ineligible for production
  /// ingress construction.
  @override
  bool get hasExactEntryBindings =>
      _registrationRequired &&
      _knownEntries.isNotEmpty &&
      _keyPackageByEntry.length == _knownEntries.length;

  @override
  PublicContactCardReservationResult reserve(Uint8List entryId) {
    final key = _key(entryId);
    if (_registrationRequired && !_knownEntries.contains(key)) {
      return PublicContactCardReservationResult.unknownEntry;
    }
    if (_burned.contains(key)) {
      return PublicContactCardReservationResult.alreadyBurned;
    }
    if (activeEntryCount() <= 0) {
      return PublicContactCardReservationResult.capacityExhausted;
    }
    // Reserving is itself a permanent burn. This makes concurrent calls
    // mutually exclusive before either callback reaches an await point.
    _knownEntries.add(key);
    _reserved.add(key);
    _burned.add(key);
    return PublicContactCardReservationResult.reserved;
  }

  @override
  void burn(Uint8List entryId, PublicContactCardBurnReason reason) {
    final key = _key(entryId);
    if (!_knownEntries.contains(key) || !_reserved.contains(key)) {
      return;
    }
    // A terminal reason may refine the reservation exactly once. Replaying
    // the same reason is harmless; a different terminal reason cannot fork
    // the local lifecycle state.
    final existing = _reasonByEntry[key];
    if (existing == null ||
        existing == PublicContactCardBurnReason.reserved ||
        existing == reason) {
      _reasonByEntry[key] = reason;
      _burned.add(key);
    }
  }

  @override
  void markAccepted(Uint8List entryId) {
    final key = _key(entryId);
    final existing = _reasonByEntry[key];
    if (_knownEntries.contains(key) &&
        _reserved.contains(key) &&
        _burned.contains(key) &&
        (existing == null ||
            existing == PublicContactCardBurnReason.reserved ||
            existing == PublicContactCardBurnReason.accepted)) {
      _accepted.add(key);
      _reasonByEntry[key] = PublicContactCardBurnReason.accepted;
    }
  }

  @override
  bool isBurned(Uint8List entryId) => _burned.contains(_key(entryId));

  @override
  int activeEntryCount() =>
      (_registrationRequired ? _knownEntries.length : capacity) -
      _burned.length.clamp(0, capacity);

  int get acceptedEntryCount => _accepted.length;

  /// Registers an authenticated card's entry ids atomically. Existing
  /// entries may be re-registered idempotently; burned entries can never be
  /// resurrected.
  @override
  void registerEntries(Iterable<Uint8List> entryIds) {
    final pending = <String>{};
    for (final entryId in entryIds) {
      final key = _key(entryId);
      if (_burned.contains(key) ||
          (!pending.add(key) && !_knownEntries.contains(key))) {
        throw StateError('Public-card entry registration conflicts.');
      }
    }
    if (_knownEntries.length + pending.length > capacity) {
      throw StateError('Public-card entry capacity is exhausted.');
    }
    _knownEntries.addAll(pending);
    _registrationRequired = true;
  }

  /// Registers a complete signed-card entry set atomically. The entry id and
  /// exact KeyPackage reference are retained only as public binding metadata;
  /// no bootstrap secret or object bytes are stored here.
  @override
  void registerEntryBindings(Iterable<PublicContactCardIngressEntry> entries) {
    final pending = <String, String>{};
    for (final entry in entries) {
      final entryKey = _key(entry.entryId);
      final packageKey = _keyPackageKey(entry.keyPackageReference);
      final previous = _keyPackageByEntry[entryKey];
      if (_burned.contains(entryKey) ||
          (previous != null && previous != packageKey) ||
          (pending.containsKey(entryKey) && pending[entryKey] != packageKey)) {
        throw StateError('Public-card entry binding conflicts.');
      }
      pending[entryKey] = packageKey;
    }
    if (_knownEntries.length +
            pending.keys.where((key) => !_knownEntries.contains(key)).length >
        capacity) {
      throw StateError('Public-card entry capacity is exhausted.');
    }
    _knownEntries.addAll(pending.keys);
    _keyPackageByEntry.addAll(pending);
    _registrationRequired = true;
  }

  @override
  bool matchesKeyPackageReference(
    Uint8List entryId,
    Uint8List keyPackageReference,
  ) {
    final entryKey = _key(entryId);
    final registered = _keyPackageByEntry[entryKey];
    // Once registration is enabled, an id-only registration is deliberately
    // not enough to admit an MLS/KeyPackage consumption.  Accepting an
    // arbitrary reference here would let a hostile provider substitute a
    // different one-time package after the route was reserved.  The
    // no-registration constructor remains a reference/legacy mode only.
    if (registered == null) {
      return !_registrationRequired;
    }
    return registered == _keyPackageKey(keyPackageReference);
  }

  @override
  bool containsEntry(Uint8List entryId) =>
      !_registrationRequired || _knownEntries.contains(_key(entryId));

  @override
  bool consumeReserved(Uint8List entryId, Uint8List keyPackageReference) {
    final entryKey = _key(entryId);
    if (!matchesKeyPackageReference(entryId, keyPackageReference) ||
        !_knownEntries.contains(entryKey) ||
        !_reserved.contains(entryKey) ||
        !_burned.contains(entryKey)) {
      return false;
    }
    final existing = _reasonByEntry[entryKey];
    if (existing != null &&
        existing != PublicContactCardBurnReason.reserved &&
        existing != PublicContactCardBurnReason.accepted) {
      return false;
    }
    _accepted.add(entryKey);
    _reasonByEntry[entryKey] = PublicContactCardBurnReason.accepted;
    return true;
  }

  final Map<String, PublicContactCardBurnReason> _reasonByEntry =
      <String, PublicContactCardBurnReason>{};

  static String _key(Uint8List value) {
    if (value.length != _publicCardIdentifierBytes ||
        value.every((byte) => byte == 0)) {
      throw ArgumentError.value(value.length, 'entryId');
    }
    return value.map(_hex).join();
  }

  static String _hex(int value) => value.toRadixString(16).padLeft(2, '0');

  static String _keyPackageKey(Uint8List value) {
    if (value.length != _publicCardKeyPackageReferenceBytes ||
        value.every((byte) => byte == 0)) {
      throw ArgumentError.value(value.length, 'keyPackageReference');
    }
    return value.map(_hex).join();
  }
}

Uint8List _copyIdentifier(Uint8List value, String name) {
  if (value.length != _publicCardIdentifierBytes ||
      value.every((byte) => byte == 0)) {
    throw ArgumentError.value(value.length, name);
  }
  return Uint8List.fromList(value);
}

Uint8List _copyKeyPackageReference(Uint8List value) {
  if (value.length != _publicCardKeyPackageReferenceBytes ||
      value.every((byte) => byte == 0)) {
    throw ArgumentError.value(value.length, 'keyPackageReference');
  }
  return Uint8List.fromList(value);
}
