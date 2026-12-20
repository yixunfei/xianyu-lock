import 'secure_communication_limits.dart';

enum SecureTransportKind {
  automatic,
  direct,
  lan,
  ble,
  relay,
  mailbox,
  publicCarrier,
  airGap,
}

/// Protocol-owned automatic route order.  User-selected public carriers and
/// air-gap artifacts are intentionally excluded: both require a fresh,
/// explicit operation choice and can never be a silent fallback.
const List<SecureTransportKind> secureAutomaticTransportPriority =
    <SecureTransportKind>[
      SecureTransportKind.lan,
      SecureTransportKind.direct,
      SecureTransportKind.ble,
      SecureTransportKind.relay,
      SecureTransportKind.mailbox,
    ];

enum SecureCapabilityState { supported, degraded, unavailable, unverified }

enum SecureTransportStatus {
  idle,
  discovering,
  connecting,
  transferring,
  accepted,
  failed,
  cancelled,
}

/// Receipt stages are intentionally separate from transport progress. A
/// transport adapter may only produce [transportAccepted]; MLS authentication,
/// durable session commit and user-visible completion are settled by their
/// respective product layers.
enum SecureTransportReceiptStatus {
  transportAccepted,
  peerAuthenticated,
  sessionCommitted,
  userVisible,
}

final class SecureTransportCapability {
  const SecureTransportCapability({
    required this.kind,
    required this.state,
    required this.reasonCode,
    required this.maxBytes,
    this.requiresExactBytes = false,
  }) : assert(maxBytes >= 0),
       assert(maxBytes <= maxCapabilityBytes);

  static const int maxReasonCodeCharacters = 64;
  // A transport may advertise a capacity larger than one capsule. Keep the
  // value bounded for arithmetic and UI/resource admission without conflating
  // it with the protocol's per-capsule limit.
  static const int maxCapabilityBytes = 1 << 30;

  final SecureTransportKind kind;
  final SecureCapabilityState state;
  final String reasonCode;
  final int maxBytes;
  final bool requiresExactBytes;

  /// Adapter responses are untrusted control input. Invalid diagnostics or
  /// capacities are treated as unavailable even in release builds where
  /// constructor assertions are omitted.
  bool get structurallyValid =>
      SecureCommunicationLimits.isSafeBoundedText(
        reasonCode,
        maxCharacters: maxReasonCodeCharacters,
        maxBytes: maxReasonCodeCharacters,
      ) &&
      maxBytes >= 0 &&
      maxBytes <= maxCapabilityBytes;

  bool get usable =>
      structurallyValid &&
      (state == SecureCapabilityState.supported ||
          state == SecureCapabilityState.degraded);
}

final class SecureTransportSelection {
  const SecureTransportSelection({
    required this.kind,
    required this.explicitUserChoice,
  });

  final SecureTransportKind kind;
  final bool explicitUserChoice;
}

final class SecureTransportProgress {
  const SecureTransportProgress({
    required this.operationId,
    required this.kind,
    required this.status,
    required this.bytesTransferred,
    required this.bytesTotal,
    required this.errorCode,
  });

  final String operationId;
  final SecureTransportKind kind;
  final SecureTransportStatus status;
  final int bytesTransferred;
  final int bytesTotal;
  final String? errorCode;
}
