import 'dart:convert';

/// Product-side admission limits. The Rust core remains the authority for
/// cryptographic and wire-size checks; these values keep UI/work queues from
/// requesting work that Rust will inevitably reject.
abstract final class SecureCommunicationLimits {
  // Dart `int` values crossing an FFI `Uint64` field are limited to the
  // non-negative signed-64-bit range on the supported VM targets. Values with
  // the high bit set cannot be represented without an ambiguous negative
  // sentinel, so the product boundary rejects them instead of truncating.
  static const int maxUint64 = 0x7fffffffffffffff;

  static const int maxInvitationBytes = 64 * 1024;
  static const int maxQrInvitationBytes = 2 * 1024;
  static const int maxKeyPackageBytes = 32 * 1024;
  static const int keyPackageReferenceBytes = 32;
  static const int maxTransportOfferBytes = 8 * 1024;
  // Invitation capability bits are intentionally empty until an end-to-end
  // capability has passed protocol, storage, and transport review. Keep this
  // allow-list explicit so a signed unknown bit cannot become permission by
  // accident in a future adapter.
  static const int supportedInvitationCapabilities = 0;
  static const int maxApplicationBytes = 64 * 1024;
  static const int maxMlsWireBytes = 256 * 1024;
  static const int maxBootstrapBundleBytes = maxMlsWireBytes * 2 + 128;
  // The current ABI snapshot is metadata-only.  Keep this small until a
  // provider-owned encrypted ratchet snapshot has an independently reviewed
  // format and durable restore path.
  static const int maxSessionSnapshotBytes = 256;

  /// Complete encrypted OpenMLS provider snapshots use a separate candidate
  /// envelope. This allocation ceiling must not be confused with the
  /// metadata-only snapshot budget above and does not imply crash durability.
  static const int maxProviderSnapshotBytes = 8 * 1024 * 1024;
  static const int identityRecoveryKeyBytes = 32;
  static const int maxIdentityRecoveryBytes = 4096;
  static const int maxControlBytes = 16 * 1024;
  static const int maxCapsuleBytes = 1024 * 1024 + 16 + 24 + 1 + 16;
  static const int maxAttachmentBytes = 1024 * 1024 * 1024;
  // 256 KiB capsule bucket minus the fixed inner header and AEAD tag.
  static const int defaultAttachmentChunkBytes = 262088;
  static const int maxConversationTitleBytes = 255;
  static const int maxLocalConversationCount = 4096;
  static const int maxQueuedMessagesPerConversation = 256;
  static const int maxQueuedBytesPerConversation = 64 * 1024 * 1024;

  static const int maxDiagnosticCharacters = 64;
  static const int maxDiagnosticBytes = 64;
  static const int maxOperationIdCharacters = 128;
  static const int maxOperationIdBytes = 128;
  // Capabilities describe concrete transport kinds; `automatic` is a caller
  // selection mode rather than an adapter capability. Keep the response
  // bounded so malformed adapters cannot force unbounded route admission
  // work. Update this value together with SecureTransportKind when a new
  // concrete transport is admitted.
  static const int maxTransportCapabilityCount = 8;

  /// Dart integers are arbitrary precision, while the native ABI fields are
  /// unsigned 64-bit values. Every value crossing an `@Uint64` boundary must
  /// pass this check before it is assigned to an FFI struct. The signed limit
  /// above is intentional: Dart cannot safely represent the remaining half of
  /// the native unsigned range as a non-negative `int`.
  static bool isValidUint64(int value) => value >= 0 && value <= maxUint64;

  static void requireUint64(int value, String name) {
    if (!isValidUint64(value)) {
      throw ArgumentError.value(value, name);
    }
  }

  static bool isSupportedInvitationCapabilities(int value) =>
      isValidUint64(value) && (value & ~supportedInvitationCapabilities) == 0;

  /// Validates short, non-secret identifiers and diagnostic codes received
  /// from adapters. Besides ASCII controls, reject C1 controls, bidi
  /// overrides/isolates, common zero-width format characters and malformed
  /// UTF-16 so log/UI consumers cannot be confused by hostile text.
  static bool isSafeBoundedText(
    String value, {
    required int maxCharacters,
    required int maxBytes,
  }) {
    if (value.isEmpty || maxCharacters <= 0 || maxBytes <= 0) {
      return false;
    }
    var characterCount = 0;
    for (final rune in value.runes) {
      characterCount += 1;
      if (characterCount > maxCharacters || _isDisallowedTextRune(rune)) {
        return false;
      }
    }
    // `String.runes` preserves an unpaired surrogate as a rune. Reject it
    // explicitly instead of allowing the UTF-8 encoder to substitute U+FFFD.
    if (value.runes.any((rune) => rune >= 0xd800 && rune <= 0xdfff)) {
      return false;
    }
    return utf8.encode(value).length <= maxBytes;
  }

  static bool isSafeDiagnostic(String value) => isSafeBoundedText(
    value,
    maxCharacters: maxDiagnosticCharacters,
    maxBytes: maxDiagnosticBytes,
  );

  static bool isSafeOperationId(String value) => isSafeBoundedText(
    value,
    maxCharacters: maxOperationIdCharacters,
    maxBytes: maxOperationIdBytes,
  );

  static bool _isDisallowedTextRune(int rune) {
    if (rune <= 0x1f || (rune >= 0x7f && rune <= 0x9f)) {
      return true;
    }
    return switch (rune) {
      // Arabic letter mark and bidi embeddings/overrides/isolates.
      0x061c ||
      0x200e ||
      0x200f ||
      0x202a ||
      0x202b ||
      0x202c ||
      0x202d ||
      0x202e ||
      0x2066 ||
      0x2067 ||
      0x2068 ||
      0x2069 ||
      // Zero-width/invisible format characters and line separators.
      0x200b ||
      0x200c ||
      0x200d ||
      0x2028 ||
      0x2029 ||
      0xfeff => true,
      _ => false,
    };
  }
}
