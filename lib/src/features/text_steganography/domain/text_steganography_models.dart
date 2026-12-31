enum TextSteganographyProfileId {
  technicalStatus(
    nativeId: 0,
    profileId: 'tech-status-rewrite-zh-en-v2',
    policyId: 'surface_broad',
    resourceMagic: 'CVTPR201',
    resourceSchema: 1,
    resourceSha256:
        'f8eec061547a245baba5470ddeeb422add3ef3aba8142f0890dada1acd657e4b',
    resourceBytes: 2348,
  ),
  chineseLongform(
    nativeId: 1,
    profileId: 'zh-longform-indent-v1',
    policyId: 'ideographic-indent-balanced-experimental',
    resourceMagic: 'CVTXR101',
    resourceSchema: 1,
    resourceSha256:
        '6e591f58fc85f90b236bf97010ea4089c7b258ce5e34b9aed4f1270bbb357cc1',
    resourceBytes: 346,
  ),
  chineseLongformCvc1(
    nativeId: 1,
    profileId: 'zh-longform-indent-v1',
    policyId: 'ideographic-indent-balanced-experimental',
    resourceMagic: 'CVTXR101',
    resourceSchema: 1,
    resourceSha256:
        '6e591f58fc85f90b236bf97010ea4089c7b258ce5e34b9aed4f1270bbb357cc1',
    resourceBytes: 346,
    transportFormat: TextSteganographyTransportFormat.cvc1,
  );

  const TextSteganographyProfileId({
    required this.nativeId,
    required this.profileId,
    required this.policyId,
    required this.resourceMagic,
    required this.resourceSchema,
    required this.resourceSha256,
    required this.resourceBytes,
    this.transportFormat = TextSteganographyTransportFormat.cvf1,
  });

  final int nativeId;
  final String profileId;
  final String policyId;
  final String resourceMagic;
  final int resourceSchema;
  final String resourceSha256;
  final int resourceBytes;
  final TextSteganographyTransportFormat transportFormat;

  static const TextSteganographyProfileId defaultForPublicLongform =
      TextSteganographyProfileId.chineseLongform;
}

enum TextSteganographyTransportFormat {
  cvf1(nativeId: 1, maximumPayloadBytes: 118),
  cvc1(nativeId: 2, maximumPayloadBytes: 2048);

  const TextSteganographyTransportFormat({
    required this.nativeId,
    required this.maximumPayloadBytes,
  });

  final int nativeId;
  final int maximumPayloadBytes;

  int maximumPayload(TextSteganographyBucket bucket) => switch (this) {
    cvf1 => bucket.maximumPayloadBytes,
    cvc1 => const <int>[256, 512, 2048][bucket.nativeId],
  };

  TextSteganographyBucket bucketForPayload(int length) {
    if (length < 0) {
      throw ArgumentError.value(length, 'length');
    }
    for (final bucket in TextSteganographyBucket.values) {
      if (length <= maximumPayload(bucket)) return bucket;
    }
    throw ArgumentError.value(
      length,
      'length',
      'Payload exceeds the selected text-steganography format.',
    );
  }

  /// Exact lower bound for balanced one-bit Chinese long-form rows, not a
  /// guarantee for natural text or a fixed native batch requirement.
  int minimumCarriers(TextSteganographyBucket bucket) {
    if (this == cvf1) return bucket.requiredCarriers;
    const segments = <int>[5, 24, 24];
    return segments.fold<int>(0, _balancedRows) +
        _balancedRows(0, 16 + maximumPayload(bucket) + 16);
  }

  static int _balancedRows(int total, int bytes) {
    final full = bytes ~/ 5;
    final remainder = bytes % 5;
    // The convergence row also writes the final ordinary symbol.
    return total + full * 40 + remainder * 8;
  }
}

extension TextSteganographyProfileCapacity on TextSteganographyProfileId {
  int maximumPayload(TextSteganographyBucket bucket) =>
      transportFormat.maximumPayload(bucket);
  int minimumCarriers(TextSteganographyBucket bucket) =>
      transportFormat.minimumCarriers(bucket);
  TextSteganographyBucket bucketForPayload(int length) =>
      transportFormat.bucketForPayload(length);
  int minimumCarriersForPayload(int length, {TextSteganographyBucket? bucket}) {
    final selected = bucket ?? bucketForPayload(length);
    if (length < 0 || length > maximumPayload(selected)) {
      throw ArgumentError.value(
        length,
        'length',
        'Payload does not fit bucket.',
      );
    }
    return switch (transportFormat) {
      TextSteganographyTransportFormat.cvf1 => selected.requiredCarriers,
      TextSteganographyTransportFormat.cvc1 => <int>[
        5,
        24,
        24,
        16 + length + 16,
      ].fold<int>(0, TextSteganographyTransportFormat._balancedRows),
    };
  }
}

enum TextSteganographyBucket {
  small(nativeId: 0, maximumPayloadBytes: 18, requiredCarriers: 7680),
  medium(nativeId: 1, maximumPayloadBytes: 68, requiredCarriers: 12800),
  large(nativeId: 2, maximumPayloadBytes: 118, requiredCarriers: 17920);

  const TextSteganographyBucket({
    required this.nativeId,
    required this.maximumPayloadBytes,
    required this.requiredCarriers,
  });

  final int nativeId;
  final int maximumPayloadBytes;
  final int requiredCarriers;

  static TextSteganographyBucket fromNativeId(int id) => switch (id) {
    0 => small,
    1 => medium,
    2 => large,
    _ => throw ArgumentError.value(id, 'id', 'Unknown text bucket.'),
  };

  static TextSteganographyBucket forPayloadLength(int length) {
    if (length < 0) {
      throw ArgumentError.value(length, 'length');
    }
    for (final bucket in values) {
      if (length <= bucket.maximumPayloadBytes) {
        return bucket;
      }
    }
    throw ArgumentError.value(
      length,
      'length',
      'Payload exceeds the largest text-steganography bucket.',
    );
  }
}

abstract final class TextSteganographyProfile {
  static const int maximumCarriers = 24 * 1024;
  static const int maximumCarrierUtf8Bytes = 400;
  static int get maximumCarrierFileBytes =>
      TextSteganographyCarrierPoolBudget.defaultBudget.maximumSourceBytes;
  static int get maximumCarrierTextUtf8Bytes =>
      TextSteganographyCarrierPoolBudget.defaultBudget.maximumSourceBytes;
  static const int maximumPayloadBytes = 2048;
  static const int probabilityAdmissionBits = 40;
  static const int probabilityAdmissionSafetyBits = 16;
  static const int probabilityAdmissionWindowCarriers = 512;
}

/// Public carrier-pool resource budgets. These bounds apply only to the
/// ingress pool; the frozen native CVTTB101 batch remains bounded by
/// [maximumCarriers] and [maximumCarrierUtf8Bytes].
enum TextSteganographyCarrierPoolBudget {
  eightMiB(8 * 1024 * 1024, 131072, '8 MiB'),
  sixteenMiB(16 * 1024 * 1024, 262144, '16 MiB'),
  thirtyTwoMiB(32 * 1024 * 1024, 524288, '32 MiB');

  const TextSteganographyCarrierPoolBudget(
    this.maximumSourceBytes,
    this.maximumEntries,
    this.displayName,
  );

  final int maximumSourceBytes;

  // Only admitted carriers can change. A rewritten full-width space can
  // add one UTF-8 space (three bytes) per slot at the encoding boundary.
  int get maximumOutputBytes =>
      maximumSourceBytes +
      TextSteganographyProfile.maximumCarriers *
          TextSteganographyProfile.maximumCarrierUtf8Bytes;
  final int maximumEntries;
  final String displayName;

  static const TextSteganographyCarrierPoolBudget defaultBudget =
      TextSteganographyCarrierPoolBudget.eightMiB;
}

enum TextSteganographyJobOperation {
  encode(1),
  decode(2);

  const TextSteganographyJobOperation(this.nativeId);

  final int nativeId;

  static TextSteganographyJobOperation fromNativeId(int id) => switch (id) {
    1 => encode,
    2 => decode,
    _ => throw ArgumentError.value(id, 'id', 'Unknown text job operation.'),
  };
}

enum TextSteganographyJobStatus {
  queued(0),
  running(1),
  cancelling(2),
  succeeded(3),
  failed(4),
  cancelled(5),
  consumed(6);

  const TextSteganographyJobStatus(this.nativeId);

  final int nativeId;

  bool get isTerminal => switch (this) {
    succeeded || failed || cancelled || consumed => true,
    _ => false,
  };

  static TextSteganographyJobStatus fromNativeId(int id) => switch (id) {
    0 => queued,
    1 => running,
    2 => cancelling,
    3 => succeeded,
    4 => failed,
    5 => cancelled,
    6 => consumed,
    _ => throw ArgumentError.value(id, 'id', 'Unknown text job status.'),
  };
}

enum TextSteganographyJobPhase {
  queued(0),
  parsing(1),
  admission(2),
  binding(3),
  fingerprint(4),
  rank(5),
  tail(6),
  committing(7),
  complete(8);

  const TextSteganographyJobPhase(this.nativeId);

  final int nativeId;

  static TextSteganographyJobPhase fromNativeId(int id) => switch (id) {
    0 => queued,
    1 => parsing,
    2 => admission,
    3 => binding,
    4 => fingerprint,
    5 => rank,
    6 => tail,
    7 => committing,
    8 => complete,
    _ => throw ArgumentError.value(id, 'id', 'Unknown text job phase.'),
  };
}

final class TextSteganographyJobSnapshot {
  const TextSteganographyJobSnapshot({
    required this.operation,
    required this.status,
    required this.phase,
    required this.errorCode,
    required this.completed,
    required this.total,
    required this.resultBytes,
    required this.requiredCarriers,
    required this.eligibleCarriers,
    required this.bucket,
    required this.payloadProtectionCode,
  });

  final TextSteganographyJobOperation operation;
  final TextSteganographyJobStatus status;
  final TextSteganographyJobPhase phase;
  final int errorCode;
  final int completed;
  final int total;
  final int resultBytes;
  final int requiredCarriers;
  final int eligibleCarriers;
  final TextSteganographyBucket? bucket;
  final int payloadProtectionCode;

  double? get progress => total <= 0 ? null : (completed / total).clamp(0, 1);
}

final class TextSteganographyEncodeResult {
  TextSteganographyEncodeResult({
    required List<String> carriers,
    required this.bucket,
    required this.requiredCarriers,
    required this.eligibleCarriers,
    this.profile = TextSteganographyProfileId.technicalStatus,
  }) : carriers = List<String>.unmodifiable(carriers) {
    if (this.carriers.length < requiredCarriers ||
        requiredCarriers != profile.minimumCarriers(bucket) &&
            profile.transportFormat == TextSteganographyTransportFormat.cvf1 ||
        eligibleCarriers < 0 ||
        eligibleCarriers > this.carriers.length) {
      throw ArgumentError(
        'Native text-steganography encode facts are invalid.',
      );
    }
  }

  final List<String> carriers;
  final TextSteganographyBucket bucket;
  final int requiredCarriers;
  final int eligibleCarriers;
  final TextSteganographyProfileId profile;
}
