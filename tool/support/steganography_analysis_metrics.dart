final class SteganographyPairChiSquare {
  const SteganographyPairChiSquare({
    required this.sampleCount,
    required this.pairBins,
    required this.chiSquare,
    required this.lsbOneRatio,
  });

  final int sampleCount;
  final int pairBins;
  final double chiSquare;
  final double lsbOneRatio;

  double get normalizedChiSquare => chiSquare / pairBins;

  Map<String, Object> toJson() => <String, Object>{
    'sampleCount': sampleCount,
    'pairBins': pairBins,
    'chiSquare': chiSquare,
    'normalizedChiSquare': normalizedChiSquare,
    'lsbOneRatio': lsbOneRatio,
  };
}

final class SteganographyRsCounts {
  const SteganographyRsCounts({
    required this.regular,
    required this.singular,
    required this.unchanged,
  });

  final int regular;
  final int singular;
  final int unchanged;

  int get total => regular + singular + unchanged;

  int get regularMinusSingularBasisPoints =>
      ((regular - singular) * 10000 / total).round();

  Map<String, Object> toJson() => <String, Object>{
    'regular': regular,
    'singular': singular,
    'unchanged': unchanged,
    'regularMinusSingularBasisPoints': regularMinusSingularBasisPoints,
  };
}

final class SteganographyRsAnalysis {
  const SteganographyRsAnalysis({
    required this.groupSize,
    required this.positiveMask,
    required this.negativeMask,
  });

  final int groupSize;
  final SteganographyRsCounts positiveMask;
  final SteganographyRsCounts negativeMask;

  int get groupCount => positiveMask.total;

  Map<String, Object> toJson() => <String, Object>{
    'groupSize': groupSize,
    'groupCount': groupCount,
    'positiveMask': positiveMask.toJson(),
    'negativeMask': negativeMask.toJson(),
  };
}

final class SteganographyStatisticalSnapshot {
  const SteganographyStatisticalSnapshot({
    required this.pairChiSquare,
    required this.rs,
  });

  final SteganographyPairChiSquare pairChiSquare;
  final SteganographyRsAnalysis rs;

  Map<String, Object> toJson() => <String, Object>{
    'pairChiSquare': pairChiSquare.toJson(),
    'rs': rs.toJson(),
  };
}

SteganographyStatisticalSnapshot analyzeSteganographySamples(
  List<int> samples,
) {
  if (samples.length < 4) {
    throw ArgumentError.value(samples.length, 'samples.length');
  }
  return SteganographyStatisticalSnapshot(
    pairChiSquare: _pairChiSquare(samples),
    rs: _rsAnalysis(samples),
  );
}

SteganographyPairChiSquare _pairChiSquare(List<int> samples) {
  final pairs = <int, _PairCounts>{};
  var oneBits = 0;
  for (final sample in samples) {
    oneBits += sample & 1;
    final pair = pairs.putIfAbsent(sample >> 1, _PairCounts.new);
    if (sample.isEven) {
      pair.even += 1;
    } else {
      pair.odd += 1;
    }
  }
  var chiSquare = 0.0;
  for (final pair in pairs.values) {
    final total = pair.even + pair.odd;
    final difference = pair.even - pair.odd;
    chiSquare += difference * difference / total;
  }
  return SteganographyPairChiSquare(
    sampleCount: samples.length,
    pairBins: pairs.length,
    chiSquare: chiSquare,
    lsbOneRatio: oneBits / samples.length,
  );
}

SteganographyRsAnalysis _rsAnalysis(List<int> samples) {
  const groupSize = 4;
  final positive = _MutableRsCounts();
  final negative = _MutableRsCounts();
  for (
    var offset = 0;
    offset + groupSize <= samples.length;
    offset += groupSize
  ) {
    final first = samples[offset];
    final second = samples[offset + 1];
    final third = samples[offset + 2];
    final fourth = samples[offset + 3];
    final original = _discrimination(first, second, third, fourth);
    positive.record(
      _discrimination(
        _flip(first, positive: true),
        second,
        _flip(third, positive: true),
        fourth,
      ).compareTo(original),
    );
    negative.record(
      _discrimination(
        _flip(first, positive: false),
        second,
        _flip(third, positive: false),
        fourth,
      ).compareTo(original),
    );
  }
  return SteganographyRsAnalysis(
    groupSize: groupSize,
    positiveMask: positive.freeze(),
    negativeMask: negative.freeze(),
  );
}

int _flip(int value, {required bool positive}) => positive
    ? (value.isEven ? value + 1 : value - 1)
    : (value.isEven ? value - 1 : value + 1);

int _discrimination(int first, int second, int third, int fourth) =>
    (second - first).abs() + (third - second).abs() + (fourth - third).abs();

final class _PairCounts {
  int even = 0;
  int odd = 0;
}

final class _MutableRsCounts {
  int regular = 0;
  int singular = 0;
  int unchanged = 0;

  void record(int comparison) {
    if (comparison > 0) {
      regular += 1;
    } else if (comparison < 0) {
      singular += 1;
    } else {
      unchanged += 1;
    }
  }

  SteganographyRsCounts freeze() => SteganographyRsCounts(
    regular: regular,
    singular: singular,
    unchanged: unchanged,
  );
}
