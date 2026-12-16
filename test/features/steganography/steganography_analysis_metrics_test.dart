import 'package:flutter_test/flutter_test.dart';

import '../../../tool/support/steganography_analysis_metrics.dart';

void main() {
  test('pair chi-square is zero for balanced value pairs', () {
    final report = analyzeSteganographySamples(<int>[0, 1, 2, 3, 0, 1, 2, 3]);

    expect(report.pairChiSquare.chiSquare, 0);
    expect(report.pairChiSquare.normalizedChiSquare, 0);
    expect(report.pairChiSquare.lsbOneRatio, 0.5);
  });

  test('pair chi-square reports deterministic parity imbalance', () {
    final report = analyzeSteganographySamples(<int>[0, 0, 2, 2]);

    expect(report.pairChiSquare.pairBins, 2);
    expect(report.pairChiSquare.chiSquare, 4);
    expect(report.pairChiSquare.normalizedChiSquare, 2);
    expect(report.pairChiSquare.lsbOneRatio, 0);
  });

  test('RS positive and negative masks account for every full group', () {
    final report = analyzeSteganographySamples(<int>[
      10,
      15,
      14,
      19,
      30,
      25,
      26,
      21,
      99,
    ]);

    expect(report.rs.groupCount, 2);
    expect(report.rs.positiveMask.total, 2);
    expect(report.rs.negativeMask.total, 2);
  });

  test('analysis rejects undersized inputs', () {
    expect(
      () => analyzeSteganographySamples(<int>[1, 2, 3]),
      throwsArgumentError,
    );
  });
}
