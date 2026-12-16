import 'dart:math' as math;

import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';

/// Per-operation work budget for media reveal and sanitization flows.
///
/// The budget is deliberately independent of the service facade so carrier
/// adapters can account for parser scans and position probes directly.
final class SteganographyMediaRevealBudget {
  SteganographyMediaRevealBudget(
    int carrierBytes, {
    required ToolboxSteganographyMediaKind mediaKind,
    int Function()? clockMicros,
    this.deadlineEpochMicros,
    int initialScanBytes = 0,
    int initialPositionProbes = 0,
    int initialCandidateRegions = 0,
  }) : _clockMicros =
           clockMicros ?? (() => DateTime.now().microsecondsSinceEpoch),
       _maxScanBytes = _scanLimit(carrierBytes, mediaKind, initialScanBytes),
       _maxPositionProbes = _positionProbeLimit(
         carrierBytes,
         mediaKind,
         initialPositionProbes,
       ),
       _scanBytes = initialScanBytes,
       _positionProbes = initialPositionProbes,
       _candidateRegions = initialCandidateRegions,
       _stopwatch = Stopwatch()..start() {
    if (carrierBytes < 0 ||
        initialScanBytes < 0 ||
        initialScanBytes > _maxScanBytes ||
        initialPositionProbes < 0 ||
        initialPositionProbes > _maxPositionProbes ||
        initialCandidateRegions < 0 ||
        initialCandidateRegions >
            SteganographyLimits.maxMediaRevealCandidateRegions) {
      throw const ToolboxSteganographyException(
        'Media reveal resource budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  final Stopwatch _stopwatch;
  final int Function() _clockMicros;
  final int? deadlineEpochMicros;
  final int _maxScanBytes;
  final int _maxPositionProbes;
  int _scanBytes;
  int _positionProbes;
  int _candidateRegions;
  var _locatorKdfAttempts = 0;

  int get scanBytesConsumed => _scanBytes;
  int get positionProbesConsumed => _positionProbes;
  int get candidateRegionsConsumed => _candidateRegions;

  void chargeScanBytes(int bytes) {
    if (bytes < 0 || _scanBytes > _maxScanBytes - bytes) {
      throw const ToolboxSteganographyException(
        'Media reveal resource budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    _scanBytes += bytes;
    checkpoint();
  }

  void chargeCandidateRegion() {
    _candidateRegions += 1;
    if (_candidateRegions >
        SteganographyLimits.maxMediaRevealCandidateRegions) {
      throw const ToolboxSteganographyException(
        'Media reveal candidate budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    checkpoint();
  }

  void chargePositionProbes(int probes) {
    if (probes < 0 || _positionProbes > _maxPositionProbes - probes) {
      throw const ToolboxSteganographyException(
        'Media reveal position budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    _positionProbes += probes;
    checkpoint();
  }

  void chargeLocatorKdfAttempt() {
    _locatorKdfAttempts += 1;
    if (_locatorKdfAttempts > SteganographyLimits.maxMediaLocatorKdfAttempts) {
      throw const ToolboxSteganographyException(
        'Media reveal KDF budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    checkpoint();
  }

  void checkpoint() {
    if (_stopwatch.elapsed >= SteganographyLimits.maxMediaRevealWallWork ||
        (deadlineEpochMicros != null &&
            _clockMicros() >= deadlineEpochMicros!)) {
      throw const ToolboxSteganographyException(
        'Media reveal time budget exceeded.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  static int _scanLimit(
    int carrierBytes,
    ToolboxSteganographyMediaKind mediaKind,
    int initialScanBytes,
  ) {
    final carrierLimit = mediaKind == ToolboxSteganographyMediaKind.image
        ? math.max(
            carrierBytes * SteganographyLimits.maxMediaRevealScanMultiplier,
            SteganographyLimits.maxImageRevealPositionProbeFloor,
          )
        : carrierBytes * SteganographyLimits.maxMediaRevealScanMultiplier;
    return math.min(
      SteganographyLimits.maxMediaRevealScanBytes,
      math.max(carrierLimit, initialScanBytes + (carrierBytes * 4)),
    );
  }

  static int _positionProbeLimit(
    int carrierBytes,
    ToolboxSteganographyMediaKind mediaKind,
    int initialPositionProbes,
  ) {
    final operationLimit = mediaKind == ToolboxSteganographyMediaKind.image
        ? math.max(
            carrierBytes * 4,
            initialPositionProbes +
                SteganographyLimits.maxImageRevealPositionProbeFloor,
          )
        : initialPositionProbes + (carrierBytes * 4);
    return math.min(
      SteganographyLimits.maxMediaRevealPositionProbes,
      operationLimit,
    );
  }
}
