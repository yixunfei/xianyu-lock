import 'dart:io';

import '../../../../core/security/sensitive_bytes.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_locator_inspection_operations.dart';
import 'steganography_payload_operations.dart';
import 'steganography_prepared_locator_operations.dart';
import 'steganography_service_engine.dart';

/// File-backed reveal and sanitization operations for ISO BMFF carriers.
///
/// Kept separate from write/capacity operations so the streaming file service
/// has a small, discoverable responsibility surface.
extension SteganographyFileRevealOperations on SteganographyServiceEngine {
  Future<ToolboxSteganographyLocatorReadPlan> inspectIsoBmffFileRevealLocator({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    void Function()? checkpoint,
  }) async {
    final carrier = await _parseRevealFileCarrier(sourcePath, mediaKind);
    final digest = await isoBmffFileDenseEngine.probeDigest(
      carrier,
      checkpoint: checkpoint,
    );
    final header = digest != null
        ? await _readDenseLocatorHeader(carrier, digest)
        : await _readStealthLocatorHeader(carrier, checkpoint);
    try {
      final inspection = requireLocatorInspection(
        locatorHeaderCodec.inspectMedia(header, mediaKind: mediaKind),
      );
      final fingerprint = await isoBmffFileDenseEngine.fingerprint(
        carrier.source.file,
        carrier.source.length,
        checkpoint,
      );
      return _fileLocatorPlan(mediaKind, inspection, fingerprint);
    } finally {
      wipeSensitiveBytes(header);
    }
  }

  Future<ToolboxSteganographyPreparedReveal>
  extractPreparedRevealFromIsoBmffFile({
    required String sourcePath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
    void Function()? checkpoint,
  }) async {
    _validateFileRevealInputs(mediaKind, plan, locator);
    final carrier = await _parseRevealFileCarrier(sourcePath, mediaKind);
    await _validateFileMatchesPlan(carrier, plan, checkpoint);
    final read = await _readFileSlots(
      carrier,
      mediaKind,
      locator,
      locator.hiddenLayer ? const <int?>[0] : const <int?>[null, 1],
      checkpoint,
    );
    try {
      return prepareRevealFromBlock(
        read.block,
        carrierDetail:
            '${mediaKind.name} ${formatBytes(carrier.source.length)} '
            'streaming file',
      );
    } finally {
      wipeSensitiveBytes(read.block);
    }
  }

  Future<ToolboxSteganographyFileSanitizeResult>
  stripPreparedIsoBmffFileWithLocator({
    required String sourcePath,
    required String targetPath,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorReadPlan plan,
    required ToolboxSteganographyPreparedLocator locator,
    void Function()? checkpoint,
  }) async {
    _validateFileRevealInputs(mediaKind, plan, locator);
    final carrier = await _parseRevealFileCarrier(sourcePath, mediaKind);
    await _validateFileMatchesPlan(carrier, plan, checkpoint);
    _PreparedFileRead? read;
    try {
      read = await _readFileSlots(
        carrier,
        mediaKind,
        locator,
        locator.hiddenLayer ? const <int?>[0] : const <int?>[null, 1],
        checkpoint,
      );
      final dense = read.dense;
      final output = dense != null
          ? await isoBmffFileDenseEngine.sanitizeTo(
              carrier: carrier,
              target: File(targetPath),
              region: dense.region,
              checkpoint: checkpoint,
            )
          : await isoBmffFileLsbEngine.sanitizeTo(
              carrier: carrier,
              target: File(targetPath),
              read: read.stealth!,
              randomBytes: randomBytes,
              checkpoint: checkpoint,
            );
      return ToolboxSteganographyFileSanitizeResult(
        outputPath: output.absolute.path,
        outputExtension: _fileExtension(carrier, mediaKind),
        sourceBytes: carrier.source.length,
        outputBytes: dense?.region.offset ?? carrier.source.length,
        removed: true,
      );
    } finally {
      wipeSensitiveBytes(read?.block);
    }
  }

  Future<Uint8List> _readDenseLocatorHeader(
    SteganographyIsoBmffFileCarrier carrier,
    Uint8List digest,
  ) async {
    try {
      return await isoBmffFileDenseEngine.readLocatorHeader(
        carrier: carrier,
        carrierDigest: digest,
        policyHeaderBytes: mediaPolicyHeaderLength,
        protocol: mediaLsbProtocol,
      );
    } finally {
      wipeSensitiveBytes(digest);
    }
  }

  Future<Uint8List> _readStealthLocatorHeader(
    SteganographyIsoBmffFileCarrier carrier,
    void Function()? checkpoint,
  ) async {
    final stealth = isoBmffFileLsbEngine.select(
      carrier,
      protocol: mediaLsbProtocol,
    );
    if (stealth == null) throw _noFilePayload();
    return isoBmffFileLsbEngine.readLocatorHeader(
      carrier: carrier,
      region: stealth.region,
      byteCount: mediaPolicyHeaderLength,
      protocol: mediaLsbProtocol,
      checkpoint: checkpoint,
    );
  }

  Future<SteganographyIsoBmffFileCarrier> _parseRevealFileCarrier(
    String path,
    ToolboxSteganographyMediaKind mediaKind,
  ) async {
    _validateRevealFileMediaKind(mediaKind);
    final source = await SteganographyIsoBmffFileSource.open(File(path));
    return isoBmffFileParser.parse(source, mediaKind: mediaKind);
  }

  void _validateRevealFileMediaKind(ToolboxSteganographyMediaKind mediaKind) {
    if (mediaKind == ToolboxSteganographyMediaKind.image) {
      throw const ToolboxSteganographyException(
        'Streaming file sessions support ISO BMFF audio and video only.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  String _fileExtension(
    SteganographyIsoBmffFileCarrier carrier,
    ToolboxSteganographyMediaKind kind,
  ) => kind == ToolboxSteganographyMediaKind.audio
      ? carrier.defaultAudioExtension
      : carrier.defaultVideoExtension;

  ToolboxSteganographyLocatorReadPlan _fileLocatorPlan(
    ToolboxSteganographyMediaKind mediaKind,
    SteganographyLocatorHeaderInspection inspection,
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) {
    final deadline = newRevealDeadlineEpochMicros();
    final carrierSha256 = _hexBytes(fingerprint.sha256Hex);
    final binding = locatorPlanBinding(
      mediaKind: mediaKind,
      locatorAlgorithm: inspection.algorithm,
      locatorStrength: inspection.strength,
      headerConfidence: inspection.confidence,
      coverSalt: inspection.salt,
      carrierSha256: carrierSha256,
      revealDeadlineEpochMicros: deadline,
      revealScanBytesConsumed: 0,
      revealPositionProbesConsumed: 0,
      revealCandidateRegionsConsumed: 1,
    );
    return ToolboxSteganographyLocatorReadPlan.internal(
      mediaKind: mediaKind,
      locatorAlgorithm: inspection.algorithm,
      locatorStrength: inspection.strength,
      headerConfidence: inspection.confidence,
      coverSalt: inspection.salt,
      carrierSha256: carrierSha256,
      revealDeadlineEpochMicros: deadline,
      revealScanBytesConsumed: 0,
      revealPositionProbesConsumed: 0,
      revealCandidateRegionsConsumed: 1,
      bindingSha256: binding,
    );
  }

  void _validateFileRevealInputs(
    ToolboxSteganographyMediaKind mediaKind,
    ToolboxSteganographyLocatorReadPlan plan,
    ToolboxSteganographyPreparedLocator locator,
  ) {
    validateLocatorPlan(plan);
    validatePreparedLocator(locator, expectHidden: locator.hiddenLayer);
    checkpointRevealDeadline(plan.revealDeadlineEpochMicros);
    if (plan.mediaKind != mediaKind ||
        locator.mediaKind != mediaKind ||
        plan.locatorAlgorithm != locator.locatorAlgorithm ||
        plan.locatorStrength != locator.locatorStrength ||
        !constantTimeBytesEqual(plan.coverSalt, locator.coverSalt)) {
      throw const ToolboxSteganographyException(
        'Prepared reveal locator does not match the file plan.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  Future<void> _validateFileMatchesPlan(
    SteganographyIsoBmffFileCarrier carrier,
    ToolboxSteganographyLocatorReadPlan plan,
    void Function()? checkpoint,
  ) async {
    final fingerprint = await isoBmffFileDenseEngine.fingerprint(
      carrier.source.file,
      carrier.source.length,
      checkpoint,
    );
    final actual = _hexBytes(fingerprint.sha256Hex);
    try {
      if (!constantTimeBytesEqual(plan.carrierSha256, actual)) {
        throw const ToolboxSteganographyException(
          'Carrier changed after locator inspection.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
    } finally {
      wipeSensitiveBytes(actual);
    }
  }

  Future<_PreparedFileRead> _readFileSlots(
    SteganographyIsoBmffFileCarrier carrier,
    ToolboxSteganographyMediaKind mediaKind,
    ToolboxSteganographyPreparedLocator locator,
    List<int?> slots,
    void Function()? checkpoint,
  ) async {
    final digest = await isoBmffFileDenseEngine.probeDigest(
      carrier,
      checkpoint: checkpoint,
    );
    if (digest == null) {
      final stealth = isoBmffFileLsbEngine.select(
        carrier,
        protocol: mediaLsbProtocol,
      );
      if (stealth == null) throw _noFilePayload();
      final read = await isoBmffFileLsbEngine.readFirstBlock(
        carrier: carrier,
        mediaKind: mediaKind,
        region: stealth.region,
        locatorSecret: locator.locatorKey,
        slots: slots,
        locatorAlgorithm: locator.locatorAlgorithm,
        protocol: mediaLsbProtocol,
        checkpoint: checkpoint,
      );
      return _PreparedFileRead.stealth(read);
    }
    final errors = <ToolboxSteganographyException>[];
    try {
      for (final slot in slots) {
        try {
          final read = await isoBmffFileDenseEngine.readBlock(
            carrier: carrier,
            mediaKind: mediaKind,
            carrierDigest: digest,
            locatorSecret: locator.locatorKey,
            slot: slot,
            locatorAlgorithm: locator.locatorAlgorithm,
            protocol: mediaLsbProtocol,
            checkpoint: checkpoint,
          );
          return _PreparedFileRead.dense(read);
        } on ToolboxSteganographyException catch (error) {
          errors.add(error);
        }
      }
    } finally {
      wipeSensitiveBytes(digest);
    }
    throw errors.lastOrNull ?? _noFilePayload();
  }

  Uint8List _hexBytes(String hex) {
    if (hex.length != 64) throw const FormatException();
    return Uint8List.fromList(
      List<int>.generate(
        32,
        (index) =>
            int.parse(hex.substring(index * 2, index * 2 + 2), radix: 16),
      ),
    );
  }

  ToolboxSteganographyException _noFilePayload() =>
      const ToolboxSteganographyException(
        'No hidden media payload found.',
        code: ToolboxSteganographyErrorCode.noPayload,
      );
}

final class _PreparedFileRead {
  const _PreparedFileRead._({this.dense, this.stealth});

  factory _PreparedFileRead.dense(SteganographyIsoBmffFileReadResult read) =>
      _PreparedFileRead._(dense: read);

  factory _PreparedFileRead.stealth(
    SteganographyIsoBmffFileStealthReadResult read,
  ) => _PreparedFileRead._(stealth: read);

  final SteganographyIsoBmffFileReadResult? dense;
  final SteganographyIsoBmffFileStealthReadResult? stealth;

  Uint8List get block => dense?.block ?? stealth!.block;
}
