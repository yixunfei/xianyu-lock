import 'package:image/image.dart' as img;

import '../../../../core/security/sensitive_bytes.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_locator_crypto_operations.dart';
import 'steganography_policy_operations.dart';
import 'steganography_service_engine.dart';

extension SteganographyPreparedCarrierWriteOperations
    on SteganographyServiceEngine {
  ToolboxSteganographyEmbedResult embedInImage({
    required Uint8List carrierBytes,
    required Uint8List block,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
  }) {
    if (jpegCoefficientCarrier.matches(carrierBytes)) {
      return _embedSingleJpeg(
        carrierBytes: carrierBytes,
        block: block,
        locator: locator,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
      );
    }
    final image = decodeCarrierImage(
      carrierBytes,
      failureMessage:
          'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.',
    );
    try {
      final capacity = imageLsbEngine.singleCapacityForDimensions(
        width: image.width,
        height: image.height,
      );
      _validateCapacity(block.length, capacity, 'image');
      requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
      imageLsbEngine.writeBlock(
        image: image,
        block: block,
        locatorSecret: locator.locatorKey,
        locatorAlgorithm: locator.locatorAlgorithm,
        protocol: imageLsbProtocol,
        buildLocatorHeader: () => buildImageLocatorHeader(
          locator.coverSalt,
          locatorAlgorithm: locator.locatorAlgorithm,
          locatorStrength: locator.locatorStrength,
          carrierProtectionMode: carrierProtectionMode,
        ),
      );
      final output = Uint8List.fromList(img.encodePng(image, level: 6));
      return _result(
        output: output,
        outputExtension: 'png',
        payloadBytes: block.length,
        sourceBytes: carrierBytes.length,
        capacityBytes: capacity,
        carrierDetail:
            '${image.width}x${image.height}, randomized LSB capacity ${formatBytes(capacity)}',
      );
    } finally {
      wipeCarrierImage('image.embed.single', image);
    }
  }

  ToolboxSteganographyEmbedResult embedDualBlocksInImage({
    required Uint8List carrierBytes,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
  }) {
    if (jpegCoefficientCarrier.matches(carrierBytes)) {
      throw const ToolboxSteganographyException(
        'JPEG coefficient carriers support one payload layer only.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final image = decodeCarrierImage(
      carrierBytes,
      failureMessage:
          'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.',
    );
    try {
      final policy = imagePolicyPositions(
        image,
        headerLength: imagePolicyHeaderLength,
      );
      final coverCapacity = imageLsbEngine.slotCapacityForDimensions(
        width: image.width,
        height: image.height,
        policyPositions: policy,
        slot: 1,
      );
      final hiddenCapacity = imageLsbEngine.slotCapacityForDimensions(
        width: image.width,
        height: image.height,
        policyPositions: policy,
        slot: 0,
      );
      _validateDualCapacity(
        coverBytes: coverBlock.length,
        coverCapacity: coverCapacity,
        hiddenBytes: hiddenBlock.length,
        hiddenCapacity: hiddenCapacity,
        carrier: 'image',
      );
      requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
      imageLsbEngine.writeBlockInSlot(
        image: image,
        block: hiddenBlock,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        policyPositions: policy,
        locatorAlgorithm: hiddenLocator.locatorAlgorithm,
        protocol: imageLsbProtocol,
      );
      imageLsbEngine.writeBlockInSlot(
        image: image,
        block: coverBlock,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        policyPositions: policy,
        locatorAlgorithm: coverLocator.locatorAlgorithm,
        protocol: imageLsbProtocol,
      );
      final header = buildImageLocatorHeader(
        coverLocator.coverSalt,
        locatorAlgorithm: coverLocator.locatorAlgorithm,
        locatorStrength: coverLocator.locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
      );
      try {
        imageLsbEngine.writeBytesAtPositions(
          image,
          header,
          policy,
          protocol: imageLsbProtocol,
        );
      } finally {
        wipeSensitiveBytes(header);
      }
      final output = Uint8List.fromList(img.encodePng(image, level: 6));
      return _result(
        output: output,
        outputExtension: 'png',
        payloadBytes: coverBlock.length + hiddenBlock.length,
        sourceBytes: carrierBytes.length,
        capacityBytes: coverCapacity + hiddenCapacity,
        carrierDetail:
            '${image.width}x${image.height}, dual-layer randomized LSB capacity cover ${formatBytes(coverCapacity)}, hidden ${formatBytes(hiddenCapacity)}',
      );
    } finally {
      wipeCarrierImage('image.embed.dual', image);
    }
  }

  ToolboxSteganographyEmbedResult _embedSingleJpeg({
    required Uint8List carrierBytes,
    required Uint8List block,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
  }) {
    final probe = jpegCoefficientCarrier.probe(carrierBytes);
    final capacity = jpegCoefficientCarrier.capacity(carrierBytes);
    if (!capacity.locatorSupported) {
      throw const ToolboxSteganographyException(
        'JPEG image has too few stable DCT coefficients.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    _validateCapacity(
      block.length,
      capacity.payloadCapacityBytes,
      'JPEG image',
    );
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    final header = buildImageLocatorHeader(
      locator.coverSalt,
      locatorAlgorithm: locator.locatorAlgorithm,
      locatorStrength: locator.locatorStrength,
      carrierProtectionMode: carrierProtectionMode,
    );
    try {
      final embedded = jpegCoefficientCarrier.embedSingle(
        input: carrierBytes,
        locatorKey: locator.locatorKey,
        locatorDescriptor: header,
        payloadBlock: block,
      );
      return _result(
        output: embedded.bytes,
        outputExtension: 'jpg',
        payloadBytes: block.length,
        sourceBytes: carrierBytes.length,
        capacityBytes: capacity.payloadCapacityBytes,
        carrierDetail: jpegCoefficientCarrier.describe(probe, capacity),
      );
    } finally {
      wipeSensitiveBytes(header);
    }
  }

  ToolboxSteganographyEmbedResult embedInAudio({
    required Uint8List carrierBytes,
    required Uint8List block,
    String? sourceExtension,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    if (SteganographyMediaFormatDetector.looksLikeWav(carrierBytes)) {
      final input = prepareWavWriteInput(carrierBytes);
      try {
        return _embedSingleWav(
          carrierBytes: input.bytes,
          wav: input.carrier,
          reportedSourceBytes: input.originalSourceBytes,
          carrierLabel: input.carrierLabel,
          block: block,
          locator: locator,
          carrierProtectionMode: carrierProtectionMode,
          allowCarrierOverwrite: allowCarrierOverwrite,
        );
      } finally {
        input.dispose();
      }
    }
    final carrier = parseAudioCarrier(carrierBytes);
    final iso = carrier.isoBmff!;
    return _embedSingleIsoBmff(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrierBytes,
      carrier: iso,
      block: block,
      outputExtension: defaultIsoBmffAudioExtension(iso),
      locator: locator,
      carrierProtectionMode: carrierProtectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
      embeddingPreference: embeddingPreference,
      capacityModeConfirmed: capacityModeConfirmed,
    );
  }

  ToolboxSteganographyEmbedResult embedInVideo({
    required Uint8List carrierBytes,
    required Uint8List block,
    String? sourceExtension,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    final carrier = parseVideoCarrier(carrierBytes);
    return _embedSingleIsoBmff(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: carrierBytes,
      carrier: carrier,
      block: block,
      outputExtension: defaultIsoBmffVideoExtension(carrier),
      locator: locator,
      carrierProtectionMode: carrierProtectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
      embeddingPreference: embeddingPreference,
      capacityModeConfirmed: capacityModeConfirmed,
    );
  }

  ToolboxSteganographyEmbedResult embedDualBlocksInAudio({
    required Uint8List carrierBytes,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    String? sourceExtension,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    if (SteganographyMediaFormatDetector.looksLikeWav(carrierBytes)) {
      final input = prepareWavWriteInput(carrierBytes);
      try {
        return _embedDualWav(
          carrierBytes: input.bytes,
          wav: input.carrier,
          reportedSourceBytes: input.originalSourceBytes,
          carrierLabel: input.carrierLabel,
          coverBlock: coverBlock,
          hiddenBlock: hiddenBlock,
          coverLocator: coverLocator,
          hiddenLocator: hiddenLocator,
          carrierProtectionMode: carrierProtectionMode,
          allowCarrierOverwrite: allowCarrierOverwrite,
        );
      } finally {
        input.dispose();
      }
    }
    final carrier = parseAudioCarrier(carrierBytes);
    final iso = carrier.isoBmff!;
    return _embedDualIsoBmff(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      carrierBytes: carrierBytes,
      carrier: iso,
      coverBlock: coverBlock,
      hiddenBlock: hiddenBlock,
      outputExtension: defaultIsoBmffAudioExtension(iso),
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      carrierProtectionMode: carrierProtectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
      embeddingPreference: embeddingPreference,
      capacityModeConfirmed: capacityModeConfirmed,
    );
  }

  ToolboxSteganographyEmbedResult embedDualBlocksInVideo({
    required Uint8List carrierBytes,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    String? sourceExtension,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    final carrier = parseVideoCarrier(carrierBytes);
    return _embedDualIsoBmff(
      mediaKind: ToolboxSteganographyMediaKind.video,
      carrierBytes: carrierBytes,
      carrier: carrier,
      coverBlock: coverBlock,
      hiddenBlock: hiddenBlock,
      outputExtension: defaultIsoBmffVideoExtension(carrier),
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      carrierProtectionMode: carrierProtectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
      embeddingPreference: embeddingPreference,
      capacityModeConfirmed: capacityModeConfirmed,
    );
  }
}

extension SteganographyPreparedCarrierMediaWriteOperations
    on SteganographyServiceEngine {
  ToolboxSteganographyEmbedResult _embedSingleWav({
    required Uint8List carrierBytes,
    required SteganographyServiceWavCarrierInfo wav,
    required int reportedSourceBytes,
    required String carrierLabel,
    required Uint8List block,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
  }) {
    final profile = wavStegoProfile(carrierBytes, wav);
    final policy = wavPolicySamples(wav);
    final capacity = wavBlockCapacity(profile, policySamples: policy);
    _validateCapacity(block.length, capacity, 'audio');
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    final output = Uint8List.fromList(carrierBytes);
    wavLsbEngine.writeBlock(
      carrierBytes: output,
      wav: wav,
      profile: profile,
      policySamples: policy,
      block: block,
      locatorSecret: locator.locatorKey,
      locatorAlgorithm: locator.locatorAlgorithm,
      protocol: mediaLsbProtocol,
      buildLocatorHeader: () => buildMediaLocatorHeader(
        locator.coverSalt,
        mediaKind: ToolboxSteganographyMediaKind.audio,
        locatorAlgorithm: locator.locatorAlgorithm,
        locatorStrength: locator.locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
      ),
    );
    return _result(
      output: output,
      outputExtension: 'wav',
      payloadBytes: block.length,
      sourceBytes: reportedSourceBytes,
      capacityBytes: capacity,
      carrierDetail:
          '$carrierLabel low-density randomized sample LSB capacity ${formatBytes(capacity)}',
    );
  }

  ToolboxSteganographyEmbedResult _embedDualWav({
    required Uint8List carrierBytes,
    required SteganographyServiceWavCarrierInfo wav,
    required int reportedSourceBytes,
    required String carrierLabel,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
  }) {
    final profile = wavStegoProfile(carrierBytes, wav);
    final policy = wavPolicySamples(wav);
    final coverCapacity = wavSlotCapacity(profile, 1, policySamples: policy);
    final hiddenCapacity = wavSlotCapacity(profile, 0, policySamples: policy);
    _validateDualCapacity(
      coverBytes: coverBlock.length,
      coverCapacity: coverCapacity,
      hiddenBytes: hiddenBlock.length,
      hiddenCapacity: hiddenCapacity,
      carrier: 'audio',
    );
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    final output = Uint8List.fromList(carrierBytes);
    final digest = wavCarrierDigest(output, wav);
    wavLsbEngine.writeBlockInSlot(
      carrierBytes: output,
      wav: wav,
      profile: profile,
      block: hiddenBlock,
      carrierDigest: digest,
      locatorSecret: hiddenLocator.locatorKey,
      slot: 0,
      policySamples: policy,
      locatorAlgorithm: hiddenLocator.locatorAlgorithm,
      protocol: mediaLsbProtocol,
    );
    wavLsbEngine.writeBlockInSlot(
      carrierBytes: output,
      wav: wav,
      profile: profile,
      block: coverBlock,
      carrierDigest: digest,
      locatorSecret: coverLocator.locatorKey,
      slot: 1,
      policySamples: policy,
      locatorAlgorithm: coverLocator.locatorAlgorithm,
      protocol: mediaLsbProtocol,
    );
    final header = buildMediaLocatorHeader(
      coverLocator.coverSalt,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      locatorAlgorithm: coverLocator.locatorAlgorithm,
      locatorStrength: coverLocator.locatorStrength,
      carrierProtectionMode: carrierProtectionMode,
    );
    try {
      writeWavBytesAtSamples(output, wav, header, policy);
    } finally {
      wipeSensitiveBytes(header);
    }
    return _result(
      output: output,
      outputExtension: 'wav',
      payloadBytes: coverBlock.length + hiddenBlock.length,
      sourceBytes: reportedSourceBytes,
      capacityBytes: coverCapacity + hiddenCapacity,
      carrierDetail:
          '$carrierLabel dual low-density randomized sample LSB capacity cover ${formatBytes(coverCapacity)}, hidden ${formatBytes(hiddenCapacity)}',
    );
  }
}

extension SteganographyPreparedCarrierIsoBmffWriteOperations
    on SteganographyServiceEngine {
  ToolboxSteganographyEmbedResult _embedSingleIsoBmff({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required Uint8List block,
    required String outputExtension,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    required ToolboxSteganographyEmbeddingPreference embeddingPreference,
    required bool capacityModeConfirmed,
  }) {
    final regions = isoBmffLsbEngine.writableRegions(carrier)
      ..sort(
        (left, right) =>
            mp4FreeBoxBlockCapacity(right)
                .compareTo(mp4FreeBoxBlockCapacity(left)),
      );
    final region = regions.isEmpty ? null : regions.first;
    final capacity = region == null ? 0 : mp4FreeBoxBlockCapacity(region);
    final useStealth = switch (embeddingPreference) {
      ToolboxSteganographyEmbeddingPreference.stealth => true,
      ToolboxSteganographyEmbeddingPreference.capacity => false,
      ToolboxSteganographyEmbeddingPreference.automatic =>
        capacity >= block.length,
    };
    if (!useStealth) {
      return _embedSingleDenseIsoBmff(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        block: block,
        outputExtension: outputExtension,
        locator: locator,
        allowCarrierOverwrite: allowCarrierOverwrite,
        capacityModeConfirmed: capacityModeConfirmed,
        carrierLabel: isoBmffCarrierLabel(carrier),
      );
    }
    _validateCapacity(
      block.length,
      capacity,
      mediaKind == ToolboxSteganographyMediaKind.audio ? 'audio' : 'video',
    );
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    final output = Uint8List.fromList(carrierBytes);
    isoBmffLsbEngine.writeBlock(
      carrierBytes: output,
      region: region!,
      mediaKind: mediaKind,
      block: block,
      locatorSecret: locator.locatorKey,
      locatorAlgorithm: locator.locatorAlgorithm,
      protocol: mediaLsbProtocol,
      buildLocatorHeader: () => buildMediaLocatorHeader(
        locator.coverSalt,
        mediaKind: mediaKind,
        locatorAlgorithm: locator.locatorAlgorithm,
        locatorStrength: locator.locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
      ),
    );
    return _result(
      output: output,
      outputExtension: outputExtension,
      payloadBytes: block.length,
      sourceBytes: carrierBytes.length,
      capacityBytes: capacity,
      carrierDetail:
          '${isoBmffCarrierLabel(carrier)} ${mediaKind.name} existing free-space LSB capacity ${formatBytes(capacity)}',
    );
  }

  ToolboxSteganographyEmbedResult _embedDualIsoBmff({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    required String outputExtension,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    required ToolboxSteganographyEmbeddingPreference embeddingPreference,
    required bool capacityModeConfirmed,
  }) {
    final selection = _selectDualIsoBmffRegion(carrierBytes, carrier);
    final region = selection.region;
    final policy = selection.policy;
    final coverCapacity = selection.coverCapacity;
    final hiddenCapacity = selection.hiddenCapacity;
    final stealthFits =
        coverCapacity >= coverBlock.length &&
        hiddenCapacity >= hiddenBlock.length;
    final useStealth = switch (embeddingPreference) {
      ToolboxSteganographyEmbeddingPreference.stealth => true,
      ToolboxSteganographyEmbeddingPreference.capacity => false,
      ToolboxSteganographyEmbeddingPreference.automatic => stealthFits,
    };
    if (!useStealth) {
      return _embedDualDenseIsoBmff(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        coverBlock: coverBlock,
        hiddenBlock: hiddenBlock,
        outputExtension: outputExtension,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        allowCarrierOverwrite: allowCarrierOverwrite,
        capacityModeConfirmed: capacityModeConfirmed,
        carrierLabel: isoBmffCarrierLabel(carrier),
      );
    }
    _validateDualCapacity(
      coverBytes: coverBlock.length,
      coverCapacity: coverCapacity,
      hiddenBytes: hiddenBlock.length,
      hiddenCapacity: hiddenCapacity,
      carrier: mediaKind.name,
    );
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    final output = _writeDualStealthIsoBmff(
      carrierBytes: carrierBytes,
      region: region,
      policy: policy,
      mediaKind: mediaKind,
      coverBlock: coverBlock,
      hiddenBlock: hiddenBlock,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      carrierProtectionMode: carrierProtectionMode,
    );
    return _result(
      output: output,
      outputExtension: outputExtension,
      payloadBytes: coverBlock.length + hiddenBlock.length,
      sourceBytes: carrierBytes.length,
      capacityBytes: coverCapacity + hiddenCapacity,
      carrierDetail:
          '${isoBmffCarrierLabel(carrier)} ${mediaKind.name} dual existing free-space LSB capacity cover ${formatBytes(coverCapacity)}, hidden ${formatBytes(hiddenCapacity)}',
    );
  }

  Uint8List _writeDualStealthIsoBmff({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffFreeRegion region,
    required List<int> policy,
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
  }) {
    final output = Uint8List.fromList(carrierBytes);
    final digest = mp4FreeCarrierDigest(output, region);
    isoBmffLsbEngine.writeBlockInSlot(
      carrierBytes: output,
      region: region,
      block: hiddenBlock,
      mediaKind: mediaKind,
      carrierDigest: digest,
      locatorSecret: hiddenLocator.locatorKey,
      slot: 0,
      policyPositions: policy,
      locatorAlgorithm: hiddenLocator.locatorAlgorithm,
      protocol: mediaLsbProtocol,
    );
    isoBmffLsbEngine.writeBlockInSlot(
      carrierBytes: output,
      region: region,
      block: coverBlock,
      mediaKind: mediaKind,
      carrierDigest: digest,
      locatorSecret: coverLocator.locatorKey,
      slot: 1,
      policyPositions: policy,
      locatorAlgorithm: coverLocator.locatorAlgorithm,
      protocol: mediaLsbProtocol,
    );
    final header = buildMediaLocatorHeader(
      coverLocator.coverSalt,
      mediaKind: mediaKind,
      locatorAlgorithm: coverLocator.locatorAlgorithm,
      locatorStrength: coverLocator.locatorStrength,
      carrierProtectionMode: carrierProtectionMode,
    );
    try {
      writeLsbBytesAtByteOffsets(
        output,
        header,
        absoluteMp4FreeOffsets(region, policy),
      );
    } finally {
      wipeSensitiveBytes(header);
    }
    return output;
  }

  _DualIsoBmffSelection _selectDualIsoBmffRegion(
    Uint8List carrierBytes,
    SteganographyServiceIsoBmffCarrierInfo carrier,
  ) {
    SteganographyServiceIsoBmffFreeRegion? region;
    List<int> policy = const <int>[];
    var coverCapacity = 0;
    var hiddenCapacity = 0;
    for (final candidate in isoBmffLsbEngine.writableRegions(carrier)) {
      final candidatePolicy = mp4FreePolicyPositions(
        carrierBytes,
        candidate,
      ).toList(growable: false);
      final cover = mp4FreeBoxSlotCapacity(
        candidate,
        1,
        policyPositions: candidatePolicy,
      );
      final hidden = mp4FreeBoxSlotCapacity(
        candidate,
        0,
        policyPositions: candidatePolicy,
      );
      if (cover + hidden > coverCapacity + hiddenCapacity) {
        region = candidate;
        policy = candidatePolicy;
        coverCapacity = cover;
        hiddenCapacity = hidden;
      }
    }
    if (region == null) {
      throw const ToolboxSteganographyException(
        'No writable ISO BMFF free region.',
      );
    }
    return _DualIsoBmffSelection(region, policy, coverCapacity, hiddenCapacity);
  }

  ToolboxSteganographyEmbedResult _embedSingleDenseIsoBmff({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required Uint8List block,
    required String outputExtension,
    required ToolboxSteganographyPreparedLocator locator,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
    required String carrierLabel,
  }) {
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    requireCapacityModeConfirmation(capacityModeConfirmed);
    final layout = isoBmffDenseEngine.planSingle(
      requiredBytes: block.length,
      paddingChunks:
          secureRandom.nextInt(SteganographyLimits.maxDenseMediaPaddingChunks) +
          1,
    );
    final appended = isoBmffDenseEngine.appendRandomBox(
      carrierBytes: carrierBytes,
      layout: layout,
      randomBytes: randomBytes,
    );
    final digest = isoBmffDenseEngine.carrierDigest(
      appended.bytes,
      appended.region,
    );
    final header = buildMediaLocatorHeader(
      locator.coverSalt,
      mediaKind: mediaKind,
      locatorAlgorithm: locator.locatorAlgorithm,
      locatorStrength: locator.locatorStrength,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    try {
      isoBmffDenseEngine.initializeChannel(
        carrierBytes: appended.bytes,
        region: appended.region,
        carrierDigest: digest,
        locatorHeader: header,
        protocol: mediaLsbProtocol,
      );
      isoBmffDenseEngine.writeBlock(
        carrierBytes: appended.bytes,
        region: appended.region,
        mediaKind: mediaKind,
        block: block,
        carrierDigest: digest,
        locatorSecret: locator.locatorKey,
        slot: null,
        locatorAlgorithm: locator.locatorAlgorithm,
        protocol: mediaLsbProtocol,
      );
      return _result(
        output: appended.bytes,
        outputExtension: outputExtension,
        payloadBytes: block.length,
        sourceBytes: carrierBytes.length,
        capacityBytes: layout.coverCapacityBytes,
        carrierDetail:
            '$carrierLabel ${mediaKind.name} detectable dense encrypted capacity',
      );
    } finally {
      wipeSensitiveBytes(header);
      wipeSensitiveBytes(digest);
    }
  }

  ToolboxSteganographyEmbedResult _embedDualDenseIsoBmff({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required Uint8List coverBlock,
    required Uint8List hiddenBlock,
    required String outputExtension,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
    required String carrierLabel,
  }) {
    requireCarrierOverwriteConfirmation(allowCarrierOverwrite);
    requireCapacityModeConfirmation(capacityModeConfirmed);
    final layout = isoBmffDenseEngine.planDual(
      coverRequiredBytes: coverBlock.length,
      hiddenRequiredBytes: hiddenBlock.length,
      coverPaddingChunks:
          secureRandom.nextInt(SteganographyLimits.maxDenseMediaPaddingChunks) +
          1,
      hiddenPaddingChunks:
          secureRandom.nextInt(SteganographyLimits.maxDenseMediaPaddingChunks) +
          1,
    );
    final appended = isoBmffDenseEngine.appendRandomBox(
      carrierBytes: carrierBytes,
      layout: layout,
      randomBytes: randomBytes,
    );
    final digest = isoBmffDenseEngine.carrierDigest(
      appended.bytes,
      appended.region,
    );
    final header = buildMediaLocatorHeader(
      coverLocator.coverSalt,
      mediaKind: mediaKind,
      locatorAlgorithm: coverLocator.locatorAlgorithm,
      locatorStrength: coverLocator.locatorStrength,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    try {
      isoBmffDenseEngine.initializeChannel(
        carrierBytes: appended.bytes,
        region: appended.region,
        carrierDigest: digest,
        locatorHeader: header,
        protocol: mediaLsbProtocol,
      );
      isoBmffDenseEngine.writeBlock(
        carrierBytes: appended.bytes,
        region: appended.region,
        mediaKind: mediaKind,
        block: hiddenBlock,
        carrierDigest: digest,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        locatorAlgorithm: hiddenLocator.locatorAlgorithm,
        protocol: mediaLsbProtocol,
      );
      isoBmffDenseEngine.writeBlock(
        carrierBytes: appended.bytes,
        region: appended.region,
        mediaKind: mediaKind,
        block: coverBlock,
        carrierDigest: digest,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        locatorAlgorithm: coverLocator.locatorAlgorithm,
        protocol: mediaLsbProtocol,
      );
      return _result(
        output: appended.bytes,
        outputExtension: outputExtension,
        payloadBytes: coverBlock.length + hiddenBlock.length,
        sourceBytes: carrierBytes.length,
        capacityBytes: layout.totalCapacityBytes,
        carrierDetail:
            '$carrierLabel ${mediaKind.name} dual detectable dense encrypted capacity',
      );
    } finally {
      wipeSensitiveBytes(header);
      wipeSensitiveBytes(digest);
    }
  }

  void _validateCapacity(int payloadBytes, int capacity, String carrier) {
    if (payloadBytes <= 0 || payloadBytes > capacity) {
      throw ToolboxSteganographyException(
        'Secret payload is too large for this $carrier. Capacity: $capacity B, need: $payloadBytes B.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  void _validateDualCapacity({
    required int coverBytes,
    required int coverCapacity,
    required int hiddenBytes,
    required int hiddenCapacity,
    required String carrier,
  }) {
    if (coverBytes <= 0 ||
        hiddenBytes <= 0 ||
        coverBytes > coverCapacity ||
        hiddenBytes > hiddenCapacity) {
      throw ToolboxSteganographyException(
        'Secret payload is too large for this $carrier. Cover capacity: '
        '$coverCapacity B, cover needs: $coverBytes B; hidden capacity: '
        '$hiddenCapacity B, hidden needs: $hiddenBytes B.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  ToolboxSteganographyEmbedResult _result({
    required Uint8List output,
    required String outputExtension,
    required int payloadBytes,
    required int sourceBytes,
    required int capacityBytes,
    required String carrierDetail,
  }) {
    return ToolboxSteganographyEmbedResult(
      bytes: output,
      outputExtension: outputExtension,
      payloadBytes: payloadBytes,
      sourceBytes: sourceBytes,
      outputBytes: output.length,
      carrierDetail: carrierDetail,
      fingerprint: carrierFingerprint(output),
      capacityBytes: capacityBytes,
    );
  }
}

final class _DualIsoBmffSelection {
  const _DualIsoBmffSelection(
    this.region,
    this.policy,
    this.coverCapacity,
    this.hiddenCapacity,
  );

  final SteganographyServiceIsoBmffFreeRegion region;
  final List<int> policy;
  final int coverCapacity;
  final int hiddenCapacity;
}
