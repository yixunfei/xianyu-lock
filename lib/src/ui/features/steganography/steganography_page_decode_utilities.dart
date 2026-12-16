import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPageDecodeUtilities<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<bool> steganographyEnsureDecodeUnlocked() async {
    final source = steganographySourceBytes;
    if (source == null && steganographySourceFilePath == null) {
      return true;
    }
    final key = steganographyCurrentSourceFailureKey(source);
    final remaining = await steganographyDecodeFailureTracker.remainingForKey(
      key,
    );
    if (!mounted) {
      return false;
    }
    if (remaining == null) {
      return true;
    }
    setState(() {
      steganographyError = steganographyDecodeLockText(context, remaining);
    });
    return false;
  }

  @override
  Future<void> steganographyRegisterDecodeSuccess(Uint8List? source) {
    return steganographyDecodeFailureTracker.registerSuccess(
      steganographyCurrentSourceFailureKey(source),
    );
  }

  @override
  Future<SteganographyDecodeFailureStatus> steganographyRegisterDecodeFailure(
    Uint8List? source,
  ) async {
    final key = steganographyCurrentSourceFailureKey(source);
    final status = await steganographyDecodeFailureTracker.registerFailure(key);
    if (!status.lockActivated) {
      return status;
    }
    steganographyDecodeUnlockTimer?.cancel();
    steganographyDecodeUnlockTimer = Timer(
      steganographyDecodeFailureTracker.lockDuration,
      () async {
        if (!mounted || !steganographyOperationEpoch.isActive) {
          return;
        }
        await steganographyDecodeFailureTracker.remainingForKey(key);
        if (!mounted || !steganographyOperationEpoch.isActive) {
          return;
        }
        setState(() {});
      },
    );
    return status;
  }

  @override
  Future<String?> steganographyApplyDecodeFailureProtection(
    Object error,
    Uint8List? source,
  ) async {
    if (!shouldCountStegoDecodeFailure(error)) {
      return null;
    }
    final decodeStatus = await steganographyRegisterDecodeFailure(source);
    if (!mounted) {
      return null;
    }
    return steganographyDecodeFailureStatusText(context, decodeStatus);
  }

  @override
  String steganographyDecodeFailureStatusText(
    BuildContext context,
    SteganographyDecodeFailureStatus status,
  ) {
    if (status.locked) {
      return steganographyDecodeLockText(
        context,
        status.remaining ?? steganographyDecodeFailureTracker.lockDuration,
      );
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.stego.decode_failure_local_throttle_notice',
    );
  }

  @override
  String steganographyDecodeLockText(BuildContext context, Duration remaining) {
    final minutes = math.max(1, remaining.inMinutes + 1);
    return cryptoToolText(
      context,
      'cipher_vault.ui.reveal_for_the_current_file_is.c2ac6b41df',
      params: <String, Object?>{'minutes': minutes},
    );
  }

  @override
  String steganographyGenericDecodeFailureText(BuildContext context) {
    return cryptoToolText(
      context,
      'toolbox.crypto.stego.error.no_payload_info',
    );
  }

  @override
  String steganographyCurrentSourceFailureKey(Uint8List? source) {
    if (source == null || identical(source, steganographySourceBytes)) {
      final cached = steganographySourceFailureKey;
      if (cached != null) {
        return cached;
      }
      final fingerprint = steganographySourceFingerprint;
      if (fingerprint != null) {
        return steganographyFailureKeyForFingerprint(fingerprint);
      }
    }
    // Never synchronously hash a potentially 128 MiB carrier on the UI isolate.
    // Production sources receive a worker-computed SHA-256 at load time; this
    // identity fallback exists only for transient/testing buffers.
    return source == null
        ? 'file:${steganographySourceFilePath ?? 'missing'}'
        : 'memory:${identityHashCode(source)}:${source.length}';
  }

  @override
  String steganographyFailureKeyForFingerprint(
    ToolboxSteganographyCarrierFingerprint fingerprint,
  ) {
    return '${fingerprint.byteLength}:${fingerprint.sha256Hex}';
  }

  @override
  List<String>? steganographyMediaAllowedExtensions(
    ToolboxSteganographyMediaKind kind,
  ) {
    return switch (kind) {
      ToolboxSteganographyMediaKind.image => null,
      ToolboxSteganographyMediaKind.audio => steganographyAudioExtensions,
      ToolboxSteganographyMediaKind.video => steganographyVideoExtensions,
    };
  }

  @override
  String steganographyMediaLabel(
    BuildContext context,
    ToolboxSteganographyMediaKind kind,
  ) {
    return switch (kind) {
      ToolboxSteganographyMediaKind.image => cryptoToolText(
        context,
        'cipher_vault.ui.image.baebdc30e7e4',
      ),
      ToolboxSteganographyMediaKind.audio => cryptoToolText(
        context,
        'cipher_vault.ui.audio.253158c06f3c',
      ),
      ToolboxSteganographyMediaKind.video => cryptoToolText(
        context,
        'cipher_vault.ui.video.2074eae3b2ea',
      ),
    };
  }

  @override
  String steganographyWorkspaceLabel(
    BuildContext context,
    SteganographyWorkspace workspace,
  ) {
    return switch (workspace) {
      SteganographyWorkspace.steganography => cryptoToolText(
        context,
        'cipher_vault.ui.stego.1cc36bd69b84',
      ),
      SteganographyWorkspace.file => cryptoToolText(
        context,
        'cipher_vault.ui.file_crypto.4c82d6da1401',
      ),
      SteganographyWorkspace.hash => cryptoToolText(
        context,
        'cipher_vault.ui.hash.c499c69bcca6',
      ),
    };
  }

  @override
  String steganographyAlgorithmSafetyText(
    BuildContext context,
    ToolboxCryptoAlgorithm encryption,
  ) {
    return switch (encryption) {
      ToolboxCryptoAlgorithm.aesTwofishGcm ||
      ToolboxCryptoAlgorithm.aesCamelliaGcm ||
      ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm ||
      ToolboxCryptoAlgorithm.customCascade => cryptoToolText(
        context,
        'cipher_vault.ui.safety_strong_uses_scrypt_from_2_16.8feed7f300b8',
      ),
      _ => cryptoToolText(
        context,
        'cipher_vault.ui.safety_strong_uses_at_least_256_bit.613a35fa8bda',
      ),
    };
  }

  @override
  String steganographyEncryptionLabel(
    BuildContext context,
    ToolboxCryptoAlgorithm encryption,
  ) {
    return switch (encryption) {
      ToolboxCryptoAlgorithm.aesGcm => cryptoToolText(
        context,
        'cipher_vault.literal.crypto_service.aes_gcm_110e45',
      ),
      ToolboxCryptoAlgorithm.xchacha20Poly1305 => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.xchacha20_poly1305',
      ),
      ToolboxCryptoAlgorithm.twofishGcm => cryptoToolText(
        context,
        'cipher_vault.literal.crypto_service.twofish_gcm_5aebe0',
      ),
      ToolboxCryptoAlgorithm.camelliaGcm => cryptoToolText(
        context,
        'cipher_vault.literal.crypto_service.camellia_gcm_55360c',
      ),
      ToolboxCryptoAlgorithm.serpentGcm => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.serpent_gcm',
      ),
      ToolboxCryptoAlgorithm.kuznyechikGcm => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.kuznyechik_gcm',
      ),
      ToolboxCryptoAlgorithm.sm4Gcm => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.sm4_gcm',
      ),
      ToolboxCryptoAlgorithm.aesXchacha20Poly1305 => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.aes_xchacha20',
      ),
      ToolboxCryptoAlgorithm.aesTwofishGcm => cryptoToolText(
        context,
        'cipher_vault.literal.crypto_service.aes_twofish_d984ce',
      ),
      ToolboxCryptoAlgorithm.aesCamelliaGcm => cryptoToolText(
        context,
        'cipher_vault.literal.crypto_service.aes_camellia_37b745',
      ),
      ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm => cryptoToolText(
        context,
        'cipher_vault.literal.crypto_service.aes_twofish_camellia_a9f46e',
      ),
      ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
      ),
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm =>
        cryptoToolText(context, 'toolbox.crypto.algorithm.full_five_cascade'),
      ToolboxCryptoAlgorithm.aesSm4Gcm => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.aes_sm4',
      ),
      ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm => cryptoToolText(
        context,
        'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
      ),
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm =>
        cryptoToolText(context, 'toolbox.crypto.algorithm.full_six_cascade'),
      ToolboxCryptoAlgorithm
          .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm =>
        cryptoToolText(context, 'toolbox.crypto.algorithm.full_seven_cascade'),
      ToolboxCryptoAlgorithm.customCascade => cryptoToolText(
        context,
        'cipher_vault.ui.custom_cascade.d93fe5b2930c',
      ),
    };
  }

  @override
  String steganographyStrengthLabel(
    BuildContext context,
    ToolboxCryptoStrength strength,
  ) {
    return switch (strength) {
      ToolboxCryptoStrength.standard => cryptoToolText(
        context,
        'inline.ui.pages.toolbox_human_tests_bimanual.standard_b9acb5',
      ),
      ToolboxCryptoStrength.strong => cryptoToolText(
        context,
        'cipher_vault.ui.strong.1871a3e17f16',
      ),
      ToolboxCryptoStrength.extreme => cryptoToolText(
        context,
        'cipher_vault.ui.extreme.9e40ee107b5e',
      ),
    };
  }

  @override
  String steganographyHashLabel(
    BuildContext context,
    ToolboxCryptoHashAlgorithm algorithm,
  ) {
    return switch (algorithm) {
      ToolboxCryptoHashAlgorithm.md5 => 'MD5',
      ToolboxCryptoHashAlgorithm.sha1 => 'SHA-1',
      ToolboxCryptoHashAlgorithm.sha256 => 'SHA-256',
      ToolboxCryptoHashAlgorithm.sha512 => 'SHA-512',
      ToolboxCryptoHashAlgorithm.sha3_256 => 'SHA3-256',
      ToolboxCryptoHashAlgorithm.sha3_512 => 'SHA3-512',
      ToolboxCryptoHashAlgorithm.blake2b256 => 'BLAKE2b-256',
      ToolboxCryptoHashAlgorithm.blake2b512 => 'BLAKE2b-512',
      ToolboxCryptoHashAlgorithm.whirlpool => 'Whirlpool',
      ToolboxCryptoHashAlgorithm.sm3 => 'SM3',
    };
  }

  @override
  String steganographyFormatBytes(int bytes) {
    if (bytes < 1024) {
      return '$bytes B';
    }
    final kb = bytes / 1024;
    if (kb < 1024) {
      return '${kb.toStringAsFixed(1)} KB';
    }
    return '${(kb / 1024).toStringAsFixed(2)} MB';
  }

  @override
  String steganographyFriendlyError(BuildContext context, Object error) {
    if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
    return steganographyFriendlyErrorText(context, error);
  }
}
