import 'package:flutter/material.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_tool_widgets.dart';

const String _redactedErrorKey =
    'toolbox.crypto.error.operation_failed_redacted';

const Map<String, String> _formatErrorKeys = <String, String>{
  'Only PNG uploads are supported.':
      'toolbox.crypto.content_media.error_upload_png_required',
  'PNG upload exceeds the size limit.':
      'toolbox.crypto.content_media.error_upload_too_large',
  'Uguu response exceeds the size limit.':
      'toolbox.crypto.content_media.error_upload_response_too_large',
};

const Map<String, String> _steganographyErrorKeys = <String, String>{
  'Source media is empty.':
      'cipher_vault.literal.steganography.source_media_is_empty_f981db',
  'Input bytes are empty.':
      'cipher_vault.literal.steganography.input_bytes_are_empty_963697',
  'Secret text is empty.':
      'cipher_vault.literal.steganography.secret_text_is_empty_8db87a',
  'This encryption mode requires a passphrase or key file.': 'cipher_vault.literal.steganography.this_encryption_mode_requires_a_passphrase_or_key_file_682033',
  'Steganography writes require authenticated encryption.':
      'toolbox.crypto.stego.error.aead_required',
  'High security steganography requires a key file.':
      'toolbox.crypto.stego.error.high_requires_key_file',
  'This encryption mode requires a passphrase.': 'cipher_vault.literal.steganography.this_encryption_mode_requires_a_passphrase_ef206a',
  'Passphrase or key file is required.': 'cipher_vault.literal.steganography.passphrase_or_key_file_is_required_2c18e5',
  'Passphrase must contain at least 12 characters or 6 words.':
      'toolbox.crypto.stego.error.passphrase_strength',
  'Key file mismatch or missing key file.': 'cipher_vault.literal.steganography.key_file_mismatch_or_missing_key_file_866ed2',
  'Audio carrier needs more non-silent PCM samples.':
      'toolbox.crypto.stego.error.audio_pcm_activity_required',
  'Compressed audio bitstreams cannot be written safely. Use WAV/PCM audio or ISO BMFF audio with existing free-space padding.':
      'toolbox.crypto.stego.error.audio_compressed_read_only',
  'Compressed or complex video containers cannot be written safely. Use ISO BMFF video with existing free-space padding.':
      'toolbox.crypto.stego.error.video_complex_read_only',
  'ISO BMFF carrier needs an existing free-space padding box.':
      'toolbox.crypto.stego.error.iso_bmff_free_padding_required',
  'ISO BMFF carrier needs a larger free-space padding box.':
      'toolbox.crypto.stego.error.iso_bmff_free_padding_required',
  'Video carrier needs an existing MP4/MOV free-space padding box.':
      'toolbox.crypto.stego.error.iso_bmff_free_padding_required',
  'Video carrier needs a larger MP4/MOV free-space padding box.':
      'toolbox.crypto.stego.error.iso_bmff_free_padding_required',
  'Unsupported audio format. Use WAV/PCM audio or ISO BMFF audio with existing free-space padding.':
      'toolbox.crypto.stego.error.audio_safe_backend_required',
  'Unsupported video format. Use ISO BMFF video with existing free-space padding.':
      'toolbox.crypto.stego.error.video_iso_bmff_required',
  'Unsupported audio format. Pick WAV/PCM audio.':
      'toolbox.crypto.stego.error.audio_safe_backend_required',
  'Unsupported video format. Pick MP4/MOV video.':
      'toolbox.crypto.stego.error.video_iso_bmff_required',
  'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.': 'cipher_vault.literal.steganography.unsupported_image_format_pick_png_jpg_webp_gif_style_ima_e5fc6b',
  'Unsupported image format or no hidden payload found.': 'cipher_vault.literal.steganography.unsupported_image_format_or_no_hidden_payload_found_aa3cff',
  'Image is too small.':
      'cipher_vault.literal.steganography.image_is_too_small_cea140',
  'No hidden image payload found.':
      'cipher_vault.literal.steganography.no_hidden_image_payload_found_620d89',
  'Hidden image payload is damaged or incomplete.': 'cipher_vault.literal.steganography.hidden_image_payload_is_damaged_or_incomplete_c5f981',
  'No hidden payload found.':
      'cipher_vault.literal.steganography.no_hidden_payload_found_673c74',
  'Hidden payload is damaged or incomplete.': 'cipher_vault.literal.steganography.hidden_payload_is_damaged_or_incomplete_ad8e2a',
  'Unsupported payload version.':
      'cipher_vault.literal.steganography.unsupported_payload_version_787bf2',
  'Unsupported crypto version.':
      'cipher_vault.literal.steganography.unsupported_crypto_version_d47531',
  'Hidden payload is invalid.':
      'cipher_vault.literal.steganography.hidden_payload_is_invalid_edfa3f',
  'Crypto envelope is invalid.':
      'cipher_vault.literal.steganography.crypto_envelope_is_invalid_d06fb8',
  'Crypto envelope is too large.':
      'cipher_vault.literal.steganography.crypto_envelope_is_too_large_7e830a',
  'Crypto KDF parameters are invalid.': 'cipher_vault.literal.steganography.crypto_kdf_parameters_are_invalid_4b6aaf',
  'This payload requires a passphrase.': 'cipher_vault.literal.steganography.this_payload_requires_a_passphrase_faaf89',
  'Passphrase mismatch or payload is damaged.': 'cipher_vault.literal.steganography.passphrase_mismatch_or_payload_is_damaged_b73f8c',
  'Payload is damaged.':
      'cipher_vault.literal.steganography.payload_is_damaged_cb7dd6',
  'Payload checksum failed.':
      'cipher_vault.literal.steganography.payload_checksum_failed_7f5459',
  'Payload padding is invalid.':
      'cipher_vault.literal.steganography.payload_padding_is_invalid_4d30d9',
  'Payload text is not valid UTF-8.': 'cipher_vault.literal.steganography.payload_text_is_not_valid_utf_8_05aaa3',
  'Hidden payload header is invalid.': 'cipher_vault.literal.steganography.hidden_payload_header_is_invalid_60d5ac',
  'Hidden payload length is invalid.': 'cipher_vault.literal.steganography.hidden_payload_length_is_invalid_600382',
  'Hidden payload body is invalid.': 'cipher_vault.literal.steganography.hidden_payload_body_is_invalid_43f76e',
  'Hidden payload format checksum failed.':
      'cipher_vault.literal.steganography.hidden_payload_is_invalid_edfa3f',
  'Carrier already contains hidden data. Use the original carrier, clear the hidden data, or embed the encrypted file as a new payload.': 'cipher_vault.literal.steganography.carrier_already_contains_hidden_data_use_the_original_ca_ebd54f',
  'Carrier is guarded against blind overwrite. Enable overwrite only if you intentionally want to replace it.':
      'toolbox.crypto.stego.error.guarded_overwrite',
  'Carrier overwrite must be explicitly confirmed.':
      'toolbox.crypto.stego.error.overwrite_confirmation_required',
  'Carrier already contains a payload readable with the current credential. Enable overwrite only if you intentionally want to replace it.':
      'toolbox.crypto.stego.error.same_credential_overwrite',
  'Fingerprint file is invalid.':
      'toolbox.crypto.stego.error.fingerprint_invalid',
  'Dual-layer mode currently supports image carriers only.': 'cipher_vault.literal.steganography.dual_layer_mode_currently_supports_image_carriers_only_c8fa28',
  'Dual-layer mode requires both passphrases.': 'cipher_vault.literal.steganography.dual_layer_mode_requires_both_passphrases_d983b4',
  'Dual-layer passphrases must be different.': 'cipher_vault.literal.steganography.dual_layer_passphrases_must_be_different_7af16f',
  'Payload is too large.':
      'cipher_vault.literal.steganography.payload_is_too_large_23c83a',
  'Animated or multi-page images are not supported as steganography carriers.':
      'toolbox.crypto.stego.error.single_frame_required',
  'High-cost locator KDF requires explicit confirmation.':
      'toolbox.crypto.stego.error.locator_confirmation_required',
};

String steganographyFriendlyErrorText(BuildContext context, Object error) {
  if (error case FormatException(:final message)) {
    return cryptoToolText(
      context,
      _formatErrorKeys[message] ?? _redactedErrorKey,
    );
  }
  final message = switch (error) {
    ToolboxSteganographyException(:final message) => message,
    ToolboxCryptoException(:final message) => message,
    _ => null,
  };
  if (message == null) {
    return cryptoToolText(context, _redactedErrorKey);
  }
  final parameterized = _parameterizedErrorText(context, message);
  if (parameterized != null) {
    return parameterized;
  }
  final exactKey = _steganographyErrorKeys[message];
  if (exactKey != null) {
    return cryptoToolText(context, exactKey);
  }
  if (message.startsWith('Selected file is too large. Limit:')) {
    return cryptoToolText(
      context,
      'cipher_vault.ui.error.selected_file_too_large',
      params: <String, Object?>{
        'detail': message.replaceFirst('Selected file is too large. ', ''),
      },
    );
  }
  if (message.endsWith('is not available yet.')) {
    return cryptoToolText(
      context,
      'cipher_vault.ui.error.algorithm_unavailable',
    );
  }
  if (message.startsWith('Secret payload is too large')) {
    return cryptoToolText(
      context,
      'cipher_vault.ui.error.secret_payload_too_large',
    );
  }
  return cryptoToolText(context, _redactedErrorKey);
}

String? _parameterizedErrorText(BuildContext context, String message) {
  return switch (message) {
    'Input file is too large.' => cryptoToolText(
      context,
      'cipher_vault.ui.error.input_file_too_large_with_limit',
      params: <String, Object?>{
        'limit': _formatBytes(ToolboxCryptoService.maxPlainBytes),
      },
    ),
    'Source media is too large.' => cryptoToolText(
      context,
      'cipher_vault.ui.error.source_media_too_large_with_limit',
      params: <String, Object?>{
        'limit': _formatBytes(ToolboxSteganographyService.maxTailCarrierBytes),
      },
    ),
    'Image file is too large.' => cryptoToolText(
      context,
      'cipher_vault.ui.error.image_file_too_large_with_limit',
      params: <String, Object?>{
        'limit': _formatBytes(ToolboxSteganographyService.maxImageCarrierBytes),
      },
    ),
    'Image dimensions are too large.' => cryptoToolText(
      context,
      'cipher_vault.ui.error.image_dimensions_too_large_with_limit',
      params: <String, Object?>{
        'pixels': ToolboxSteganographyService.maxImagePixels,
      },
    ),
    _ => null,
  };
}

String _formatBytes(int bytes) {
  if (bytes < 1024) {
    return '$bytes B';
  }
  final kb = bytes / 1024;
  if (kb < 1024) {
    return '${kb.toStringAsFixed(1)} KB';
  }
  return '${(kb / 1024).toStringAsFixed(2)} MB';
}
