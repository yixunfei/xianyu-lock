import '../../../core/encoding/plaintext_utf8.dart';

import 'package:path/path.dart' as path;

import 'content_media_page_base.dart';
import 'content_media_page_dependencies.dart';

mixin ContentMediaPageUtilities<TConfig extends ContentMediaPageConfig>
    on ContentMediaPageStateBase<TConfig> {
  @override
  void contentMediaSetError(
    String key,
    Object error, {
    Map<String, Object?> extraParams = const <String, Object?>{},
    int? operationEpoch,
  }) {
    if (!mounted ||
        (operationEpoch != null &&
            !contentMediaIsOperationCurrent(operationEpoch))) {
      return;
    }
    final params = <String, Object?>{
      ...extraParams,
      'error': contentMediaFriendlyMediaError(error),
    };
    setState(() {
      contentMediaError = cryptoToolText(context, key, params: params);
      contentMediaStatusMessage = null;
      contentMediaBusy = false;
    });
  }

  @override
  void contentMediaSetPlainError(String key) {
    setState(() {
      contentMediaError = cryptoToolText(context, key);
      contentMediaStatusMessage = null;
      contentMediaBusy = false;
    });
  }

  @override
  void contentMediaHandleContentTextChanged(String value) {
    contentMediaContentTextRevision += 1;
    var displayBytes = value.length;
    var displaySizeExact = value.isEmpty;
    if (value.isNotEmpty &&
        value.length <= widget.synchronousSizeDisplayCodeUnitLimit) {
      try {
        displayBytes = validateContentMediaTextResource(
          value,
          maximumBytes: widget.textUtf8Limit,
          onExactScanForTesting: widget.onSizeDisplayExactScanForTesting,
        );
        displaySizeExact = true;
      } on ToolboxContentMediaException {
        // Retain the O(1) UTF-16 lower bound. The action performs the exact
        // fail-closed preflight and never truncates the field.
        displaySizeExact = false;
      }
    }
    setState(() {
      contentMediaTextDisplayCodeUnits = value.length;
      contentMediaTextDisplayBytes = displayBytes;
      contentMediaTextDisplaySizeExact = displaySizeExact;
    });
  }

  @override
  int get contentMediaPlainSize {
    if (!contentMediaIsEncode) {
      return 0;
    }
    if (contentMediaInputKind == ContentMediaInputKind.file) {
      return contentMediaSourceFile?.bytes.length ?? 0;
    }
    final value = contentMediaTextController.text;
    if (value.isEmpty) {
      return 0;
    }
    if (value.length != contentMediaTextDisplayCodeUnits) {
      return value.length;
    }
    return contentMediaTextDisplayBytes;
  }

  @override
  bool get contentMediaPlainSizeExact {
    if (!contentMediaIsEncode ||
        contentMediaInputKind == ContentMediaInputKind.file) {
      return true;
    }
    final value = contentMediaTextController.text;
    return value.isEmpty ||
        (value.length == contentMediaTextDisplayCodeUnits &&
            contentMediaTextDisplaySizeExact);
  }

  @override
  String get contentMediaPlainSizeLabel {
    final formatted = formatCryptoBytes(contentMediaPlainSize);
    return contentMediaPlainSizeExact ? formatted : '≥ $formatted';
  }

  @override
  void contentMediaWipeCombinedKeyFile() {
    contentMediaWipeBytes(contentMediaCombinedKeyFile?.bytes);
  }

  @override
  void contentMediaWipeBytes(Uint8List? bytes) {
    clearContentMediaDetachedBuffers(<Uint8List?>[bytes]);
  }

  @override
  String contentMediaFriendlyMediaError(Object error) {
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    if (error is TimeoutException) {
      return cryptoToolText(
        context,
        'toolbox.crypto.content_media.error_network_download_failed',
      );
    }
    if (error case ToolboxContentMediaException(:final message)) {
      return contentMediaFriendlyContentMediaMessage(message);
    }
    if (error case FormatException(:final message)) {
      return contentMediaFriendlyContentMediaMessage(message);
    }
    if (error case ToolboxCryptoException(:final message)) {
      return contentMediaFriendlyContentMediaMessage(message);
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.error.operation_failed_redacted',
    );
  }

  @override
  String contentMediaFriendlyContentMediaMessage(String message) {
    final key = contentMediaContentMediaErrorKey(message);
    return cryptoToolText(
      context,
      key ?? 'toolbox.crypto.error.operation_failed_redacted',
    );
  }

  @override
  String? contentMediaContentMediaErrorKey(String message) {
    return switch (message) {
      'Encrypted payload is too large for image media.' =>
        'toolbox.crypto.content_media.error_image_payload_too_large',
      'Image media is invalid or unsupported.' =>
        'toolbox.crypto.content_media.error_image_invalid',
      'Image media dimensions are too large.' =>
        'toolbox.crypto.content_media.error_image_dimensions_too_large',
      'Image media exceeds the safe processing resource limit.' =>
        'toolbox.crypto.content_media.error_image_dimensions_too_large',
      'Encrypted envelope is empty.' =>
        'toolbox.crypto.content_media.error_envelope_empty',
      'Encrypted envelope is too large for media encoding.' =>
        'toolbox.crypto.content_media.error_envelope_too_large',
      'Media payload header is incomplete.' =>
        'toolbox.crypto.content_media.error_payload_header_incomplete',
      'No encrypted media payload found.' =>
        'toolbox.crypto.content_media.error_payload_not_found',
      'Unsupported encrypted media payload version.' =>
        'toolbox.crypto.content_media.error_payload_version',
      'Encrypted media payload length is invalid.' =>
        'toolbox.crypto.content_media.error_payload_length_invalid',
      'Encrypted media payload is incomplete.' =>
        'toolbox.crypto.content_media.error_payload_incomplete',
      'Encrypted media payload checksum failed.' =>
        'toolbox.crypto.content_media.error_payload_checksum_failed',
      'Audio media is not a supported WAV file.' =>
        'toolbox.crypto.content_media.error_wav_unsupported',
      'WAV media is damaged.' =>
        'toolbox.crypto.content_media.error_wav_damaged',
      'WAV fmt chunk is invalid.' =>
        'toolbox.crypto.content_media.error_wav_fmt_invalid',
      'Audio media must be PCM WAV.' =>
        'toolbox.crypto.content_media.error_wav_pcm_required',
      'Audio media must be mono PCM16 WAV.' =>
        'toolbox.crypto.content_media.error_wav_mono_pcm16_required',
      'WAV data chunk is missing.' =>
        'toolbox.crypto.content_media.error_wav_data_missing',
      'WAV media is too large.' =>
        'toolbox.crypto.content_media.error_envelope_too_large',
      'Encrypted media payload header is invalid.' =>
        'toolbox.crypto.content_media.error_payload_header_invalid',
      'Damage simulation requires naturalized PNG media.' =>
        'toolbox.crypto.content_media.error_damage_requires_naturalized',
      'Network image URL is empty.' =>
        'toolbox.crypto.content_media.error_network_url_empty',
      'Network image URL is invalid.' =>
        'toolbox.crypto.content_media.error_network_url_invalid',
      'Only HTTPS image URLs are supported.' =>
        'toolbox.crypto.content_media.error_network_https_required',
      'Network image host is local or private.' =>
        'toolbox.crypto.content_media.error_network_private_host',
      'Network image redirect is invalid.' =>
        'toolbox.crypto.content_media.error_network_redirect_invalid',
      'Network image has too many redirects.' =>
        'toolbox.crypto.content_media.error_network_too_many_redirects',
      'Network image download failed.' =>
        'toolbox.crypto.content_media.error_network_download_failed',
      'Network image response timed out.' =>
        'toolbox.crypto.content_media.error_network_download_failed',
      'Network image response is empty.' =>
        'toolbox.crypto.content_media.error_network_download_failed',
      'Network image response is compressed.' =>
        'toolbox.crypto.content_media.error_network_download_failed',
      'Network image response is not a PNG image.' =>
        'toolbox.crypto.content_media.error_network_not_png',
      'Network image is too large.' =>
        'toolbox.crypto.content_media.error_network_too_large',
      'Only PNG uploads are supported.' =>
        'toolbox.crypto.content_media.error_upload_png_required',
      'PNG upload exceeds the size limit.' =>
        'toolbox.crypto.content_media.error_upload_too_large',
      'Uguu response exceeds the size limit.' =>
        'toolbox.crypto.content_media.error_upload_response_too_large',
      _ => null,
    };
  }

  @override
  String contentMediaDecryptedOutputName(String mediaName) {
    final base = path.basenameWithoutExtension(mediaName).trim();
    return '${base.isEmpty ? 'content_media_decrypted' : base}_restored.bin';
  }

  @override
  String? contentMediaDecodedTextOrNull(
    ToolboxContentMediaDecodeResult result,
  ) {
    // Keep the authenticated bytes available for export, but do not create a
    // second potentially tens-of-MiB Dart String and render tree. The same
    // mobile text budget used for encoding is the maximum inline reveal size;
    // larger text payloads remain byte-for-byte intact as file output.
    if (result.plainBytes.length > contentMediaMaxTextUtf8Bytes ||
        !contentMediaLooksLikeTextResult(result)) {
      return null;
    }
    try {
      return decodePlaintextUtf8(result.plainBytes);
    } catch (_) {
      return null;
    }
  }

  @override
  bool contentMediaLooksLikeTextResult(ToolboxContentMediaDecodeResult result) {
    final mediaType = result.mediaType?.toLowerCase().trim();
    if (mediaType != null && mediaType.startsWith('text/')) {
      return true;
    }
    final extension = path
        .extension(result.fileName ?? '')
        .toLowerCase()
        .replaceFirst('.', '');
    return const <String>{
      'txt',
      'md',
      'csv',
      'json',
      'xml',
      'yaml',
      'yml',
      'log',
    }.contains(extension);
  }

  @override
  String contentMediaExtensionForFileName(String fileName) {
    final extension = path.extension(fileName).replaceFirst('.', '').trim();
    if (extension.isEmpty) {
      return 'bin';
    }
    return extension;
  }

  @override
  String contentMediaFormatDuration(Duration duration) {
    final seconds = duration.inMilliseconds / 1000;
    return '${seconds.toStringAsFixed(2)} s';
  }

  @override
  int get contentMediaMinimumImageWidth {
    return switch (contentMediaImageMinimum) {
      ContentMediaImageMinimum.auto =>
        ToolboxContentMediaCodecService.pngMinimumWidth,
      ContentMediaImageMinimum.square512 => 512,
      ContentMediaImageMinimum.square1024 => 1024,
    };
  }

  @override
  int get contentMediaMinimumImageHeight {
    return switch (contentMediaImageMinimum) {
      ContentMediaImageMinimum.auto => 1,
      ContentMediaImageMinimum.square512 => 512,
      ContentMediaImageMinimum.square1024 => 1024,
    };
  }

  @override
  int get contentMediaMaxErrorCount {
    return parseContentMediaAsciiDecimal(
      contentMediaMaxErrorsController.text,
      minimum: 0,
      maximum: 99,
      errorMessage: 'Content media session limit is invalid.',
    );
  }

  @override
  int get contentMediaMaxDecryptCount {
    return parseContentMediaAsciiDecimal(
      contentMediaMaxDecryptsController.text,
      minimum: 0,
      maximum: 999,
      errorMessage: 'Content media session limit is invalid.',
    );
  }

  @override
  ToolboxContentMediaAttemptPolicy get contentMediaAttemptPolicy {
    return ToolboxContentMediaAttemptPolicy(
      maxDecrypts: contentMediaMaxDecryptCount,
      maxErrors: contentMediaMaxErrorCount,
      successfulDecrypts: contentMediaSuccessfulDecrypts,
      failedAttempts: contentMediaFailedAttempts,
    );
  }

  @override
  String contentMediaDamagedPngName(String fileName) {
    final base = path.basenameWithoutExtension(fileName).trim();
    final safeBase = base.endsWith('_damaged')
        ? base
        : '${base.isEmpty ? 'encrypted_media' : base}_damaged';
    return '$safeBase.png';
  }
}
