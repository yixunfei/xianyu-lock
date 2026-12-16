import 'package:flutter/material.dart';

import '../../../services/toolbox_steganography_service.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_tool_widgets.dart';

final class SteganographyWavPreviewDetails extends StatelessWidget {
  const SteganographyWavPreviewDetails({
    super.key,
    required this.facts,
    required this.formatBytes,
  });

  final ToolboxSteganographyWavOutputFacts facts;
  final String Function(int bytes) formatBytes;

  @override
  Widget build(BuildContext context) {
    final ratio = facts.outputByteRatio.toStringAsFixed(3);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        const SizedBox(height: 12),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: <Widget>[
            CipherVaultMetricCard(
              key: const ValueKey<String>('steganography_wav_source_codec'),
              label: cryptoToolText(
                context,
                'toolbox.crypto.stego.wav_preview.source_encoding',
              ),
              value: steganographyWavCodecText(
                context,
                facts.sourceCodecId,
                bitsPerSample: facts.sourceBitsPerSample,
              ),
            ),
            CipherVaultMetricCard(
              key: const ValueKey<String>('steganography_wav_output_codec'),
              label: cryptoToolText(
                context,
                'toolbox.crypto.stego.wav_preview.output_encoding',
              ),
              value: steganographyWavCodecText(
                context,
                facts.outputCodecId,
                bitsPerSample: facts.outputBitsPerSample,
              ),
            ),
            CipherVaultMetricCard(
              key: const ValueKey<String>('steganography_wav_audio_layout'),
              label: cryptoToolText(
                context,
                'toolbox.crypto.stego.wav_preview.audio_format',
              ),
              value: cryptoToolText(
                context,
                'toolbox.crypto.stego.wav_preview.audio_format_value',
                params: <String, Object?>{
                  'container': cryptoToolText(
                    context,
                    facts.sourceExtensible
                        ? 'toolbox.crypto.stego.wav_preview.container_extensible'
                        : 'toolbox.crypto.stego.wav_preview.container_standard',
                  ),
                  'sampleRate': _wavSampleRateText(facts.sampleRate),
                  'channels': facts.channelCount,
                  'sourceBits': facts.sourceBitsPerSample,
                  'outputBits': facts.outputBitsPerSample,
                },
              ),
            ),
            CipherVaultMetricCard(
              key: const ValueKey<String>('steganography_wav_size_conversion'),
              label: cryptoToolText(
                context,
                'toolbox.crypto.stego.wav_preview.size_conversion',
              ),
              value: cryptoToolText(
                context,
                'toolbox.crypto.stego.wav_preview.size_conversion_value',
                params: <String, Object?>{
                  'sourceBytes': formatBytes(facts.sourceBytes),
                  'outputBytes': formatBytes(facts.estimatedOutputBytes),
                  'ratio': ratio,
                },
              ),
            ),
          ],
        ),
        if (facts.lossy) ...<Widget>[
          const SizedBox(height: 12),
          _WavPreviewNotice(
            noticeKey: 'steganography_wav_lossy_notice',
            icon: Icons.warning_amber_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.stego.wav_preview.lossy_pcm16_warning',
            ),
          ),
        ],
        if (facts.normalizesInput) ...<Widget>[
          const SizedBox(height: 8),
          _WavPreviewNotice(
            noticeKey: 'steganography_wav_output_required_notice',
            icon: Icons.info_outline_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.stego.wav_preview.normalized_output_required',
            ),
          ),
        ],
      ],
    );
  }
}

String _wavSampleRateText(int sampleRate) {
  if (sampleRate % 1000 == 0) {
    return '${sampleRate ~/ 1000} kHz';
  }
  final value = (sampleRate / 1000).toStringAsFixed(3);
  return '${value.replaceFirst(RegExp(r'0+$'), '').replaceFirst(RegExp(r'\.$'), '')} kHz';
}

String steganographyWavCodecText(
  BuildContext context,
  String codecId, {
  required int bitsPerSample,
}) {
  final key = switch (codecId) {
    'wav-pcm' => 'toolbox.crypto.stego.wav_preview.codec_pcm',
    'wav-ieee-float' => 'toolbox.crypto.stego.wav_preview.codec_ieee_float',
    'wav-a-law' => 'toolbox.crypto.stego.wav_preview.codec_a_law',
    'wav-mu-law' => 'toolbox.crypto.stego.wav_preview.codec_mu_law',
    'wav-ima-adpcm' => 'toolbox.crypto.stego.wav_preview.codec_ima_adpcm',
    'wav-ms-adpcm' => 'toolbox.crypto.stego.wav_preview.codec_ms_adpcm',
    _ => 'toolbox.crypto.stego.wav_preview.codec_wav',
  };
  return cryptoToolText(
    context,
    key,
    params: <String, Object?>{'bits': bitsPerSample},
  );
}

final class _WavPreviewNotice extends StatelessWidget {
  const _WavPreviewNotice({
    required this.noticeKey,
    required this.icon,
    required this.text,
  });

  final String noticeKey;
  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      key: ValueKey<String>(noticeKey),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: colors.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colors.outlineVariant),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 20, color: colors.onSurfaceVariant),
          const SizedBox(width: 8),
          Expanded(child: Text(text)),
        ],
      ),
    );
  }
}
