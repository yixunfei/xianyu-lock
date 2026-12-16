import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_page_capacity.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_wav_preview_details.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installPreviewTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  testWidgets('converted WAV preview shows PCM16 loss and exact growth', (
    tester,
  ) async {
    final facts = _aLawFacts();
    await _pumpDetails(tester, facts);

    expect(find.text('G.711 A-law'), findsOneWidget);
    expect(find.text('WAV PCM 16-bit'), findsOneWidget);
    expect(
      find.text('WAVEFORMATEX · 48 kHz · 2 channels · 8 → 16 bit'),
      findsOneWidget,
    );
    expect(find.text('120044 B → 240044 B (2.000×)'), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('steganography_wav_lossy_notice')),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>('steganography_wav_output_required_notice'),
      ),
      findsOneWidget,
    );
  });

  testWidgets('PCM preview preserves depth without a lossy warning', (
    tester,
  ) async {
    final facts = ToolboxSteganographyWavOutputFacts(
      sourceCodecId: 'wav-pcm',
      outputCodecId: 'wav-pcm',
      sourceBytes: 96044,
      estimatedOutputBytes: 96044,
      sourceBitsPerSample: 24,
      outputBitsPerSample: 24,
      channelCount: 2,
      sampleRate: 48000,
      sourceExtensible: true,
      normalizesInput: false,
      lossy: false,
    );
    await _pumpDetails(tester, facts);

    expect(find.text('WAV PCM 24-bit'), findsNWidgets(2));
    expect(find.text('96044 B → 96044 B (1.000×)'), findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('steganography_wav_lossy_notice')),
      findsNothing,
    );
    expect(
      find.byKey(
        const ValueKey<String>('steganography_wav_output_required_notice'),
      ),
      findsNothing,
    );
  });

  test('output estimate trusts content facts instead of source naming', () {
    final facts = _aLawFacts();
    final check = ToolboxSteganographyCapacityCheck(
      dualLayer: false,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      width: 0,
      height: 0,
      capacityBytes: 1024,
      requiredBytes: 128,
      minimumPixels: 0,
      wavOutputFacts: facts,
    );

    final estimated = steganographyEstimatedOutputBytesForCheck(
      sourceBytes: 7,
      check: check,
      estimateImageOutputBytes: () => 11,
    );

    expect(estimated, facts.estimatedOutputBytes);
  });
}

ToolboxSteganographyWavOutputFacts _aLawFacts() {
  return ToolboxSteganographyWavOutputFacts(
    sourceCodecId: 'wav-a-law',
    outputCodecId: 'wav-pcm',
    sourceBytes: 120044,
    estimatedOutputBytes: 240044,
    sourceBitsPerSample: 8,
    outputBitsPerSample: 16,
    channelCount: 2,
    sampleRate: 48000,
    sourceExtensible: false,
    normalizesInput: true,
    lossy: true,
  );
}

Future<void> _pumpDetails(
  WidgetTester tester,
  ToolboxSteganographyWavOutputFacts facts,
) async {
  tester.view.physicalSize = const Size(1000, 800);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      locale: const Locale('en'),
      home: Scaffold(
        body: SingleChildScrollView(
          child: SteganographyWavPreviewDetails(
            facts: facts,
            formatBytes: (bytes) => '$bytes B',
          ),
        ),
      ),
    ),
  );
  await tester.pump();
}

void _installPreviewTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.stego.wav_preview.source_encoding': 'Source encoding',
      'toolbox.crypto.stego.wav_preview.output_encoding': 'Output encoding',
      'toolbox.crypto.stego.wav_preview.audio_format': 'Audio format',
      'toolbox.crypto.stego.wav_preview.audio_format_value': '{container} · {sampleRate} · {channels} channels · {sourceBits} → {outputBits} bit',
      'toolbox.crypto.stego.wav_preview.container_standard': 'WAVEFORMATEX',
      'toolbox.crypto.stego.wav_preview.container_extensible':
          'WAVE_FORMAT_EXTENSIBLE',
      'toolbox.crypto.stego.wav_preview.size_conversion': 'Size conversion',
      'toolbox.crypto.stego.wav_preview.size_conversion_value':
          '{sourceBytes} → {outputBytes} ({ratio}×)',
      'toolbox.crypto.stego.wav_preview.codec_pcm': 'WAV PCM {bits}-bit',
      'toolbox.crypto.stego.wav_preview.codec_ieee_float':
          'WAV IEEE float {bits}-bit',
      'toolbox.crypto.stego.wav_preview.codec_a_law': 'G.711 A-law',
      'toolbox.crypto.stego.wav_preview.codec_mu_law': 'G.711 μ-law',
      'toolbox.crypto.stego.wav_preview.codec_ima_adpcm': 'IMA ADPCM',
      'toolbox.crypto.stego.wav_preview.codec_ms_adpcm': 'Microsoft ADPCM',
      'toolbox.crypto.stego.wav_preview.codec_wav': 'WAV audio',
      'toolbox.crypto.stego.wav_preview.lossy_pcm16_warning':
          'The source will be converted to PCM16 before embedding.',
      'toolbox.crypto.stego.wav_preview.normalized_output_required':
          'Use the returned PCM16 WAV for reveal and sanitize operations.',
    },
  });
}
