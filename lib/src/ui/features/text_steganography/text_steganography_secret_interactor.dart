import 'text_steganography_page_dependencies.dart';

abstract interface class TextSteganographySecretInteractor {
  Future<ToolboxSecureSecretResult> promptPayload(
    ToolboxSecureSecretPrompt prompt,
  );

  Future<ToolboxSecureSecretActionResult> revealPayload(
    TextSteganographyPayloadHandle payload,
    ToolboxSecureSecretReveal reveal,
  );
}

final class NativeTextSteganographySecretInteractor
    implements TextSteganographySecretInteractor {
  const NativeTextSteganographySecretInteractor(this.service);

  final ToolboxSecureSecretService service;

  @override
  Future<ToolboxSecureSecretResult> promptPayload(
    ToolboxSecureSecretPrompt prompt,
  ) => service.promptCredential(prompt);

  @override
  Future<ToolboxSecureSecretActionResult> revealPayload(
    TextSteganographyPayloadHandle payload,
    ToolboxSecureSecretReveal reveal,
  ) => service.revealCredential(
    requireNativeTextSteganographyPayload(payload),
    reveal,
  );
}
