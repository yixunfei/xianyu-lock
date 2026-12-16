import 'text_steganography_page_dependencies.dart';

ToolboxSecureSecretPrompt buildTextSteganographyKeyPrompt(
  BuildContext context,
) => ToolboxSecureSecretPrompt(
  title: cryptoToolText(context, 'toolbox.crypto.text_stego.key.title'),
  message: cryptoToolText(context, 'toolbox.crypto.text_stego.key.message'),
  confirmLabel: cryptoToolText(
    context,
    'toolbox.crypto.text_stego.key.confirm',
  ),
  cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
  invalidLabel: cryptoToolText(
    context,
    'toolbox.crypto.text_stego.key.invalid',
  ),
  maximumUtf8Bytes:
      TextSteganographyPassphraseKeyPolicy.maximumPassphraseUtf8Bytes,
  kind: SensitiveValueKind.operationPassphrase,
);
