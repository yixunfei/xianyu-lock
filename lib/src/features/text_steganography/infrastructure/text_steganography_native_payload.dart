import '../../../services/crypto_native/crypto_native.dart';
import '../application/text_steganography_session.dart';

/// Infrastructure adapter that keeps the native credential capability opaque
/// to the application layer.
final class NativeTextSteganographyPayloadHandle
    implements TextSteganographyPayloadHandle {
  NativeTextSteganographyPayloadHandle.adopt(
    CryptoNativeCredentialHandle credential,
  ) : _credential = credential;

  CryptoNativeCredentialHandle? _credential;

  CryptoNativeCredentialHandle get credentialForNativeUse {
    final credential = _credential;
    if (credential == null) {
      throw StateError('Text-steganography payload handle is disposed.');
    }
    return credential;
  }

  @override
  int get utf8Length => credentialForNativeUse.utf8Length;

  @override
  int get protectionCode => credentialForNativeUse.protection.code;

  @override
  NativeTextSteganographyPayloadHandle duplicate() {
    return NativeTextSteganographyPayloadHandle.adopt(
      credentialForNativeUse.duplicate(),
    );
  }

  @override
  void dispose() {
    final credential = _credential;
    _credential = null;
    credential?.dispose();
  }
}

CryptoNativeCredentialHandle requireNativeTextSteganographyPayload(
  TextSteganographyPayloadHandle payload,
) {
  if (payload case final NativeTextSteganographyPayloadHandle native) {
    return native.credentialForNativeUse;
  }
  throw ArgumentError.value(
    payload,
    'payload',
    'Native text steganography requires its protected payload adapter.',
  );
}
