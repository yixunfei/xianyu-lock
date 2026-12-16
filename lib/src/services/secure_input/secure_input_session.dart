import '../crypto_native/crypto_native.dart';
import 'secure_input_models.dart';

abstract interface class SecureInputSession {
  SensitiveValueKind get kind;

  int get maximumUtf8Bytes;

  SecureInputSnapshot get snapshot;

  bool get isActive;

  int get opaqueHandleForPlatformUse;

  void insertScalar(int scalar);

  void deleteRange(int startScalarOffset, int endScalarOffset);

  void backspace();

  void moveCursor(int scalarOffset);

  void clear();

  void synchronizeExternalEdit(SecureInputExternalEdit edit);

  void synchronizeNativeEditResult(SecureInputNativeEditResult edit);

  CryptoNativeCredentialHandle submit({required bool allowEmpty});

  void cancel();

  void dispose();
}
