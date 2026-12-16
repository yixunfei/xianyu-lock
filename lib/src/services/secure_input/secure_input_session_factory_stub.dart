import 'secure_input_models.dart';
import 'secure_input_session.dart';

SecureInputSession createSecureInputSession({
  required SensitiveValueKind kind,
  required int maximumUtf8Bytes,
}) => throw UnsupportedError(
  'Secure input requires the native Rust boundary and is unavailable on Web.',
);
