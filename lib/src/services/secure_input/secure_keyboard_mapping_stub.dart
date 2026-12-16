import 'secure_input_session.dart';
import 'secure_keyboard_models.dart';

SecureKeyboardMapping createSecureKeyboardMapping({
  required SecureInputSession target,
  required SecureKeyboardLayoutConfiguration configuration,
}) {
  configuration.validate();
  throw UnsupportedError(
    'Secure keyboard mapping requires the native FFI boundary.',
  );
}
