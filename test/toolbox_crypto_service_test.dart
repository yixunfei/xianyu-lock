@Tags(<String>['slow'])
library;

import 'toolbox_crypto_service/dependencies.dart';
import 'toolbox_crypto_service/cascade_keyfile_tests.dart';
import 'toolbox_crypto_service/envelope_tests.dart';
import 'toolbox_crypto_service/hash_asymmetric_tests.dart';

void main() {
  setUpAll(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  group('ToolboxCryptoService', () {
    final service = ToolboxCryptoService();
    registerCryptoServiceEnvelopeTests(service);
    registerCryptoServiceCascadeKeyfileTests(service);
    registerCryptoServiceHashAsymmetricTests(service);
  });
}
