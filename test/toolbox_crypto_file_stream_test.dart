@Tags(<String>['slow'])
library;

import 'toolbox_crypto_file_stream/dependencies.dart';
import 'toolbox_crypto_file_stream/support.dart';
import 'toolbox_crypto_file_stream/format_manifest_tests.dart';
import 'toolbox_crypto_file_stream/round_trip_tests.dart';
import 'toolbox_crypto_file_stream/tamper_admission_tests.dart';
import 'toolbox_crypto_file_stream/resource_exception_tests.dart';
import 'toolbox_crypto_file_stream/file_store_tests.dart';

void main() {
  group('ToolboxCryptoFileStreamService', () {
    final context = CryptoFileStreamTestContext();
    setUpAll(context.setUpAll);
    registerCryptoFileStreamFormatManifestTests(context);
    registerCryptoFileStreamRoundTripTests(context);
    registerCryptoFileStreamTamperAdmissionTests(context);
    registerCryptoFileStreamResourceExceptionTests(context);
  });

  group('ToolboxCryptoFileStore', () {
    final context = CryptoFileStoreTestContext();
    setUpAll(context.setUpAll);
    setUp(context.setUp);
    tearDown(context.tearDown);
    registerCryptoFileStoreTests(context);
  });
}
