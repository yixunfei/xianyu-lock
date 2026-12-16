import 'package:integration_test/integration_test_driver.dart';

Future<void> main() => integrationDriver(
  timeout: const Duration(seconds: 180),
  responseDataCallback: null,
);
