/// Minimal runtime entry point for the application shell.
///
/// The broad security-page test surface lives in
/// [toolbox_crypto_security_test_api.dart]. Production assembly depends only
/// on the hub page and startup cleanup contract.
library;

export '../../features/file_crypto/infrastructure/file_crypto_temp_files.dart'
    show primeFileCryptoTempSessionsAtStartup;
export 'toolbox_crypto_security/toolbox_crypto_security_hub.dart';
