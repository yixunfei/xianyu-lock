import 'toolbox_secure_file_handle/dependencies.dart';
import 'toolbox_secure_file_handle/support.dart';
import 'toolbox_secure_file_handle/platform_capability_tests.dart';
import 'toolbox_secure_file_handle/platform_capture_writer_tests.dart';
import 'toolbox_secure_file_handle/vault_pending_write_tests.dart';
import 'toolbox_secure_file_handle/vault_pending_conflict_tests.dart';
import 'toolbox_secure_file_handle/vault_purge_lease_tests.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(secureFileHandleTestChannel, null);
  });
  group('ToolboxPlatformSecureFileHandleProvider', () {
    registerSecureFileHandlePlatformCapabilityTests();
    registerSecureFileHandlePlatformCaptureWriterTests();
  });

  group('Password Vault secure pending integration', () {
    final context = SecureFileHandleVaultTestContext();
    setUp(context.setUp);
    tearDown(context.tearDown);
    registerSecureFileHandleVaultPendingWriteTests(context);
    registerSecureFileHandleVaultPendingConflictTests(context);
    registerSecureFileHandleVaultPurgeLeaseTests(context);
  });
}
