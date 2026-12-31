import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Windows runner registers the secure clipboard channel', () {
    final cmake = _read('windows/runner/CMakeLists.txt');
    final header = _read('windows/runner/flutter_window.h');
    final window = _read('windows/runner/flutter_window.cpp');
    final channel = _read('windows/runner/secure_clipboard_channel.cpp');

    expect(cmake, contains('secure_clipboard_channel.cpp'));
    expect(cmake, contains('secure_clipboard_lease.cpp'));
    expect(header, contains('SecureClipboardChannel'));
    expect(header, contains('SecureClipboardLease'));
    expect(window, contains('std::make_unique<SecureClipboardChannel>'));
    expect(window, contains('std::make_unique<SecureClipboardLease>'));
    expect(window, contains('secure_clipboard_lease_->HandleWindowMessage'));
    expect(
      channel,
      contains('app.vocabulary.cipher_vault_toolbox/secure_clipboard'),
    );
    for (final method in <String>[
      'getCapabilities',
      'copySensitive',
      'copyOrdinaryOwned',
      'clearOwned',
    ]) {
      expect(channel, contains('"$method"'));
    }
  });

  test('Windows lease binds cleanup to ownership and suppresses history', () {
    final lease = _read('windows/runner/secure_clipboard_lease.cpp');

    expect(lease, contains('CF_UNICODETEXT'));
    expect(lease, contains('CipherVaultToolboxSecureClipboardOwnershipV1'));
    expect(lease, contains('CanIncludeInClipboardHistory'));
    expect(lease, contains('CanUploadToCloudClipboard'));
    expect(lease, contains('ExcludeClipboardContentFromMonitorProcessing'));
    expect(lease, contains('GetClipboardSequenceNumber'));
    expect(lease, contains('ClipboardHasOwnership'));
    expect(lease, contains('SetTimer'));
    expect(lease, contains('KillTimer'));
    expect(lease, contains('kMaximumTextCodeUnits'));
    expect(lease, contains('kMaximumTtlSeconds'));

    final secureSecret = _read('windows/runner/secure_secret_channel.cpp');
    expect(secureSecret, contains('clipboard_lease_.Write'));
    expect(
      secureSecret,
      contains('clipboard_lease_.FinishCredentialWrite(clipboard_outcome)'),
    );
    expect(secureSecret, contains('outcome.status = "clipboardUnconfirmed"'));
    expect(secureSecret, contains('ClearCredentialClipboard'));
    expect(secureSecret, isNot(contains('class SecureClipboardLease')));
  });
}

String _read(String path) => File(path).readAsStringSync();
