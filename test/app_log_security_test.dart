import 'package:cipher_vault_toolbox/src/services/app_log_service.dart';
import 'package:cipher_vault_toolbox/src/services/audio_player_source_helper.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'persistent diagnostics are disabled without an explicit debug opt-in',
    () {
      expect(AppLogService.diagnosticLoggingEnabled, isFalse);
    },
  );

  test('audio log redaction removes local and remote identifying metadata', () {
    expect(
      AudioPlayerSourceHelper.redactForLog(
        r'C:\Users\alice\private\voice-password.wav',
      ),
      'local-file',
    );
    expect(
      AudioPlayerSourceHelper.redactForLog(
        'https://alice:secret@example.test/private.wav?token=secret',
      ),
      'https://…',
    );
    expect(
      AudioPlayerSourceHelper.redactForLog(
        'file:///Users/alice/private/voice-password.wav',
      ),
      'local-file',
    );
  });
}
