import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'Windows payload prompt uses a non-password natural-language editor',
    () {
      final channelSource = File('windows/runner/secure_secret_channel.cpp')
          .readAsStringSync();
      final inputSource = [
        File('windows/runner/secure_secret_prompt_input.h').readAsStringSync(),
        File('windows/runner/secure_secret_prompt_input.cpp')
            .readAsStringSync(),
      ].join('\n');

      expect(
        channelSource,
        contains('PromptInputMode::kNaturalLanguagePayload'),
      );
      expect(channelSource, contains('PromptEditorStyle(input_mode_)'));
      expect(
        inputSource,
        contains('PromptEditorStyle(PromptInputMode::kNaturalLanguagePayload)'),
      );
      expect(inputSource, contains('ES_PASSWORD) == 0'));
      expect(inputSource, contains('? IS_DEFAULT'));
      expect(inputSource, contains(': IS_PASSWORD'));
      expect(inputSource, contains('LOAD_LIBRARY_SEARCH_SYSTEM32'));
      expect(inputSource, contains('GetProcAddress(module, "SetInputScope")'));
      expect(channelSource, contains('message == WM_IME_COMPOSITION'));
      expect(channelSource, contains('GCS_RESULTSTR'));
      expect(
        channelSource,
        contains('message == WM_COPY || message == WM_IME_CHAR ||'),
      );
      expect(channelSource, contains('::SecureZeroMemory(units.data()'));
    },
  );

  test('Windows ordinary credential prompt retains password semantics', () {
    final source = File('windows/runner/secure_secret_channel.cpp')
        .readAsStringSync();
    final inputSource = File('windows/runner/secure_secret_prompt_input.h')
        .readAsStringSync();
    final cmake = File('windows/runner/CMakeLists.txt').readAsStringSync();

    expect(source, contains('PromptInputMode::kCredential'));
    expect(inputSource, contains('kBaseStyle | ES_PASSWORD'));
    expect(source, contains('allow_system_ime ?'));
    expect(source, contains('input_mode,'));
    expect(cmake, contains('"secure_secret_native_core.cpp"'));
    expect(cmake, contains('"secure_secret_prompt_input.cpp"'));
    expect(cmake, isNot(contains('"msctf.lib"')));
  });
}
