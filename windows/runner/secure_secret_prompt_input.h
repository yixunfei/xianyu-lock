#ifndef RUNNER_SECURE_SECRET_PROMPT_INPUT_H_
#define RUNNER_SECURE_SECRET_PROMPT_INPUT_H_

#include <windows.h>

enum class PromptInputMode {
  kCredential,
  kNaturalLanguagePayload,
};

constexpr DWORD PromptEditorStyle(PromptInputMode input_mode) noexcept {
  constexpr DWORD kBaseStyle =
      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL;
  return input_mode == PromptInputMode::kCredential
             ? kBaseStyle | ES_PASSWORD
             : kBaseStyle;
}

static_assert((PromptEditorStyle(PromptInputMode::kCredential) &
               ES_PASSWORD) != 0);
static_assert((PromptEditorStyle(PromptInputMode::kNaturalLanguagePayload) &
               ES_PASSWORD) == 0);

void ConfigurePromptInputScope(HWND editor,
                               PromptInputMode input_mode) noexcept;
void RestoreOwnerFocus(HWND owner, HWND focus_target) noexcept;

#endif  // RUNNER_SECURE_SECRET_PROMPT_INPUT_H_
