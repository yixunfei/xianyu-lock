#include "secure_secret_prompt_input.h"

#include <inputscope.h>

namespace {

using SetInputScopeFunction = HRESULT(WINAPI*)(HWND, InputScope);

SetInputScopeFunction ResolveSetInputScope() noexcept {
  static const SetInputScopeFunction function = [] {
    const HMODULE module = ::LoadLibraryExW(
        L"msctf.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    return module == nullptr
               ? nullptr
               : reinterpret_cast<SetInputScopeFunction>(
                     ::GetProcAddress(module, "SetInputScope"));
  }();
  return function;
}

}  // namespace

void ConfigurePromptInputScope(HWND editor,
                               PromptInputMode input_mode) noexcept {
  const SetInputScopeFunction set_input_scope = ResolveSetInputScope();
  if (set_input_scope != nullptr) {
    set_input_scope(editor,
                    input_mode == PromptInputMode::kNaturalLanguagePayload
                        ? IS_DEFAULT
                        : IS_PASSWORD);
  }
}

void RestoreOwnerFocus(HWND owner, HWND focus_target) noexcept {
  if (owner == nullptr || !::IsWindow(owner)) {
    return;
  }
  ::EnableWindow(owner, TRUE);
  ::SetForegroundWindow(owner);
  if (focus_target != nullptr && ::IsWindow(focus_target)) {
    ::SetFocus(focus_target);
  }
}
