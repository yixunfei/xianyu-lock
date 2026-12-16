#include "endpoint_abi.h"
#include <iostream>

namespace endpoint {
// Keep one real foreground owner across the Dart-driven process restarts.
// Grants only the known test driver's PID; no product admission is substituted.
void CoordinateOnline(HWND owner, const std::filesystem::path& shared,
    const std::filesystem::path& dart, const std::filesystem::path& script,
    const std::filesystem::path& packages) {
  std::wstring command = L"\"" + dart.wstring() + L"\" \"--packages=" + packages.wstring() +
      L"\" \"" + script.wstring() + L"\" \"" + shared.wstring() + L"\"";
  STARTUPINFOW startup{}; startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES; startup.wShowWindow = SW_HIDE;
  startup.hStdOutput = ::GetStdHandle(STD_OUTPUT_HANDLE); startup.hStdError = ::GetStdHandle(STD_ERROR_HANDLE);
  startup.hStdInput = ::GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION process{};
  if (!::CreateProcessW(dart.c_str(), command.data(), nullptr, nullptr, TRUE,
      CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
    throw std::runtime_error("Dart online driver launch failed");
  }
  ::CloseHandle(process.hThread);
  const auto request = shared / "foreground-request";
  const auto response = shared / "foreground-response";
  Buffer previous;
  const auto deadline = ::GetTickCount64() + 850000;
  DWORD status = WAIT_TIMEOUT;
  try {
    while (status != WAIT_OBJECT_0 && ::GetTickCount64() < deadline) {
      status = ::MsgWaitForMultipleObjects(1, &process.hProcess, FALSE, 20, QS_ALLINPUT);
      MSG message{};
      while (::PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) { ::TranslateMessage(&message); ::DispatchMessageW(&message); }
      if (!std::filesystem::exists(request)) continue;
      const auto nonce = Read(request);
      if (nonce == previous) continue;
      if (nonce.size() != 8) throw std::runtime_error("invalid foreground request");
      ::SetForegroundWindow(owner);
      if (::GetForegroundWindow() != owner || !::AllowSetForegroundWindow(process.dwProcessId)) {
        std::cerr << "online foreground handoff: owner=" << (::GetForegroundWindow() == owner) << '\n';
        throw std::runtime_error("online foreground handoff refused");
      }
      Write(response, nonce);
      previous = nonce;
    }
    if (status != WAIT_OBJECT_0) throw std::runtime_error("online Dart driver exceeded budget");
    DWORD code = 0;
    if (!::GetExitCodeProcess(process.hProcess, &code) || code != 0) {
      throw std::runtime_error("online Dart driver failed");
    }
    ::CloseHandle(process.hProcess);
  } catch (...) {
    ::TerminateProcess(process.hProcess, 124);
    ::WaitForSingleObject(process.hProcess, 5000);
    ::CloseHandle(process.hProcess);
    throw;
  }
}
}  // namespace endpoint
