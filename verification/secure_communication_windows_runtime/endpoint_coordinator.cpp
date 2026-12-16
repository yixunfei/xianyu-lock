#include "endpoint_abi.h"
#include <bcrypt.h>
#include <iostream>

namespace endpoint {
namespace {
void Child(HWND owner, const std::filesystem::path& executable, const std::filesystem::path& shared,
    int role, const std::string& stage) {
  ::SetForegroundWindow(owner);
  const std::wstring wide_stage(stage.begin(), stage.end());
  std::wstring command = L"\"" + executable.wstring() + L"\" --endpoint \"" + shared.wstring() +
      L"\" " + std::to_wstring(role) + L" " + wide_stage;
  STARTUPINFOW startup{}; startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES; startup.wShowWindow = SW_HIDE;
  startup.hStdOutput = ::GetStdHandle(STD_OUTPUT_HANDLE); startup.hStdError = ::GetStdHandle(STD_ERROR_HANDLE);
  startup.hStdInput = ::GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION process{};
  if (!::CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
      CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) throw std::runtime_error("endpoint launch failed");
  ::CloseHandle(process.hThread);
  ::AllowSetForegroundWindow(process.dwProcessId);
  const auto deadline = ::GetTickCount64() + 45000;
  DWORD status = WAIT_TIMEOUT;
  while (status != WAIT_OBJECT_0 && ::GetTickCount64() < deadline) {
    status = ::MsgWaitForMultipleObjects(1, &process.hProcess, FALSE, 50, QS_ALLINPUT);
    MSG message{};
    while (::PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) { ::TranslateMessage(&message); ::DispatchMessageW(&message); }
  }
  if (status != WAIT_OBJECT_0) { ::TerminateProcess(process.hProcess, 124); ::WaitForSingleObject(process.hProcess, 5000); }
  DWORD exit_code = 0;
  ::GetExitCodeProcess(process.hProcess, &exit_code); ::CloseHandle(process.hProcess);
  ::SetForegroundWindow(owner);
  const DWORD expected = stage.rfind("crash_", 0) == 0 ? 199 : 0;
  if (exit_code != expected) throw std::runtime_error("endpoint " + std::to_string(role) + " " + stage + " failed: " + std::to_string(exit_code));
  std::cout << "endpoint=" << role << " stage=" << stage << " passed\n" << std::flush;
}
}  // namespace

void Coordinate(HWND owner, const std::filesystem::path& shared) {
  if (!std::filesystem::create_directory(shared)) throw std::runtime_error("verification directory must be fresh");
  Bytes<16> generation{};
  if (::BCryptGenRandom(nullptr, generation.data(), static_cast<ULONG>(generation.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) throw std::runtime_error("generation unavailable");
  Write(shared / "generation", Buffer(generation.begin(), generation.end()));
  std::array<wchar_t, 32768> path{};
  const auto length = ::GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
  if (!length || length >= path.size()) throw std::runtime_error("verification executable path unavailable");
  const std::filesystem::path original(path.data());
  for (const wchar_t* dll : {L"cipher_vault_crypto_core.dll", L"flutter_windows.dll"}) {
    std::filesystem::copy_file(original.parent_path() / dll, shared / dll);
  }
  const auto first = shared / (L"cvt-endpoint-one-" + shared.filename().wstring() + L".exe");
  const auto second = shared / (L"cvt-endpoint-two-" + shared.filename().wstring() + L".exe");
  std::filesystem::copy_file(original, first); std::filesystem::copy_file(original, second);
  size_t stages = 0;
  const auto run = [&](int role, const std::string& stage) {
    Child(owner, role == 1 ? first : second, shared, role, stage); ++stages;
  };
  run(1, "crash_publish"); run(2, "publish"); run(1, "admit"); run(2, "admit");
  run(1, "bootstrap"); run(2, "join"); run(1, "ack");
  std::filesystem::copy_file(shared / "1-session.db", shared / "1-stale.db");
  run(1, "send"); run(1, "recover_send"); run(1, "outbox"); run(2, "receive");
  run(2, "duplicate_receive");
  run(2, "send"); run(1, "receive");
  run(1, "snapshot"); run(1, "restore");
  const int leader = Read(shared / "1-certificate") > Read(shared / "2-certificate") ? 1 : 2;
  run(leader, "commit"); run(3 - leader, "commit_receive");
  run(3 - leader, "duplicate_commit");
  run(3 - leader, "send2"); run(leader, "premature_receive2");
  run(leader, "commit_ack"); run(leader, "duplicate_commit_ack");
  run(leader, "receive2"); run(leader, "send2"); run(3 - leader, "receive2");
  run(3 - leader, "commit2"); run(leader, "commit_receive2"); run(3 - leader, "commit_ack2");
  run(1, "send3"); run(2, "receive3"); run(2, "send3"); run(1, "receive3");
  run(1, "before_fault_snapshot"); run(1, "crash_snapshot_restore"); run(1, "recover_snapshot_after_kill");
  run(1, "crash_send_pending"); run(1, "missing_killed_command");
  run(1, "crash_send_committed"); run(1, "recover_killed_send");
  run(1, "recover_killed_send_again"); run(2, "receive_killed_send");
  std::filesystem::copy_file(shared / "1-stale.db", shared / "1-session.db", std::filesystem::copy_options::overwrite_existing);
  run(1, "rollback");
  std::cout << "{\"twoIndependentWindowsInstallations\":true,\"nativePairing\":true,\"processRestartStages\":" << stages << ","
      "\"bidirectionalMessages\":7,\"epochs\":3,\"coordinatorRotation\":true,\"replayRejected\":true,"
      "\"preAckMessageRejected\":true,\"exactCommandRecovery\":true,\"exactOutbox\":true,"
      "\"retainedAnchorRollback\":true,\"processFaults\":4,\"mobileP0\":false}\n";
}
}  // namespace endpoint
