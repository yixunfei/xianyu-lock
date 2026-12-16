#include "endpoint_abi.h"
#include <cstdlib>
#include "secure_secret_native_core.h"

extern "C" int32_t cvt_windows_rollback_anchor_configure_process_fault(
    uint32_t action, uint32_t write_ordinal);

namespace endpoint {
[[noreturn]] void TerminateAtFault() {
  ::TerminateProcess(::GetCurrentProcess(), 199);
  std::abort();
}

void ConfigureInterruption(JobInterruption interruption) {
  // The identity workflow intent is published before the SQLCipher pending
  // checkpoint and promotion. Recovery assertions verify these boundaries.
  if (interruption == JobInterruption::AfterPending) {
    Check(cvt_windows_rollback_anchor_configure_process_fault(2, 2), "pending fault");
  } else if (interruption == JobInterruption::BeforePromote) {
    Check(cvt_windows_rollback_anchor_configure_process_fault(1, 3), "promote fault");
  }
}

namespace {
void CrashSend(Context& context, uint64_t admission, JobInterruption fault) {
  uint64_t source = 0; uint8_t protection = 0;
  const std::wstring text = L"Native end-to-end verification";
  Check(CoreApi().create_credential(reinterpret_cast<const uint16_t*>(text.data()),
      text.size(), 1024, &source, &protection), "fault test input");
  try { Job(context, 5, admission, {}, source, 90, fault); }
  catch (...) { CoreApi().destroy_secret(source); throw; }
  CoreApi().destroy_secret(source);
  throw std::runtime_error("send did not stop at the configured fault");
}

void VerifyMissingCommand(Context& context, uint64_t admission) {
  const auto snapshot = Job(context, 10, admission);
  if (Buffer(snapshot.facts.receipt.begin(), snapshot.facts.receipt.end()) !=
      Read(context.File("before_fault_receipt"))) {
    throw std::runtime_error("uncommitted send changed the receipt");
  }
  try { Job(context, 13, admission, {0, 0, 0, 5}, 0, 90); }
  catch (const JobFailure& error) {
    if (error.code == 14) return;
    throw;
  }
  throw std::runtime_error("uncommitted command unexpectedly recovered");
}

void RecoverKilledSend(Context& context, uint64_t admission, bool again) {
  auto result = Job(context, 13, admission, {0, 0, 0, 5}, 0, 90);
  if (result.bytes.empty()) throw std::runtime_error("committed send recovery is empty");
  if (again) {
    if (result.bytes != Read(context.File("recovered_killed_send"))) {
      throw std::runtime_error("repeated command recovery changed the ciphertext");
    }
  } else {
    Write(context.File("recovered_killed_send"), result.bytes);
  }
}
}  // namespace

bool RunFault(Context& context, uint64_t admission, const std::string& stage) {
  if (stage == "before_fault_snapshot") {
    const auto snapshot = Job(context, 10, admission);
    Write(context.File("before_fault_snapshot"), snapshot.bytes);
    Write(context.File("before_fault_receipt"),
        Buffer(snapshot.facts.receipt.begin(), snapshot.facts.receipt.end()));
  } else if (stage == "crash_send_pending") {
    CrashSend(context, admission, JobInterruption::AfterPending);
  } else if (stage == "missing_killed_command") {
    VerifyMissingCommand(context, admission);
  } else if (stage == "crash_send_committed") {
    CrashSend(context, admission, JobInterruption::BeforePromote);
  } else if (stage == "recover_killed_send" || stage == "recover_killed_send_again") {
    RecoverKilledSend(context, admission, stage == "recover_killed_send_again");
  } else if (stage == "receive_killed_send") {
    auto result = Job(context, 6, admission, Read(context.File("recovered_killed_send", true)), 0, 91);
    VerifyPlaintext(result);
  } else if (stage == "crash_snapshot_restore") {
    Job(context, 11, admission, Read(context.File("before_fault_snapshot")), 0, 0,
        JobInterruption::BeforeTake);
    throw std::runtime_error("snapshot did not stop before result consumption");
  } else if (stage == "recover_snapshot_after_kill") {
    const auto snapshot = Job(context, 10, admission);
    if (Buffer(snapshot.facts.receipt.begin(), snapshot.facts.receipt.end()) !=
        Read(context.File("before_fault_receipt"))) {
      throw std::runtime_error("snapshot recovery changed the receipt");
    }
  } else {
    return false;
  }
  return true;
}
}  // namespace endpoint
