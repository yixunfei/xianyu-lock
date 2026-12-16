#include "endpoint_abi.h"
#include <fstream>
#include "secure_secret_native_core.h"

namespace endpoint {
Buffer Read(const std::filesystem::path& path) {
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  if (!file) throw std::runtime_error("missing verification artifact: " + path.string());
  const auto length = file.tellg();
  if (length <= 0 || length > 1024 * 1024) throw std::runtime_error("invalid artifact length");
  Buffer bytes(static_cast<size_t>(length));
  file.seekg(0);
  if (!file.read(reinterpret_cast<char*>(bytes.data()), bytes.size())) throw std::runtime_error("artifact read failed");
  return bytes;
}

void Write(const std::filesystem::path& path, const Buffer& bytes) {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()).flush()) {
    throw std::runtime_error("artifact write failed");
  }
}

Taken Job(Context& context, uint32_t operation, uint64_t admission,
    const Buffer& input, uint64_t plaintext, uint8_t command, JobInterruption interruption) {
  context.refresh();
  ConfigureInterruption(interruption);
  const auto path = context.database.u8string();
  JobStart request;
  request.operation = operation; request.role = operation == 1 ? 2 : context.role;
  request.identity = context.identity; request.admission = admission;
  request.path = reinterpret_cast<const uint8_t*>(path.data()); request.path_length = path.size();
  request.generation = context.generation.data(); request.slot = context.slot;
  request.input = input.empty() ? nullptr : input.data(); request.input_length = input.size();
  request.plaintext = plaintext;
  if (operation == 1 || operation == 2) request.epoch = 1;
  if (operation == 3 || operation == 7 || operation == 8) request.update = context.slot;
  if ((operation >= 2 && operation <= 9) || operation == 13) {
    request.command[0] = command ? command : static_cast<uint8_t>(operation);
    request.command[1] = context.role;
  }
  Handle handle; handle.version = 1;
  Check(Symbol<int32_t (*)(const JobStart*, Handle*)>("cvt_secure_communication_durable_job_start")(&request, &handle), "job start");
  const auto destroy = [&] { Symbol<int32_t (*)(const Handle*)>("cvt_secure_communication_durable_job_destroy")(&handle); };
  try {
    const auto deadline = ::GetTickCount64() + 20000;
    JobPoll poll;
    do {
      Check(Symbol<int32_t (*)(const Handle*, JobPoll*)>("cvt_secure_communication_durable_job_poll")(&handle, &poll), "job poll");
      if (poll.status >= 4) break;
      MSG message{};
      while (::PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) { ::TranslateMessage(&message); ::DispatchMessageW(&message); }
      ::Sleep(10);
    } while (::GetTickCount64() < deadline);
    if (poll.status != 4) throw JobFailure(poll.error, "job terminal failure: op=" + std::to_string(operation) +
        " status=" + std::to_string(poll.status) + " code=" + std::to_string(poll.error) + " commit=" + std::to_string(poll.outcome));
    if (interruption == JobInterruption::BeforeTake) TerminateAtFault();
    if (poll.bytes > 524416) throw std::runtime_error("oversized job result");
    Taken result;
    result.bytes.resize(static_cast<size_t>(poll.bytes));
    size_t length = 0;
    JobTake take; take.handle = handle.handle; take.output = result.bytes.empty() ? nullptr : result.bytes.data();
    take.capacity = result.bytes.size(); take.length = &length;
    Check(Symbol<int32_t (*)(const JobTake*, JobResult*)>("cvt_secure_communication_durable_job_take_result")(&take, &result.facts), "job take");
    if (length != result.bytes.size()) throw std::runtime_error("job output length mismatch");
    destroy();
    return result;
  } catch (...) { destroy(); throw; }
}

PairResult Recover(Context& context, bool admission, size_t offset) {
  PairRecover request; request.identity = context.identity; request.slot = context.slot;
  std::copy_n(context.setup.record.begin() + offset, 16, request.id.begin());
  PairResult result;
  Check(Symbol<int32_t (*)(const PairRecover*, PairResult*)>(admission ?
      "cvt_secure_communication_durable_pairing_admission_recover" :
      "cvt_secure_communication_durable_pairing_invitation_recover")(&request, &result), "pair recover");
  return result;
}

void SaveSetup(Context& context) {
  SetupRequest request; request.identity = context.identity; request.slot = context.slot;
  request.operation = 2; request.record = context.setup.record;
  for (size_t i = 16; i-- > 8;) { if (++request.record[i] != 0) break; }
  Check(Symbol<int32_t (*)(const SetupRequest*, SetupResult*)>("cvt_secure_communication_pairing_setup")(&request, &context.setup), "pairing setup save");
}

void VerifyPlaintext(Taken& result) {
  if (!result.facts.message || result.facts.protection != 1) throw std::runtime_error("protected inbound result missing");
  std::array<uint16_t, 128> text{};
  const std::wstring expected = L"Native end-to-end verification";
  size_t length = 0;
  auto& core = CoreApi();
  const bool valid = core.credential_utf16_length(result.facts.message, &length) == 0 && length == expected.size() &&
      core.credential_write_utf16(result.facts.message, text.data(), length) == 0 &&
      std::equal(expected.begin(), expected.end(), text.begin());
  ::SecureZeroMemory(text.data(), sizeof(text));
  core.destroy_secret(result.facts.message);
  result.facts.message = 0;
  if (!valid) throw std::runtime_error("native plaintext differs");
}

bool VerifyRejection(Context& context, uint64_t admission, const std::string& stage) {
  uint32_t operation = 0;
  int32_t expected = 19;
  std::string input;
  if (stage == "duplicate_receive") { operation = 6; input = "send"; }
  else if (stage == "duplicate_receive_killed_send") { operation = 6; input = "recovered_killed_send"; }
  else if (stage == "duplicate_commit") { operation = 8; input = "commit"; }
  else if (stage == "duplicate_commit_ack") { operation = 9; input = "commit_receive"; }
  else if (stage == "premature_receive2") { operation = 6; input = "send2"; expected = 13; }
  else return false;
  const auto before = Job(context, 10, admission);
  try {
    auto result = Job(context, operation, admission, Read(context.File(input, true)), 0,
        static_cast<uint8_t>(60 + operation + (expected == 13 ? 10 : 0)));
    if (result.facts.message) CoreApi().destroy_secret(result.facts.message);
    throw std::runtime_error("replayed or premature input was accepted");
  } catch (const JobFailure& error) {
    if (error.code != expected) throw;
  }
  const auto after = Job(context, 10, admission);
  if (before.facts.receipt != after.facts.receipt || before.facts.epoch != after.facts.epoch) {
    throw std::runtime_error("rejected input changed committed state");
  }
  return true;
}

void Run(Context& context, const std::string& stage) {
  SetupRequest read; read.identity = context.identity; read.slot = context.slot;
  Check(Symbol<int32_t (*)(const SetupRequest*, SetupResult*)>("cvt_secure_communication_pairing_setup")(&read, &context.setup), "read setup");
  if (RunOnline(context, stage)) return;
  if (stage == "publish" || stage == "crash_publish") {
    Publish(context);
    if (stage == "crash_publish") TerminateAtFault();
    return;
  }
  if (!context.setup.found) throw std::runtime_error("setup did not survive process restart");
  if (stage == "admit") { Admit(context); return; }
  const auto admission = Recover(context, true, 72);
  if (RunFault(context, admission.handle, stage)) return;
  if (VerifyRejection(context, admission.handle, stage)) return;
  uint32_t operation = 0;
  Buffer input;
  uint8_t command = 0;
  if (stage == "bootstrap") operation = 2;
  else if (stage == "join") { operation = 3; input = Read(context.File("bootstrap", true)); }
  else if (stage == "ack") { operation = 4; input = Read(context.File("join", true)); }
  else if (stage == "send" || stage == "send2" || stage == "send3") {
    operation = 5; command = stage == "send" ? 20 : stage == "send2" ? 21 : 22;
  } else if (stage == "receive" || stage == "receive2" || stage == "receive3") {
    operation = 6; command = stage == "receive" ? 30 : stage == "receive2" ? 31 : 32;
    input = Read(context.File(stage == "receive" ? "send" : stage == "receive2" ? "send2" : "send3", true));
  } else if (stage == "commit") operation = 7;
  else if (stage == "commit_receive") { operation = 8; input = Read(context.File("commit", true)); }
  else if (stage == "commit_ack") { operation = 9; input = Read(context.File("commit_receive", true)); }
  else if (stage == "commit2") { operation = 7; command = 47; }
  else if (stage == "commit_receive2") { operation = 8; command = 48; input = Read(context.File("commit2", true)); }
  else if (stage == "commit_ack2") { operation = 9; command = 49; input = Read(context.File("commit_receive2", true)); }
  else if (stage == "snapshot" || stage == "rollback") operation = 10;
  else if (stage == "restore") { operation = 11; input = Read(context.File("snapshot")); }
  else if (stage == "recover_send") { operation = 13; input = {0, 0, 0, 5}; command = 20; }
  else if (stage == "outbox") { operation = 12; input = Buffer(8, 0); input.back() = 1; }
  else throw std::runtime_error("unknown endpoint stage");
  uint64_t source = 0; uint8_t protection = 0;
  if (operation == 5) {
    const std::wstring text = L"Native end-to-end verification";
    Check(CoreApi().create_credential(reinterpret_cast<const uint16_t*>(text.data()), text.size(), 1024, &source, &protection), "native input");
  }
  Taken result;
  const auto stale = stage == "rollback" ? Read(context.database) : Buffer{};
  try { result = Job(context, operation, admission.handle, input, source, command); }
  catch (const JobFailure& error) {
    if (source) CoreApi().destroy_secret(source);
    if (stage == "rollback" && (error.code == 15 || error.code == 17)) {
      if (Read(context.database) != stale) throw std::runtime_error("rollback rejection mutated the stale database");
      return;
    }
    throw;
  }
  catch (...) { if (source) CoreApi().destroy_secret(source); throw; }
  if (source) CoreApi().destroy_secret(source);
  if (stage == "rollback") throw std::runtime_error("stale database was accepted");
  if (operation == 6) VerifyPlaintext(result);
  if (stage == "recover_send" && result.bytes != Read(context.File("send"))) throw std::runtime_error("recovered ciphertext changed");
  if (stage == "outbox" && result.bytes != Read(context.File("send"))) throw std::runtime_error("outbox ciphertext changed");
  if (!result.bytes.empty()) Write(context.File(stage), result.bytes);
  if (stage == "receive2" || stage == "receive3") {
    const auto snapshot = Job(context, 10, admission.handle);
    if (snapshot.facts.epoch != (stage == "receive2" ? 2 : 3)) throw std::runtime_error("epoch did not advance: " + std::to_string(snapshot.facts.epoch));
  }
}
}  // namespace endpoint
