#pragma once
#include <windows.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace endpoint {
template <size_t N> using Bytes = std::array<uint8_t, N>;
using Buffer = std::vector<uint8_t>;
template <typename T> T Symbol(const char* name) {
  const auto function = reinterpret_cast<T>(::GetProcAddress(
      ::GetModuleHandleW(L"cipher_vault_crypto_core.dll"), name));
  if (!function) throw std::runtime_error(std::string("missing product ABI: ") + name);
  return function;
}
inline void Check(int32_t code, const char* operation) {
  if (code != 0) throw std::runtime_error(std::string(operation) + ": " + std::to_string(code));
}
struct JobFailure : std::runtime_error {
  int32_t code;
  JobFailure(int32_t value, const std::string& description) : std::runtime_error(description), code(value) {}
};
#define HEADER(type, abi) uint32_t size = sizeof(type), version = abi; uint64_t reserved = 0
struct Handle { HEADER(Handle, 1); uint64_t handle = 0; };
struct JobStart {
  HEADER(JobStart, 1);
  uint32_t operation = 0; uint8_t role = 0; Bytes<3> padding{};
  uint64_t identity = 0, admission = 0;
  const uint8_t* path = nullptr; size_t path_length = 0;
  const uint8_t* generation = nullptr;
  uint64_t slot = 0, update = 0, epoch = 0;
  const uint8_t* input = nullptr; size_t input_length = 0;
  uint64_t plaintext = 0; Bytes<16> command{};
};
struct JobPoll {
  HEADER(JobPoll, 1);
  uint32_t operation = 0, status = 0, phase = 0; int32_t error = 0;
  uint32_t flags = 0, outcome = 0; uint64_t bytes = 0;
};
struct JobTake {
  HEADER(JobTake, 1); uint64_t handle = 0;
  uint8_t* output = nullptr; size_t capacity = 0; size_t* length = nullptr;
};
struct JobResult {
  HEADER(JobResult, 1); uint32_t operation = 0, flags = 0;
  Bytes<48> receipt{}; Bytes<32> primary{}, secondary{}, digest{}, key_package{};
  uint64_t epoch = 0, message = 0, message_length = 0;
  uint8_t protection = 0, phase = 0; Bytes<6> padding{};
};
struct InvitationCreate {
  HEADER(InvitationCreate, 1); uint64_t identity = 0;
  const uint8_t* reference = nullptr; const uint8_t* package = nullptr; size_t length = 0;
  uint64_t created = 0, expires = 0, capabilities = 0;
  const uint8_t* offer = nullptr; size_t offer_length = 0;
};
struct PairBind {
  HEADER(PairBind, 1); uint64_t identity = 0, invitation = 0, slot = 0;
  uint8_t direction = 0; Bytes<7> padding{};
};
struct PairRecover {
  HEADER(PairRecover, 1); uint64_t identity = 0, slot = 0; Bytes<16> id{};
};
struct PairInspect { HEADER(PairInspect, 1); uint64_t handle = 0, slot = 0; };
struct PairResult {
  HEADER(PairResult, 1); uint64_t handle = 0, generation = 0, serial = 0;
  Bytes<16> invitation{}, admission{};
  Bytes<32> reference{}, package_hash{}, root{}, certificate{}, leaf{};
  uint16_t suite = 0; uint8_t trust = 0, kind = 0; uint32_t flags = 0;
  Bytes<32> digest{}, binding_digest{};
};
struct PairAdmit {
  HEADER(PairAdmit, 1); uint64_t invitation = 0, slot = 0;
  uint8_t trust = 2; Bytes<7> padding{};
  uint64_t generation = 0; Bytes<32> root{}, digest{}; uint64_t confirmation = 0;
};
struct Exchange {
  uint32_t size = sizeof(Exchange), version = 1, operation = 0, reserved = 0;
  uint64_t invitation = 0, key = 0, slot = 0;
  const uint8_t* input = nullptr; size_t length = 0;
  uint8_t* output = nullptr; size_t capacity = 0;
};
struct Exchanged {
  uint32_t size = sizeof(Exchanged), version = 1;
  uint64_t invitation = 0, key = 0; size_t length = 0;
};
struct SetupRequest {
  uint32_t size = sizeof(SetupRequest), version = 1;
  uint64_t identity = 0, slot = 0;
  uint32_t operation = 1, reserved = 0; Bytes<88> record{};
};
struct SetupResult {
  uint32_t size = sizeof(SetupResult), version = 1, found = 0, reserved = 0;
  Bytes<88> record{};
};
#undef HEADER
static_assert(sizeof(JobStart) == 128 && sizeof(JobResult) == 232);
static_assert(sizeof(PairResult) == 304 && sizeof(SetupRequest) == 120);

struct Context {
  HWND owner;
  uint64_t identity, slot;
  uint8_t role;
  std::filesystem::path shared, database;
  Bytes<16> generation{};
  std::function<void()> refresh;
  SetupResult setup;
  std::filesystem::path File(const std::string& name, bool peer = false) const {
    return shared / (std::to_string(peer ? 3 - role : role) + "-" + name);
  }
};
struct Taken { JobResult facts; Buffer bytes; };
enum class JobInterruption { None, AfterPending, BeforePromote, BeforeTake };
Buffer Read(const std::filesystem::path& path);
void Write(const std::filesystem::path& path, const Buffer& bytes);
Taken Job(Context& context, uint32_t operation, uint64_t admission = 0,
    const Buffer& input = {}, uint64_t plaintext = 0, uint8_t command = 0,
    JobInterruption interruption = JobInterruption::None);
void ConfigureInterruption(JobInterruption interruption);
[[noreturn]] void TerminateAtFault();
bool RunFault(Context& context, uint64_t admission, const std::string& stage);
void VerifyPlaintext(Taken& result);
PairResult Recover(Context& context, bool admission, size_t offset);
void SaveSetup(Context& context);
void Publish(Context& context);
PairResult Bind(Context& context, uint64_t invitation, uint8_t direction);
PairResult CreateLocal(Context& context);
void AdmitBound(Context& context);
bool RunOnline(Context& context, const std::string& stage);
void Admit(Context& context);
void Run(Context& context, const std::string& stage);
void Coordinate(HWND owner, const std::filesystem::path& shared);
void CoordinateOnline(HWND owner, const std::filesystem::path& shared,
    const std::filesystem::path& dart, const std::filesystem::path& script,
    const std::filesystem::path& packages);
}  // namespace endpoint
