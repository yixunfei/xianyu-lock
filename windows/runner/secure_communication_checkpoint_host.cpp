#include "secure_communication_checkpoint_host.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <type_traits>

#include "windows_code_integrity.h"

namespace {

constexpr uint32_t kCheckpointHostAbiVersion = 1;
constexpr int32_t kNativeOk = 0;
constexpr int32_t kNativeInvalidHandle = 9;
constexpr uint32_t kReadStatusFound = 0;
constexpr uint32_t kReadStatusInvalid = std::numeric_limits<uint32_t>::max();
constexpr uint32_t kWriteStatusWritten = 0;
constexpr uint32_t kWriteStatusInvalid = std::numeric_limits<uint32_t>::max();

struct AbiHeader {
  uint32_t struct_size = 0;
  uint32_t abi_version = 0;
  uint64_t reserved = 0;
};

struct HostRegistrationV1 {
  AbiHeader header;
  uintptr_t context = 0;
  CheckpointReadCallback read = nullptr;
  CheckpointCompareAndWriteCallback compare_and_write = nullptr;
};

struct HostRegistrationResultV1 {
  AbiHeader header;
  uint64_t capability_handle = 0;
};

struct WriteOperationCreateRequestV1 {
  AbiHeader header;
  uint64_t capability_handle = 0;
  const uint8_t* storage_key = nullptr;
  size_t storage_key_len = 0;
  uint8_t expected_present = 0;
  uint8_t reserved_bytes[7]{};
  const uint8_t* expected = nullptr;
  size_t expected_len = 0;
  const uint8_t* replacement = nullptr;
  size_t replacement_len = 0;
};

struct OperationCreateResultV1 {
  AbiHeader header;
  uint64_t operation_handle = 0;
};

struct OperationRequestV1 {
  AbiHeader header;
  uint64_t operation_handle = 0;
};

struct WriteOperationExecuteResultV1 {
  AbiHeader header;
  uint32_t write_status = kWriteStatusInvalid;
  uint32_t reserved_u32 = 0;
};

struct ReadOperationCreateRequestV1 {
  AbiHeader header;
  uint64_t capability_handle = 0;
  const uint8_t* storage_key = nullptr;
  size_t storage_key_len = 0;
};

struct ReadOperationExecuteRequestV1 {
  AbiHeader header;
  uint64_t operation_handle = 0;
  uint8_t* output = nullptr;
  size_t output_capacity = 0;
};

struct ReadOperationExecuteResultV1 {
  AbiHeader header;
  uint32_t read_status = kReadStatusInvalid;
  uint32_t reserved_u32 = 0;
  size_t output_len = 0;
};

static_assert(sizeof(void*) == 8,
              "Checkpoint-host ABI v1 requires a 64-bit Windows runner.");
static_assert(std::is_standard_layout_v<HostRegistrationV1>);
static_assert(std::is_standard_layout_v<HostRegistrationResultV1>);
static_assert(std::is_standard_layout_v<WriteOperationCreateRequestV1>);
static_assert(std::is_standard_layout_v<OperationCreateResultV1>);
static_assert(std::is_standard_layout_v<OperationRequestV1>);
static_assert(std::is_standard_layout_v<WriteOperationExecuteResultV1>);
static_assert(std::is_standard_layout_v<ReadOperationCreateRequestV1>);
static_assert(std::is_standard_layout_v<ReadOperationExecuteRequestV1>);
static_assert(std::is_standard_layout_v<ReadOperationExecuteResultV1>);
static_assert(sizeof(HostRegistrationV1) == 40);
static_assert(offsetof(HostRegistrationV1, context) == 16);
static_assert(offsetof(HostRegistrationV1, read) == 24);
static_assert(offsetof(HostRegistrationV1, compare_and_write) == 32);
static_assert(sizeof(HostRegistrationResultV1) == 24);
static_assert(offsetof(HostRegistrationResultV1, capability_handle) == 16);
static_assert(sizeof(WriteOperationCreateRequestV1) == 80);
static_assert(offsetof(WriteOperationCreateRequestV1, capability_handle) == 16);
static_assert(offsetof(WriteOperationCreateRequestV1, storage_key) == 24);
static_assert(offsetof(WriteOperationCreateRequestV1, storage_key_len) == 32);
static_assert(offsetof(WriteOperationCreateRequestV1, expected_present) == 40);
static_assert(offsetof(WriteOperationCreateRequestV1, reserved_bytes) == 41);
static_assert(offsetof(WriteOperationCreateRequestV1, expected) == 48);
static_assert(offsetof(WriteOperationCreateRequestV1, expected_len) == 56);
static_assert(offsetof(WriteOperationCreateRequestV1, replacement) == 64);
static_assert(offsetof(WriteOperationCreateRequestV1, replacement_len) == 72);
static_assert(sizeof(OperationCreateResultV1) == 24);
static_assert(offsetof(OperationCreateResultV1, operation_handle) == 16);
static_assert(sizeof(OperationRequestV1) == 24);
static_assert(offsetof(OperationRequestV1, operation_handle) == 16);
static_assert(sizeof(WriteOperationExecuteResultV1) == 24);
static_assert(offsetof(WriteOperationExecuteResultV1, write_status) == 16);
static_assert(offsetof(WriteOperationExecuteResultV1, reserved_u32) == 20);
static_assert(sizeof(ReadOperationCreateRequestV1) == 40);
static_assert(offsetof(ReadOperationCreateRequestV1, storage_key) == 24);
static_assert(sizeof(ReadOperationExecuteRequestV1) == 40);
static_assert(offsetof(ReadOperationExecuteRequestV1, output) == 24);
static_assert(sizeof(ReadOperationExecuteResultV1) == 32);
static_assert(offsetof(ReadOperationExecuteResultV1, output_len) == 24);

using HostAbiVersion = uint32_t (*)();
using RegisterHost = int32_t (*)(const HostRegistrationV1*,
                                 HostRegistrationResultV1*);
using CreateWriteOperation = int32_t (*)(const WriteOperationCreateRequestV1*,
                                         OperationCreateResultV1*);
using ExecuteWriteOperation = int32_t (*)(const OperationRequestV1*,
                                          WriteOperationExecuteResultV1*);
using CreateReadOperation = int32_t (*)(const ReadOperationCreateRequestV1*,
                                        OperationCreateResultV1*);
using ExecuteReadOperation = int32_t (*)(const ReadOperationExecuteRequestV1*,
                                         ReadOperationExecuteResultV1*);
using DestroyOperation = int32_t (*)(const OperationRequestV1*);

struct NativeFunctions {
  HostAbiVersion abi_version = nullptr;
  RegisterHost register_host = nullptr;
  CreateWriteOperation create_write_operation = nullptr;
  ExecuteWriteOperation execute_write_operation = nullptr;
  CreateReadOperation create_read_operation = nullptr;
  ExecuteReadOperation execute_read_operation = nullptr;
  DestroyOperation destroy_operation = nullptr;
};

NativeFunctions g_functions;

AbiHeader Header(size_t size) {
  return AbiHeader{static_cast<uint32_t>(size), kCheckpointHostAbiVersion, 0};
}

template <typename Function>
Function Resolve(HMODULE module, const char* symbol) {
  return reinterpret_cast<Function>(::GetProcAddress(module, symbol));
}

void WriteBigEndian64(uint8_t* output, uint64_t value) {
  for (size_t index = 0; index < sizeof(value); ++index) {
    output[index] = static_cast<uint8_t>(value >> ((7 - index) * 8));
  }
}

void WriteReceipt(uint8_t* output, uint64_t generation,
                  const std::array<uint8_t, 32>& digest) {
  constexpr uint8_t kReceiptMagic[8] = {'C', 'V', 'T', 'D',
                                        'P', 'A', '0', '1'};
  std::copy(std::begin(kReceiptMagic), std::end(kReceiptMagic), output);
  WriteBigEndian64(output + 8, generation);
  std::copy(digest.begin(), digest.end(), output + 16);
}

std::array<uint8_t, 32> DeriveProbeDigest(
    const std::array<uint8_t, 32>& storage_key, uint8_t mask) {
  std::array<uint8_t, 32> digest{};
  uint8_t aggregate = 0;
  for (size_t index = 0; index < digest.size(); ++index) {
    digest[index] = static_cast<uint8_t>(storage_key[index] ^ mask ^ index);
    aggregate = static_cast<uint8_t>(aggregate | digest[index]);
  }
  if (aggregate == 0) {
    digest.back() = 1;
  }
  return digest;
}

std::array<uint8_t, SecureCommunicationCheckpointHost::kJournalBytes>
BuildJournal(const std::array<uint8_t, 32>& committed_digest,
             uint64_t committed_generation,
             const std::array<uint8_t, 32>* pending_digest = nullptr) {
  std::array<uint8_t, SecureCommunicationCheckpointHost::kJournalBytes>
      journal{};
  constexpr uint8_t kJournalMagic[8] = {'C', 'V', 'T', 'C',
                                        'P', 'J', '0', '1'};
  std::copy(std::begin(kJournalMagic), std::end(kJournalMagic),
            journal.begin());
  journal[8] = pending_digest == nullptr ? 0 : 1;
  WriteReceipt(journal.data() + 16, committed_generation, committed_digest);
  if (pending_digest != nullptr) {
    WriteReceipt(journal.data() + 64, committed_generation + 1,
                 *pending_digest);
  }
  return journal;
}

void WipeJournal(
    std::array<uint8_t, SecureCommunicationCheckpointHost::kJournalBytes>*
        journal) {
  ::SecureZeroMemory(journal->data(), journal->size());
}

}  // namespace

SecureCommunicationCheckpointHost&
SecureCommunicationCheckpointHost::Instance() {
  static SecureCommunicationCheckpointHost instance;
  return instance;
}

SecureCommunicationCheckpointHost::~SecureCommunicationCheckpointHost() {
  if (module_ != nullptr) {
    ::FreeLibrary(module_);
    module_ = nullptr;
  }
}

bool SecureCommunicationCheckpointHost::Initialize(
    uintptr_t context, CheckpointReadCallback read,
    CheckpointCompareAndWriteCallback compare_and_write) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (read == nullptr || compare_and_write == nullptr) {
    last_error_ = ERROR_INVALID_PARAMETER;
    return false;
  }
  if (capability_handle_ != 0) {
    const bool matches = context_ == context && read_ == read &&
                         compare_and_write_ == compare_and_write;
    if (!matches) {
      last_error_ = ERROR_ALREADY_EXISTS;
    }
    return matches;
  }
  if (!Load() || !Register(context, read, compare_and_write)) {
    return false;
  }
  context_ = context;
  read_ = read;
  compare_and_write_ = compare_and_write;
  last_error_ = ERROR_SUCCESS;
  return true;
}

bool SecureCommunicationCheckpointHost::IsRegistered() {
  std::lock_guard<std::mutex> lock(mutex_);
  return module_ != nullptr && capability_handle_ != 0 && context_ != 0 &&
         read_ != nullptr && compare_and_write_ != nullptr &&
         last_error_ == ERROR_SUCCESS;
}

bool SecureCommunicationCheckpointHost::ProbeRuntime() {
  std::lock_guard<std::mutex> lock(mutex_);
  using Probe = int32_t (*)(uint64_t);
  const auto probe = module_ == nullptr ? nullptr : Resolve<Probe>(
      module_, "cvt_secure_communication_checkpoint_host_probe_exact");
  const bool verified = probe != nullptr && capability_handle_ != 0 &&
                        probe(capability_handle_) == kNativeOk;
  last_error_ = verified ? ERROR_SUCCESS : ERROR_INVALID_DATA;
  return verified;
}

bool SecureCommunicationCheckpointHost::Load() {
  if (module_ != nullptr) {
    return true;
  }
  module_ = LoadTrustedApplicationCore();
  if (module_ == nullptr) {
    last_error_ = ::GetLastError();
    return false;
  }
  g_functions.abi_version = Resolve<HostAbiVersion>(
      module_, "cvt_secure_communication_checkpoint_host_abi_version");
  g_functions.register_host = Resolve<RegisterHost>(
      module_, "cvt_secure_communication_checkpoint_host_register");
  g_functions.create_write_operation = Resolve<CreateWriteOperation>(
      module_, "cvt_secure_communication_checkpoint_operation_create");
  g_functions.execute_write_operation = Resolve<ExecuteWriteOperation>(
      module_, "cvt_secure_communication_checkpoint_operation_execute");
  g_functions.create_read_operation = Resolve<CreateReadOperation>(
      module_, "cvt_secure_communication_checkpoint_read_operation_create");
  g_functions.execute_read_operation = Resolve<ExecuteReadOperation>(
      module_, "cvt_secure_communication_checkpoint_read_operation_execute");
  g_functions.destroy_operation = Resolve<DestroyOperation>(
      module_, "cvt_secure_communication_checkpoint_operation_destroy");
  if (g_functions.abi_version == nullptr ||
      g_functions.register_host == nullptr ||
      g_functions.create_write_operation == nullptr ||
      g_functions.execute_write_operation == nullptr ||
      g_functions.create_read_operation == nullptr ||
      g_functions.execute_read_operation == nullptr ||
      g_functions.destroy_operation == nullptr ||
      g_functions.abi_version() != kCheckpointHostAbiVersion) {
    ::FreeLibrary(module_);
    module_ = nullptr;
    g_functions = NativeFunctions{};
    last_error_ = ERROR_PROC_NOT_FOUND;
    return false;
  }
  return true;
}

bool SecureCommunicationCheckpointHost::Register(
    uintptr_t context, CheckpointReadCallback read,
    CheckpointCompareAndWriteCallback compare_and_write) {
  HostRegistrationV1 request{};
  request.header = Header(sizeof(request));
  request.context = context;
  request.read = read;
  request.compare_and_write = compare_and_write;
  HostRegistrationResultV1 result{};
  result.header = Header(sizeof(result));
  const int32_t status = g_functions.register_host(&request, &result);
  if (status != kNativeOk || result.capability_handle == 0) {
    last_error_ = ERROR_INVALID_FUNCTION;
    return false;
  }
  capability_handle_ = result.capability_handle;
  return true;
}

bool SecureCommunicationCheckpointHost::ProbeExactJournalChain(
    const std::array<uint8_t, kStorageKeyBytes>& storage_key) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (capability_handle_ == 0 || module_ == nullptr) {
    last_error_ = ERROR_INVALID_HANDLE;
    return false;
  }
  const auto committed = DeriveProbeDigest(storage_key, 0x21);
  const auto pending = DeriveProbeDigest(storage_key, 0x42);
  auto initial = BuildJournal(committed, 0);
  auto staged = BuildJournal(committed, 0, &pending);
  auto promoted = BuildJournal(pending, 1);
  std::array<uint8_t, kJournalBytes> observed{};
  const bool verified = RejectForgedCapability(storage_key, initial) &&
                        ExecuteExactCas(storage_key, nullptr, initial) &&
                        ExecuteExactCas(storage_key, &initial, staged) &&
                        ExecuteExactCas(storage_key, &staged, promoted) &&
                        ReadExact(storage_key, &observed) &&
                        observed == promoted;
  WipeJournal(&initial);
  WipeJournal(&staged);
  WipeJournal(&promoted);
  WipeJournal(&observed);
  last_error_ = verified ? ERROR_SUCCESS : ERROR_INVALID_DATA;
  return verified;
}

bool SecureCommunicationCheckpointHost::ReadExact(
    const std::array<uint8_t, kStorageKeyBytes>& storage_key,
    std::array<uint8_t, kJournalBytes>* output) {
  ReadOperationCreateRequestV1 create{};
  create.header = Header(sizeof(create));
  create.capability_handle = capability_handle_;
  create.storage_key = storage_key.data();
  create.storage_key_len = storage_key.size();
  OperationCreateResultV1 created{};
  created.header = Header(sizeof(created));
  if (g_functions.create_read_operation(&create, &created) != kNativeOk ||
      created.operation_handle == 0) {
    return false;
  }
  ReadOperationExecuteRequestV1 execute{};
  execute.header = Header(sizeof(execute));
  execute.operation_handle = created.operation_handle;
  execute.output = output->data();
  execute.output_capacity = output->size();
  ReadOperationExecuteResultV1 result{};
  result.header = Header(sizeof(result));
  const int32_t status = g_functions.execute_read_operation(&execute, &result);
  if (status != kNativeOk || result.read_status != kReadStatusFound ||
      result.reserved_u32 != 0 || result.output_len != output->size()) {
    OperationRequestV1 destroy{};
    destroy.header = Header(sizeof(destroy));
    destroy.operation_handle = created.operation_handle;
    g_functions.destroy_operation(&destroy);
    return false;
  }
  ReadOperationExecuteResultV1 replay{};
  replay.header = Header(sizeof(replay));
  return g_functions.execute_read_operation(&execute, &replay) ==
             kNativeInvalidHandle &&
         replay.read_status == kReadStatusInvalid && replay.output_len == 0;
}

bool SecureCommunicationCheckpointHost::ExecuteExactCas(
    const std::array<uint8_t, kStorageKeyBytes>& storage_key,
    const std::array<uint8_t, kJournalBytes>* expected,
    const std::array<uint8_t, kJournalBytes>& replacement) {
  WriteOperationCreateRequestV1 create{};
  create.header = Header(sizeof(create));
  create.capability_handle = capability_handle_;
  create.storage_key = storage_key.data();
  create.storage_key_len = storage_key.size();
  create.expected_present = expected == nullptr ? 0 : 1;
  create.expected = expected == nullptr ? nullptr : expected->data();
  create.expected_len = expected == nullptr ? 0 : expected->size();
  create.replacement = replacement.data();
  create.replacement_len = replacement.size();
  OperationCreateResultV1 created{};
  created.header = Header(sizeof(created));
  if (g_functions.create_write_operation(&create, &created) != kNativeOk ||
      created.operation_handle == 0) {
    return false;
  }
  OperationRequestV1 execute{};
  execute.header = Header(sizeof(execute));
  execute.operation_handle = created.operation_handle;
  WriteOperationExecuteResultV1 result{};
  result.header = Header(sizeof(result));
  const int32_t status =
      g_functions.execute_write_operation(&execute, &result);
  if (status != kNativeOk || result.write_status != kWriteStatusWritten ||
      result.reserved_u32 != 0) {
    g_functions.destroy_operation(&execute);
    return false;
  }
  WriteOperationExecuteResultV1 replay{};
  replay.header = Header(sizeof(replay));
  return g_functions.execute_write_operation(&execute, &replay) ==
             kNativeInvalidHandle &&
         replay.write_status == kWriteStatusInvalid;
}

bool SecureCommunicationCheckpointHost::RejectForgedCapability(
    const std::array<uint8_t, kStorageKeyBytes>& storage_key,
    const std::array<uint8_t, kJournalBytes>& replacement) {
  WriteOperationCreateRequestV1 request{};
  request.header = Header(sizeof(request));
  request.capability_handle = capability_handle_ ^ (uint64_t{1} << 32);
  request.storage_key = storage_key.data();
  request.storage_key_len = storage_key.size();
  request.replacement = replacement.data();
  request.replacement_len = replacement.size();
  OperationCreateResultV1 result{};
  result.header = Header(sizeof(result));
  return g_functions.create_write_operation(&request, &result) ==
             kNativeInvalidHandle &&
         result.operation_handle == 0;
}
