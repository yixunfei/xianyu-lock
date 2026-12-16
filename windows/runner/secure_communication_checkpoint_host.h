#ifndef RUNNER_SECURE_COMMUNICATION_CHECKPOINT_HOST_H_
#define RUNNER_SECURE_COMMUNICATION_CHECKPOINT_HOST_H_

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>

using CheckpointReadCallback = int32_t (*)(
    uintptr_t context, const uint8_t* storage_key, size_t storage_key_len,
    uint8_t* output, size_t output_capacity, size_t* output_len);

using CheckpointCompareAndWriteCallback = int32_t (*)(
    uintptr_t context, const uint8_t* storage_key, size_t storage_key_len,
    uint8_t expected_present, const uint8_t* expected, size_t expected_len,
    const uint8_t* replacement, size_t replacement_len);

class SecureCommunicationCheckpointHost {
 public:
  static constexpr size_t kStorageKeyBytes = 32;
  static constexpr size_t kJournalBytes = 136;

  static SecureCommunicationCheckpointHost& Instance();

  SecureCommunicationCheckpointHost(
      const SecureCommunicationCheckpointHost&) = delete;
  SecureCommunicationCheckpointHost& operator=(
      const SecureCommunicationCheckpointHost&) = delete;

  bool Initialize(uintptr_t context, CheckpointReadCallback read,
                  CheckpointCompareAndWriteCallback callback);
  bool IsRegistered();
  bool ProbeRuntime();
  bool ProbeExactJournalChain(
      const std::array<uint8_t, kStorageKeyBytes>& storage_key);
  DWORD last_error() const noexcept { return last_error_; }

 private:
  SecureCommunicationCheckpointHost() = default;
  ~SecureCommunicationCheckpointHost();

  bool Load();
  bool Register(uintptr_t context, CheckpointReadCallback read,
                CheckpointCompareAndWriteCallback callback);
  bool ReadExact(
      const std::array<uint8_t, kStorageKeyBytes>& storage_key,
      std::array<uint8_t, kJournalBytes>* output);
  bool ExecuteExactCas(
      const std::array<uint8_t, kStorageKeyBytes>& storage_key,
      const std::array<uint8_t, kJournalBytes>* expected,
      const std::array<uint8_t, kJournalBytes>& replacement);
  bool RejectForgedCapability(
      const std::array<uint8_t, kStorageKeyBytes>& storage_key,
      const std::array<uint8_t, kJournalBytes>& replacement);

  HMODULE module_ = nullptr;
  uint64_t capability_handle_ = 0;
  uintptr_t context_ = 0;
  CheckpointReadCallback read_ = nullptr;
  CheckpointCompareAndWriteCallback compare_and_write_ = nullptr;
  DWORD last_error_ = ERROR_SUCCESS;
  std::mutex mutex_;
};

#endif  // RUNNER_SECURE_COMMUNICATION_CHECKPOINT_HOST_H_
