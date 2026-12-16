#ifndef RUNNER_ROLLBACK_ANCHOR_STORE_H_
#define RUNNER_ROLLBACK_ANCHOR_STORE_H_

#include <cstddef>
#include <cstdint>
#include <string>

// Selected inside the pinned native store; never accepts a Dart-selected path.
// schema_id comes from the trusted product provider, never from stored data.
bool SecureCommunicationProbeDatabasePath(uint64_t schema_id,
                                          std::wstring* output) noexcept;

inline constexpr int32_t kRollbackAnchorReadFound = 0;
inline constexpr int32_t kRollbackAnchorReadMissing = 1;
inline constexpr int32_t kRollbackAnchorReadUnavailable = 3;
inline constexpr int32_t kRollbackAnchorWriteWritten = 0;
inline constexpr int32_t kRollbackAnchorWriteConflict = 1;
inline constexpr int32_t kRollbackAnchorWriteIndeterminate = 2;
inline constexpr int32_t kRollbackAnchorWriteUnavailable = 3;
inline constexpr int32_t kDeviceKeyReady = 0;
inline constexpr int32_t kDeviceKeyUnavailable = 1;
inline constexpr int32_t kDeviceKeyCorrupt = 2;
inline constexpr int32_t kDeviceKeyIndeterminate = 3;
inline constexpr uint32_t kDeviceKeyProtectionOsBound = 1;

extern "C" uintptr_t cvt_windows_rollback_anchor_context() noexcept;

extern "C" int32_t cvt_windows_rollback_anchor_read(
    uintptr_t context, const uint8_t* storage_key, size_t storage_key_len,
    uint8_t* output, size_t output_capacity, size_t* output_len) noexcept;

extern "C" int32_t cvt_windows_rollback_anchor_compare_and_write(
    uintptr_t context, const uint8_t* storage_key, size_t storage_key_len,
    uint8_t expected_present, const uint8_t* expected, size_t expected_len,
    const uint8_t* replacement, size_t replacement_len) noexcept;

extern "C" int32_t cvt_windows_device_key_load_or_create(
    uintptr_t context, const uint8_t* key_id, size_t key_id_len,
    uint32_t purpose, uint8_t* output, size_t output_capacity,
    size_t* output_len, uint32_t* protection) noexcept;

#ifdef CVT_ROLLBACK_ANCHOR_PROCESS_PROBE
extern "C" int32_t cvt_windows_rollback_anchor_configure_process_fault(
    uint32_t action, uint32_t write_ordinal) noexcept;
#endif

#endif  // RUNNER_ROLLBACK_ANCHOR_STORE_H_
