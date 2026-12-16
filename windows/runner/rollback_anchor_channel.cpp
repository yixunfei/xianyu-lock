#include "rollback_anchor_channel.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <flutter/method_call.h>
#include <flutter/method_result.h>
#include <flutter/standard_method_codec.h>

#include "rollback_anchor_store.h"

namespace {

constexpr size_t kStorageKeyBytes = 32;
constexpr size_t kRecordBytes = 136;
constexpr size_t kMaximumQueuedTasks = 8;

enum class CompletionKind { kSuccess, kError, kNotImplemented };

struct Completion {
  CompletionKind kind = CompletionKind::kError;
  flutter::EncodableValue value;
};

Completion ErrorCompletion() {
  return Completion{CompletionKind::kError, flutter::EncodableValue()};
}

const flutter::EncodableValue* MapValue(const flutter::EncodableMap& map,
                                        const char* key) {
  const auto iterator = map.find(flutter::EncodableValue(key));
  return iterator == map.end() ? nullptr : &iterator->second;
}

const std::string* ExactString(const flutter::EncodableValue* value) {
  return value == nullptr ? nullptr : std::get_if<std::string>(value);
}

const std::vector<uint8_t>* ExactBytes(const flutter::EncodableValue* value) {
  return value == nullptr ? nullptr
                          : std::get_if<std::vector<uint8_t>>(value);
}

bool IsStorageKey(const std::string& value) {
  return value.size() == kStorageKeyBytes * 2 &&
         std::all_of(value.begin(), value.end(), [](unsigned char code_unit) {
           return (code_unit >= '0' && code_unit <= '9') ||
                  (code_unit >= 'a' && code_unit <= 'f');
         });
}

bool DecodeStorageKey(const std::string& value,
                      std::array<uint8_t, kStorageKeyBytes>* output) {
  if (!IsStorageKey(value) || output == nullptr) {
    return false;
  }
  const auto nibble = [](char code_unit) -> uint8_t {
    return static_cast<uint8_t>(code_unit <= '9' ? code_unit - '0'
                                                  : code_unit - 'a' + 10);
  };
  for (size_t index = 0; index < output->size(); ++index) {
    (*output)[index] = static_cast<uint8_t>(
        (nibble(value[index * 2]) << 4) | nibble(value[index * 2 + 1]));
  }
  return true;
}

Completion ProbeRustOperationBinding(
    const flutter::EncodableValue* raw_arguments,
    SecureCommunicationCheckpointHost* checkpoint_host) {
  const auto* arguments = raw_arguments == nullptr
                              ? nullptr
                              : std::get_if<flutter::EncodableMap>(
                                    raw_arguments);
  if (arguments == nullptr || arguments->size() != 1 ||
      checkpoint_host == nullptr) {
    return ErrorCompletion();
  }
  const std::string* storage_key =
      ExactString(MapValue(*arguments, "storageKey"));
  std::array<uint8_t, kStorageKeyBytes> decoded{};
  if (storage_key == nullptr || !DecodeStorageKey(*storage_key, &decoded)) {
    return ErrorCompletion();
  }
  const bool verified = checkpoint_host->ProbeExactJournalChain(decoded);
  ::SecureZeroMemory(decoded.data(), decoded.size());
  return verified
             ? Completion{CompletionKind::kSuccess,
                          flutter::EncodableValue("operation_bound")}
             : ErrorCompletion();
}

Completion ReadAnchor(const std::array<uint8_t, kStorageKeyBytes>& storage_key) {
  std::array<uint8_t, kRecordBytes> output{};
  size_t output_len = 0;
  const int32_t status = cvt_windows_rollback_anchor_read(
      cvt_windows_rollback_anchor_context(), storage_key.data(),
      storage_key.size(), output.data(), output.size(), &output_len);
  if (status == kRollbackAnchorReadMissing && output_len == 0) {
    ::SecureZeroMemory(output.data(), output.size());
    return Completion{CompletionKind::kSuccess, flutter::EncodableValue()};
  }
  if (status != kRollbackAnchorReadFound || output_len != output.size()) {
    ::SecureZeroMemory(output.data(), output.size());
    return ErrorCompletion();
  }
  std::vector<uint8_t> response(output.begin(), output.end());
  ::SecureZeroMemory(output.data(), output.size());
  return Completion{CompletionKind::kSuccess,
                    flutter::EncodableValue(std::move(response))};
}

Completion CompareAndWriteAnchor(
    const flutter::EncodableMap& arguments,
    const std::array<uint8_t, kStorageKeyBytes>& storage_key) {
  const auto* expected_present =
      std::get_if<bool>(MapValue(arguments, "expectedPresent"));
  const flutter::EncodableValue* expected_value =
      MapValue(arguments, "expectedBytes");
  const std::vector<uint8_t>* replacement =
      ExactBytes(MapValue(arguments, "valueBytes"));
  const std::vector<uint8_t>* expected = ExactBytes(expected_value);
  const bool expected_is_null =
      expected_value != nullptr && expected_value->IsNull();
  if (expected_present == nullptr || replacement == nullptr ||
      replacement->size() != kRecordBytes ||
      (*expected_present &&
       (expected == nullptr || expected->size() != kRecordBytes)) ||
      (!*expected_present && !expected_is_null)) {
    return ErrorCompletion();
  }
  const int32_t status = cvt_windows_rollback_anchor_compare_and_write(
      cvt_windows_rollback_anchor_context(), storage_key.data(),
      storage_key.size(), *expected_present ? 1 : 0,
      *expected_present ? expected->data() : nullptr,
      *expected_present ? expected->size() : 0, replacement->data(),
      replacement->size());
  if (status == kRollbackAnchorWriteWritten) {
    return Completion{CompletionKind::kSuccess,
                      flutter::EncodableValue("written")};
  }
  if (status == kRollbackAnchorWriteConflict) {
    return Completion{CompletionKind::kSuccess,
                      flutter::EncodableValue("conflict")};
  }
  return ErrorCompletion();
}

Completion HandleMethod(const std::string& method,
                        const flutter::EncodableValue* raw_arguments,
                        SecureCommunicationCheckpointHost* checkpoint_host) {
  if (method == "probeRustOperationBinding") {
    return ProbeRustOperationBinding(raw_arguments, checkpoint_host);
  }
  if (method != "read" && method != "compareAndWrite") {
    return Completion{CompletionKind::kNotImplemented,
                      flutter::EncodableValue()};
  }
  const auto* arguments = raw_arguments == nullptr
                              ? nullptr
                              : std::get_if<flutter::EncodableMap>(
                                    raw_arguments);
  const size_t expected_size = method == "read" ? 1 : 4;
  if (arguments == nullptr || arguments->size() != expected_size) {
    return ErrorCompletion();
  }
  const std::string* storage_key =
      ExactString(MapValue(*arguments, "storageKey"));
  std::array<uint8_t, kStorageKeyBytes> decoded{};
  if (storage_key == nullptr || !DecodeStorageKey(*storage_key, &decoded)) {
    return ErrorCompletion();
  }
  Completion completion = method == "read"
                              ? ReadAnchor(decoded)
                              : CompareAndWriteAnchor(*arguments, decoded);
  ::SecureZeroMemory(decoded.data(), decoded.size());
  return completion;
}

}  // namespace

class RollbackAnchorChannel::Worker {
 public:
  using MethodResult = flutter::MethodResult<flutter::EncodableValue>;

  Worker(HWND platform_window,
         SecureCommunicationCheckpointHost* checkpoint_host)
      : platform_window_(platform_window),
        platform_thread_id_(::GetCurrentThreadId()),
        checkpoint_host_(checkpoint_host),
        worker_thread_([this]() { Run(); }) {}

  ~Worker() {
    std::deque<std::function<void()>> abandoned_worker_tasks;
    stopping_.store(true);
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      abandoned_worker_tasks.swap(worker_tasks_);
    }
    worker_condition_.notify_one();
    if (worker_thread_.joinable()) {
      worker_thread_.join();
    }
    std::deque<std::function<void()>> abandoned_platform_tasks;
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      abandoned_platform_tasks.swap(platform_tasks_);
    }
  }

  void Submit(const flutter::MethodCall<flutter::EncodableValue>& call,
              std::unique_ptr<MethodResult> result) {
    const std::string method = call.method_name();
    std::shared_ptr<flutter::EncodableValue> arguments;
    if (call.arguments() != nullptr) {
      arguments =
          std::make_shared<flutter::EncodableValue>(*call.arguments());
    }
    auto owned_result = std::shared_ptr<MethodResult>(std::move(result));
    std::function<void()> task = [this, method, arguments, owned_result]() {
      Completion completion;
      try {
        completion = HandleMethod(method, arguments.get(), checkpoint_host_);
      } catch (...) {
        completion = ErrorCompletion();
      }
      QueuePlatformTask(
          [owned_result, completion = std::move(completion)]() mutable {
            Complete(owned_result, std::move(completion));
          });
    };
    bool accepted = false;
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      if (!stopping_.load() && worker_tasks_.size() < kMaximumQueuedTasks) {
        worker_tasks_.push_back(std::move(task));
        accepted = true;
      }
    }
    if (!accepted) {
      Complete(owned_result, ErrorCompletion());
      return;
    }
    worker_condition_.notify_one();
  }

  void DrainPlatformTasks() {
    if (::GetCurrentThreadId() != platform_thread_id_) {
      return;
    }
    std::deque<std::function<void()>> tasks;
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      tasks.swap(platform_tasks_);
    }
    while (!tasks.empty()) {
      std::function<void()> task = std::move(tasks.front());
      tasks.pop_front();
      task();
    }
  }

 private:
  static void Complete(const std::shared_ptr<MethodResult>& result,
                       Completion completion) {
    switch (completion.kind) {
      case CompletionKind::kSuccess:
        result->Success(completion.value);
        return;
      case CompletionKind::kError:
        result->Error("secure_storage_unavailable");
        return;
      case CompletionKind::kNotImplemented:
        result->NotImplemented();
        return;
    }
  }

  void Run() {
    for (;;) {
      std::function<void()> task;
      {
        std::unique_lock<std::mutex> lock(worker_mutex_);
        worker_condition_.wait(lock, [this]() {
          return stopping_.load() || !worker_tasks_.empty();
        });
        if (stopping_.load()) {
          return;
        }
        task = std::move(worker_tasks_.front());
        worker_tasks_.pop_front();
      }
      task();
    }
  }

  void QueuePlatformTask(std::function<void()> task) {
    bool needs_dispatch = false;
    {
      std::lock_guard<std::mutex> lock(platform_mutex_);
      needs_dispatch = platform_tasks_.empty();
      platform_tasks_.push_back(std::move(task));
    }
    if (!needs_dispatch || stopping_.load()) {
      return;
    }
    if (!::PostMessageW(platform_window_, kPlatformDispatchMessage, 0, 0)) {
      ::SendNotifyMessageW(platform_window_, kPlatformDispatchMessage, 0, 0);
    }
  }

  HWND platform_window_ = nullptr;
  DWORD platform_thread_id_ = 0;
  SecureCommunicationCheckpointHost* checkpoint_host_ = nullptr;
  std::atomic<bool> stopping_{false};
  std::mutex worker_mutex_;
  std::condition_variable worker_condition_;
  std::deque<std::function<void()>> worker_tasks_;
  std::mutex platform_mutex_;
  std::deque<std::function<void()>> platform_tasks_;
  std::thread worker_thread_;
};

RollbackAnchorChannel::RollbackAnchorChannel(
    flutter::BinaryMessenger* messenger, HWND platform_window)
    : checkpoint_host_(&SecureCommunicationCheckpointHost::Instance()),
      worker_(nullptr),
      channel_(std::make_unique<
               flutter::MethodChannel<flutter::EncodableValue>>(
          messenger,
          "app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor",
          &flutter::StandardMethodCodec::GetInstance())) {
  checkpoint_host_->Initialize(
      cvt_windows_rollback_anchor_context(), &cvt_windows_rollback_anchor_read,
      &cvt_windows_rollback_anchor_compare_and_write);
  worker_ = std::make_unique<Worker>(platform_window, checkpoint_host_);
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<
                 flutter::MethodResult<flutter::EncodableValue>> result) {
        worker_->Submit(call, std::move(result));
      });
}

RollbackAnchorChannel::~RollbackAnchorChannel() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
  worker_.reset();
}

void RollbackAnchorChannel::DrainPlatformTasks() {
  if (worker_) {
    worker_->DrainPlatformTasks();
  }
}
