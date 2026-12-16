#include "secure_communication_worker.h"

#include <utility>

SecureCommunicationWorker::SecureCommunicationWorker(HWND window, UINT message)
    : window_(window), message_(message), platform_thread_(::GetCurrentThreadId()),
      thread_([this] { Run(); }) {}

SecureCommunicationWorker::~SecureCommunicationWorker() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
    work_ = nullptr;
  }
  wake_.notify_one();
  if (thread_.joinable()) thread_.join();
}

bool SecureCommunicationWorker::Submit(std::function<void()> work,
                                      std::function<void()> completion) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (stopping_ || pending_ || !work || !completion) return false;
  pending_ = true;
  work_ = std::move(work);
  completion_ = std::move(completion);
  wake_.notify_one();
  return true;
}

void SecureCommunicationWorker::Drain() {
  if (::GetCurrentThreadId() != platform_thread_) return;
  std::function<void()> completion;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ready_) return;
    completion = std::move(ready_);
    pending_ = false;
  }
  completion();
}

void SecureCommunicationWorker::Run() {
  for (;;) {
    std::function<void()> work;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      wake_.wait(lock, [this] { return stopping_ || static_cast<bool>(work_); });
      if (stopping_) return;
      work = std::move(work_);
    }
    // Callers initialize a failure result before submitting work.
    try { work(); } catch (...) {}
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (stopping_) return;
      ready_ = std::move(completion_);
    }
    if (!::PostMessageW(window_, message_, 0, 0)) {
      ::SendNotifyMessageW(window_, message_, 0, 0);
    }
  }
}
