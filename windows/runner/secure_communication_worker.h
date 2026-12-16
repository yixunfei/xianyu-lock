#ifndef RUNNER_SECURE_COMMUNICATION_WORKER_H_
#define RUNNER_SECURE_COMMUNICATION_WORKER_H_

#include <windows.h>

#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>

// One bounded native operation, with completion dispatched to the window thread.
class SecureCommunicationWorker final {
 public:
  SecureCommunicationWorker(HWND window, UINT message);
  ~SecureCommunicationWorker();
  SecureCommunicationWorker(const SecureCommunicationWorker&) = delete;
  SecureCommunicationWorker& operator=(const SecureCommunicationWorker&) = delete;
  bool Submit(std::function<void()> work, std::function<void()> completion);
  void Drain();

 private:
  void Run();
  HWND window_;
  UINT message_;
  DWORD platform_thread_;
  std::mutex mutex_;
  std::condition_variable wake_;
  bool stopping_ = false;
  bool pending_ = false;
  std::function<void()> work_;
  std::function<void()> completion_;
  std::function<void()> ready_;
  std::thread thread_;
};

#endif
