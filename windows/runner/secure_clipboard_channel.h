#ifndef RUNNER_SECURE_CLIPBOARD_CHANNEL_H_
#define RUNNER_SECURE_CLIPBOARD_CHANNEL_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>

#include "secure_clipboard_lease.h"

class SecureClipboardChannel {
 public:
  SecureClipboardChannel(flutter::BinaryMessenger* messenger,
                         SecureClipboardLease& lease);
  ~SecureClipboardChannel();

  SecureClipboardChannel(const SecureClipboardChannel&) = delete;
  SecureClipboardChannel& operator=(const SecureClipboardChannel&) = delete;

 private:
  SecureClipboardLease& lease_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_SECURE_CLIPBOARD_CHANNEL_H_
