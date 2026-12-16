#ifndef RUNNER_SECURE_KEYBOARD_SIGNAL_CHANNEL_H_
#define RUNNER_SECURE_KEYBOARD_SIGNAL_CHANNEL_H_

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>

class SecureKeyboardSignalChannel {
 public:
  explicit SecureKeyboardSignalChannel(flutter::BinaryMessenger* messenger);
  ~SecureKeyboardSignalChannel();

  SecureKeyboardSignalChannel(const SecureKeyboardSignalChannel&) = delete;
  SecureKeyboardSignalChannel& operator=(const SecureKeyboardSignalChannel&) =
      delete;

 private:
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_SECURE_KEYBOARD_SIGNAL_CHANNEL_H_
