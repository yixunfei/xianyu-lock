#include "endpoint_abi.h"

namespace endpoint {
namespace {
struct Request {
  uint32_t size = sizeof(Request), version = 1, operation = 0, reserved = 0;
  const uint8_t* directory = nullptr; size_t directory_length = 0;
  uint64_t generation = 0;
  const uint8_t* input = nullptr; size_t input_length = 0;
  uint8_t* output = nullptr; size_t capacity = 0;
};
struct Result {
  uint32_t size = sizeof(Result), version = 1;
  uint64_t generation = 0; size_t length = 0;
};
}  // namespace

// Calls originate in the Dart product stores, serialized by their normal queue.
// Every operation runs under a new real Windows runtime admission and namespace.
bool RunCatalog(Context& context, const std::string& stage) {
  const bool send = stage.rfind("send_catalog_", 0) == 0;
  if (!send && stage.rfind("inbox_catalog_", 0) != 0) return false;
  const bool read = stage == (send ? "send_catalog_read" : "inbox_catalog_read");
  if (!read && stage != (send ? "send_catalog_write" : "inbox_catalog_write")) {
    throw std::runtime_error("unknown catalog operation");
  }
  const auto directory = context.File(send ? "send-store" : "inbox-store").u8string();
  Buffer input, output;
  Request request; request.operation = read ? 1 : 2;
  request.directory = reinterpret_cast<const uint8_t*>(directory.data()); request.directory_length = directory.size();
  if (read) { output.resize(16 * 1024 * 1024); request.output = output.data(); request.capacity = output.size(); }
  else {
    input = Read(context.File("catalog-input"));
    if (input.size() <= 8) throw std::runtime_error("missing catalog replacement");
    for (size_t i = 0; i < 8; ++i) request.generation = (request.generation << 8) | input[i];
    request.input = input.data() + 8; request.input_length = input.size() - 8;
  }
  context.refresh();
  Result result;
  Check(Symbol<int32_t (*)(const Request*, Result*)>(send ? "cvt_secure_communication_send_catalog" :
      "cvt_secure_communication_public_reception_catalog")(&request, &result), "native encrypted catalog");
  output.resize(read ? result.length : 0);
  Buffer encoded(8);
  for (size_t i = 0; i < 8; ++i) encoded[7 - i] = static_cast<uint8_t>(result.generation >> (8 * i));
  encoded.insert(encoded.end(), output.begin(), output.end());
  Write(context.File("catalog-output"), encoded);
  return true;
}
}  // namespace endpoint
