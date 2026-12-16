// Test-only bridge to the shipped ABI. No capability overrides or private keys.
#include "endpoint_abi.h"

namespace endpoint {
bool RunCatalog(Context& context, const std::string& stage);
namespace {
struct CardRequest {
  uint32_t size = sizeof(CardRequest), version = 1;
  uint64_t identity = 0, slot = 0, expires = 0;
  uint32_t operation = 0, count = 0, reason = 0, reserved = 0;
  Bytes<16> card{}, entry{};
  const uint8_t* path = nullptr; size_t path_length = 0;
  uint8_t* output = nullptr; size_t capacity = 256 * 1024;
  const uint8_t* service = nullptr; size_t service_length = 0;
};
struct CardResult {
  uint32_t size = sizeof(CardResult), version = 1;
  size_t length = 0; uint64_t generation = 0;
  uint32_t reservation = 0, reserved = 0;
};
struct EntryRequest {
  uint32_t size = sizeof(EntryRequest), version = 1, operation = 2, reserved = 0;
  uint64_t slot = 0; Bytes<16> entry{};
  const uint8_t* input = nullptr; size_t length = 0;
  uint8_t* output = nullptr; size_t capacity = 256 * 1024;
};
struct ReturnRequest {
  uint32_t size = sizeof(ReturnRequest), version = 1, operation = 0, reserved = 0;
  uint64_t identity = 0, invitation = 0, slot = 0; Bytes<16> entry{};
  const uint8_t* context = nullptr; size_t context_length = 0;
  const uint8_t* input = nullptr; size_t length = 0;
  uint8_t* output = nullptr; size_t capacity = 128 * 1024;
};
struct InvitationResult {
  uint32_t size = sizeof(InvitationResult), version = 1;
  uint64_t invitation = 0; size_t length = 0;
};
static_assert(sizeof(CardRequest) == 128 && sizeof(ReturnRequest) == 104);

void Card(Context& context, uint32_t operation) {
  CardRequest request;
  request.identity = context.identity; request.slot = context.slot; request.operation = operation;
  const auto path = context.database.u8string();
  request.path = reinterpret_cast<const uint8_t*>(path.data()); request.path_length = path.size();
  Buffer output(request.capacity), service;
  request.output = output.data();
  if (operation == 1) {
    service = Read(context.shared / "service.json");
    request.service = service.data(); request.service_length = service.size();
    request.expires = context.slot + 60; request.count = 1;
  } else if (operation == 3) {
    const auto id = Read(context.shared / "card-id");
    if (id.size() != 16) throw std::runtime_error("invalid public card ID");
    std::copy(id.begin(), id.end(), request.card.begin()); request.entry = context.generation;
  }
  context.refresh();
  CardResult result;
  Check(Symbol<int32_t (*)(const CardRequest*, CardResult*)>("cvt_secure_communication_public_card")(&request, &result), "online card");
  if (operation == 3 && result.reservation != 1) throw std::runtime_error("entry not reserved exactly once");
  output.resize(result.length);
  Write(context.File("card.json"), output);
  Buffer checkpoint(8);
  for (size_t i = 0; i < 8; ++i) checkpoint[7 - i] = static_cast<uint8_t>(result.generation >> (8 * i));
  Write(context.File("card-checkpoint"), checkpoint);
}

void ImportEntry(Context& context) {
  const auto card = Read(context.shared / "public-card");
  Buffer output(256 * 1024);
  EntryRequest request; request.slot = context.slot; request.entry = context.generation;
  request.input = card.data(); request.length = card.size(); request.output = output.data();
  InvitationResult result;
  context.refresh();
  Check(Symbol<int32_t (*)(const EntryRequest*, InvitationResult*)>("cvt_secure_communication_public_card_pairing")(&request, &result), "signed online card import");
  Handle transient; transient.handle = result.invitation;
  const auto bound = Bind(context, result.invitation, context.role == 1 ? 2 : 1);
  Check(Symbol<int32_t (*)(const Handle*)>("cvt_secure_communication_invitation_destroy")(&transient), "close public proof");
  std::copy(bound.invitation.begin(), bound.invitation.end(), context.setup.record.begin() + (context.role == 1 ? 56 : 40));
  SaveSetup(context);
}

void Setup(Context& context) {
  if (context.setup.found) throw std::runtime_error("online pairing requires fresh setup");
  const std::string magic = "CVTSET01";
  std::copy(magic.begin(), magic.end(), context.setup.record.begin());
  std::copy(context.generation.begin(), context.generation.end(), context.setup.record.begin() + 16);
  context.setup.record[32] = context.role;
  context.setup.record[33] = context.role == 1 ? 2 : 1;
  // Sender setup must first bind the public peer proof; an empty sender setup is invalid.
  if (context.role == 2) SaveSetup(context);
  ImportEntry(context);
  if (context.role == 1) CreateLocal(context);
}

void OnlineReturn(Context& context, bool seal, bool rejected = false) {
  const auto path = context.database.u8string();
  const auto binding = seal ? Read(context.shared / "public-card") : Buffer(path.begin(), path.end());
  const auto input = seal ? Buffer{} : Read(context.File("return"));
  Buffer output(128 * 1024);
  ReturnRequest request; request.operation = seal ? 1 : 2; request.slot = context.slot;
  request.entry = context.generation; request.context = binding.data(); request.context_length = binding.size();
  request.output = output.data();
  if (seal) request.invitation = Recover(context, false, 40).handle;
  else { request.identity = context.identity; request.input = input.data(); request.length = input.size(); }
  context.refresh();
  InvitationResult result;
  const auto code = Symbol<int32_t (*)(const ReturnRequest*, InvitationResult*)>("cvt_secure_communication_online_return")(&request, &result);
  if (rejected) {
    if (code != 7 || result.invitation != 0 || result.length != 0) {
      throw std::runtime_error("consumed online return was not rejected");
    }
    return;
  }
  Check(code, "HPKE online return");
  if (seal) { output.resize(result.length); Write(context.File("return"), output); }
  else {
    const auto bound = Bind(context, result.invitation, 2);
    Handle transient; transient.handle = result.invitation;
    Check(Symbol<int32_t (*)(const Handle*)>("cvt_secure_communication_invitation_destroy")(&transient), "close return invitation");
    std::copy(bound.invitation.begin(), bound.invitation.end(), context.setup.record.begin() + 56);
    SaveSetup(context);
  }
}
}  // namespace

bool RunOnline(Context& context, const std::string& stage) {
  if (RunCatalog(context, stage)) return true;
  if (stage == "online_publish") Card(context, 1);
  else if (stage == "online_read") Card(context, 2);
  else if (stage == "online_reserve") Card(context, 3);
  else if (stage == "online_setup") Setup(context);
  else if (stage == "online_seal") OnlineReturn(context, true);
  else if (stage == "online_open") OnlineReturn(context, false);
  else if (stage == "online_reopen_rejected") OnlineReturn(context, false, true);
  else if (stage == "online_admit") AdmitBound(context);
  else return false;
  return true;
}
}  // namespace endpoint
