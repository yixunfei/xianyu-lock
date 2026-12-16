#include "endpoint_abi.h"
#include <bcrypt.h>
#include <wincrypt.h>
#include <iostream>
#include "win32_window.h"
#include "secure_communication_pairing_native.h"
#include "secure_communication_pairing_window.h"
#include "secure_secret_native_core.h"

namespace endpoint {
namespace {
struct BoundaryCount {
  unsigned value = 0;
  BoundaryCount() {
    if (!SecureDisplayGuard::RegisterBoundaryObserver(this, [](void* context, SecurityBoundaryKind) noexcept {
      ++static_cast<BoundaryCount*>(context)->value;
    })) throw std::runtime_error("test boundary observer unavailable");
  }
  ~BoundaryCount() { SecureDisplayGuard::UnregisterBoundaryObserver(this); }
};
}  // namespace
PairResult Bind(Context& context, uint64_t invitation, uint8_t direction) {
  PairBind request; request.identity = context.identity; request.invitation = invitation;
  request.slot = context.slot; request.direction = direction;
  PairResult result;
  const auto code = Symbol<int32_t (*)(const PairBind*, PairResult*)>("cvt_secure_communication_durable_pairing_invitation_bind")(&request, &result);
  // Layout/version only: never dump invitation bytes or native handles.
  if (code != 0) {
    std::cerr << "pair_bind code=" << code << " request_size=" << sizeof(request)
              << " result_size=" << sizeof(result) << " abi=" << request.version
              << " direction=" << static_cast<unsigned>(direction) << std::endl;
  }
  Check(code, "bind invitation");
  return result;
}

namespace {
void TransferKey(Context& context, uint64_t handle) {
  std::array<uint16_t, 64> characters{};
  Check(CoreApi().credential_write_utf16(handle, characters.data(), characters.size()), "native exchange key");
  DATA_BLOB input{sizeof(characters), reinterpret_cast<BYTE*>(characters.data())}, output{};
  const bool sealed = ::CryptProtectData(&input, L"CVT native verification transport", nullptr, nullptr,
      nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output) != FALSE;
  ::SecureZeroMemory(characters.data(), sizeof(characters));
  if (!sealed) throw std::runtime_error("test exchange-key protection failed");
  const Buffer protected_key(output.pbData, output.pbData + output.cbData);
  ::LocalFree(output.pbData);
  Write(context.File("key.dpapi"), protected_key);
}

uint64_t ReceiveKey(Context& context) {
  auto sealed = Read(context.File("key.dpapi", true));
  DATA_BLOB input{static_cast<DWORD>(sealed.size()), sealed.data()}, output{};
  if (!::CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
    throw std::runtime_error("test exchange-key recovery failed");
  }
  uint64_t handle = 0; uint8_t protection = 0;
  const int32_t code = output.cbData == 128 ? CoreApi().create_credential(
      reinterpret_cast<uint16_t*>(output.pbData), 64, 64, &handle, &protection) : -1;
  ::SecureZeroMemory(output.pbData, output.cbData); ::LocalFree(output.pbData);
  Check(code, "restore native exchange key");
  return handle;
}

Bytes<16> PeerCode(const PairResult& peer) {
  const std::string domain = "cvt.secure-comm/native-pairing-code/v1";
  Buffer input(domain.begin(), domain.end());
  input.insert(input.end(), peer.root.begin(), peer.root.end());
  input.insert(input.end(), peer.digest.begin(), peer.digest.end());
  Bytes<32> digest{};
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  if (::BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) throw std::runtime_error("SHA256 unavailable");
  const auto code = ::BCryptHash(algorithm, nullptr, 0, input.data(), static_cast<ULONG>(input.size()), digest.data(), static_cast<ULONG>(digest.size()));
  ::BCryptCloseAlgorithmProvider(algorithm, 0);
  if (code < 0) throw std::runtime_error("safety code hash failed");
  Bytes<16> result{}; std::copy_n(digest.begin(), result.size(), result.begin());
  return result;
}

uint64_t ConfirmWindow(Context& context, const PairResult& local, const PairResult& peer) {
  context.refresh();
  uint64_t handle = 0; Bytes<16> displayed{};
  auto& native = SecureCommunicationPairingNative::Instance();
  if (!native.Load() || !native.Begin(local.handle, peer.handle, &handle, &displayed)) throw std::runtime_error("native ceremony begin failed");
  bool done = false; uint64_t proof = 0; std::string status;
  BoundaryCount boundaries;
  SecureCommunicationPairingWindow ceremony(context.owner, handle, displayed,
      [&](const char* result, uint64_t confirmed) { done = true; proof = confirmed; status = result; });
  ceremony.Show();
  const auto deadline = ::GetTickCount64() + 3000;
  const auto ready = ::GetTickCount64() + 300;
  while (!done && ::GetTickCount64() < ready) {
    MSG message{};
    while (::PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) { ::TranslateMessage(&message); ::DispatchMessageW(&message); }
    ::Sleep(10);
  }
  const HWND window = ::FindWindowW(L"CVT_NATIVE_PAIRING_V1", nullptr);
  if (!window || done) throw std::runtime_error("ceremony surface admission failed");
  const double scale = static_cast<double>(::GetDpiForWindow(window)) / 96.0;
  const auto click = [&](int x, int y) {
    ::SendMessageW(window, WM_LBUTTONUP, 0, MAKELPARAM(static_cast<int>(x * scale), static_cast<int>(y * scale)));
  };
  const unsigned before_input = boundaries.value;
  // Test inputs are independently calculated from the imported signed peer
  // facts. Exercise the actual keypad and confirmation receipt consumer.
  for (uint8_t byte : PeerCode(peer)) {
    for (int digit : {byte >> 4, byte & 15}) click(24 + digit % 4 * 108 + 40, 192 + digit / 4 * 54 + 20);
  }
  click(310, 440);
  if (!done || !proof || boundaries.value != 0 || ::GetTickCount64() > deadline) throw std::runtime_error("native ceremony confirmation failed: " + status +
      " boundaries=" + std::to_string(boundaries.value) + " beforeInput=" + std::to_string(before_input) + " done=" + std::to_string(done));
  ::SetForegroundWindow(context.owner);
  return proof;
}
}  // namespace

PairResult CreateLocal(Context& context) {
  auto package = Job(context, 1);
  context.refresh();
  InvitationCreate create; create.identity = context.identity; create.reference = package.facts.key_package.data();
  create.package = package.bytes.data(); create.length = package.bytes.size();
  create.created = context.slot; create.expires = context.slot + 60;
  Handle invitation;
  Check(Symbol<int32_t (*)(const InvitationCreate*, Handle*)>("cvt_secure_communication_invitation_create")(&create, &invitation), "create invitation");
  const auto bound = Bind(context, invitation.handle, 1);
  std::copy(bound.invitation.begin(), bound.invitation.end(), context.setup.record.begin() + 40);
  SaveSetup(context);
  // Drop the transient invitation before sealing the persisted record.
  Check(Symbol<int32_t (*)(const Handle*)>("cvt_secure_communication_invitation_destroy")(&invitation), "close transient invitation");
  return bound;
}

void Publish(Context& context) {
  if (context.setup.found) throw std::runtime_error("test installation is not fresh");
  const std::string magic = "CVTSET01";
  std::copy(magic.begin(), magic.end(), context.setup.record.begin());
  std::copy(context.generation.begin(), context.generation.end(), context.setup.record.begin() + 16);
  context.setup.record[32] = context.role;
  SaveSetup(context);
  const auto bound = CreateLocal(context);
  Exchange exchange; exchange.operation = 3; exchange.invitation = bound.handle; exchange.slot = context.slot;
  Buffer sealed(65536 + 64); exchange.output = sealed.data(); exchange.capacity = sealed.size();
  Exchanged result;
  context.refresh();
  Check(Symbol<int32_t (*)(const Exchange*, Exchanged*)>("cvt_secure_communication_invitation_exchange")(&exchange, &result), "seal stored invitation");
  sealed.resize(result.length);
  try { TransferKey(context, result.key); } catch (...) { CoreApi().destroy_secret(result.key); throw; }
  CoreApi().destroy_secret(result.key);
  Write(context.File("invitation"), sealed);
  Write(context.File("certificate"), Buffer(bound.certificate.begin(), bound.certificate.end()));
}

void Admit(Context& context) {
  const auto sealed = Read(context.File("invitation", true));
  const uint64_t key = ReceiveKey(context);
  Exchange exchange; exchange.operation = 2; exchange.slot = context.slot; exchange.key = key;
  exchange.input = sealed.data(); exchange.length = sealed.size();
  Exchanged opened;
  const auto status = Symbol<int32_t (*)(const Exchange*, Exchanged*)>("cvt_secure_communication_invitation_exchange")(&exchange, &opened);
  CoreApi().destroy_secret(key); Check(status, "import peer invitation");
  const auto peer = Bind(context, opened.invitation, 2);
  std::copy(peer.invitation.begin(), peer.invitation.end(), context.setup.record.begin() + 56);
  SaveSetup(context);
  AdmitBound(context);
}

void AdmitBound(Context& context) {
  const auto local = Recover(context, false, 40);
  const auto restored_peer = Recover(context, false, 56);
  const auto proof = ConfirmWindow(context, local, restored_peer);
  context.refresh();
  PairAdmit request; request.invitation = restored_peer.handle; request.slot = context.slot;
  request.generation = restored_peer.generation; request.root = restored_peer.root;
  request.digest = restored_peer.digest; request.confirmation = proof;
  PairResult admitted;
  Check(Symbol<int32_t (*)(const PairAdmit*, PairResult*)>("cvt_secure_communication_durable_pairing_peer_admit")(&request, &admitted), "admit confirmed peer");
  std::copy(admitted.admission.begin(), admitted.admission.end(), context.setup.record.begin() + 72);
  SaveSetup(context);
}
}  // namespace endpoint
