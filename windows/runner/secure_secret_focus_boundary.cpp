#include "secure_secret_channel.h"

namespace {

bool IsHostForeground(HWND owner) noexcept {
  if (owner == nullptr || !::IsWindow(owner)) {
    return false;
  }
  const HWND root = ::GetAncestor(owner, GA_ROOT);
  const HWND foreground = ::GetForegroundWindow();
  if (root == nullptr || foreground == nullptr) {
    return false;
  }
  for (HWND current = foreground; current != nullptr;
       current = ::GetWindow(current, GW_OWNER)) {
    if (current == root) {
      return true;
    }
  }
  return false;
}

}  // namespace

void SecureSecretChannel::OnHostActivated() noexcept {
  host_active_ = true;
  latest_boundary_kind_.reset();
  SendSecurityBoundaryState();
}

void SecureSecretChannel::OnSecurityBoundary(
    void* context, SecurityBoundaryKind kind) noexcept {
  auto* channel = static_cast<SecureSecretChannel*>(context);
  if (channel == nullptr) {
    return;
  }
  channel->ClearCredentialClipboard();
  channel->host_active_ = false;
  if (kind == SecurityBoundaryKind::kSoft && channel->owner_ != nullptr &&
      ::IsWindow(channel->owner_) &&
      ::PostMessageW(channel->owner_, kRevalidateSoftBoundaryMessage, 0, 0)) {
    return;
  }
  channel->PublishSecurityBoundary(kind);
}

void SecureSecretChannel::RevalidateSoftBoundary() noexcept {
  if (IsHostForeground(owner_)) {
    // The queued loss belonged to an owned surface or arrived after recovery.
    host_active_ = true;
    return;
  }
  PublishSecurityBoundary(SecurityBoundaryKind::kSoft);
}
