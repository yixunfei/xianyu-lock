#ifndef RUNNER_SECURE_COMMUNICATION_REVEAL_WINDOW_H_
#define RUNNER_SECURE_COMMUNICATION_REVEAL_WINDOW_H_

#include <windows.h>
inline constexpr wchar_t kSecureCommunicationRevealWindowClass[] = L"CVT_COMMUNICATION_REVEAL_V1";
#include <cstdint>
#include <string>

// Borrows the source handle and owns a separate native copy until dismissal.
std::string RevealSecureCommunicationMessage(HWND owner, uint64_t source,
    const std::wstring& title, const std::wstring& dismiss, uint32_t seconds);

#endif
