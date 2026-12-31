// Standalone MSVC test. Intercept the platform calls before compiling the
// real lease so this test never reads or replaces the desktop clipboard.
#include <windows.h>
#include <cassert>
#include <map>

namespace {
std::map<UINT, HANDLE> formats;
DWORD fake_sequence = 1;
ULONGLONG fake_now = 0;
UINT_PTR timer = 0;
bool fail_timer = false;
bool busy = false;
int writes = 0;

BOOL TestEmpty() {
  for (const auto& entry : formats) ::GlobalFree(entry.second);
  formats.clear();
  ++fake_sequence;
  return TRUE;
}
HANDLE TestWrite(UINT format, HANDLE value) {
  if (format == CF_UNICODETEXT) ++writes;
  formats[format] = value;
  ++fake_sequence;
  return value;
}
UINT TestRegister(const wchar_t*) {
  static UINT next = 0xc000;
  return ++next;
}
}  // namespace

#define RegisterClipboardFormatW TestRegister
#define IsWindow(window) TestWindow(window)
#define OpenClipboard(window) TestOpen(window)
#define CloseClipboard() TestClose()
#define EmptyClipboard TestEmpty
#define SetClipboardData TestWrite
#define GetClipboardData(format) formats.at(format)
#define GetClipboardSequenceNumber() fake_sequence
#define GetTickCount64() fake_now
#define SetTimer(window, id, duration, callback) TestTimer(id)
#define KillTimer(window, id) TestKillTimer(id)
BOOL TestWindow(HWND) { return TRUE; }
BOOL TestOpen(HWND) { return !busy; }
BOOL TestClose() { return TRUE; }
UINT_PTR TestTimer(UINT_PTR id) { return timer = fail_timer ? 0 : id; }
void TestKillTimer(UINT_PTR) { timer = 0; }

#include "../../windows/runner/secure_clipboard_lease.cpp"

int main() {
  SecureClipboardLease lease(nullptr);
  auto copy = [&] { return lease.Write(L"test", 4, 1, true); };
  fail_timer = true;
  auto first = copy();
  assert(!first.cleanup_scheduled);
  assert(lease.FinishCredentialWrite(first) == SecureClipboardWriteStatus::kIndeterminate);
  assert(formats.empty() && writes == 1);
  auto second = copy();
  busy = true;
  assert(lease.FinishCredentialWrite(second) == SecureClipboardWriteStatus::kIndeterminate);
  assert(!formats.empty() && writes == 2);
  busy = false;
  ++fake_sequence;  // Another application took ownership while the clipboard was busy.
  assert(lease.ClearOwned(second.ownership_id) == SecureClipboardClearStatus::kOwnershipMismatch);
  assert(!formats.empty());
  fail_timer = false;
  auto third = copy();
  assert(lease.FinishCredentialWrite(third) == SecureClipboardWriteStatus::kWritten);
  const auto stale = timer;
  assert(timer != 0);
  busy = true;
  fake_now += 1000;
  assert(lease.HandleWindowMessage(WM_TIMER, timer));
  assert(!formats.empty() && timer != 0 && timer != stale);
  busy = false;
  fake_now += 100;
  assert(lease.HandleWindowMessage(WM_TIMER, timer));
  assert(formats.empty());
  copy();
  assert(!lease.HandleWindowMessage(WM_TIMER, stale));
  assert(!formats.empty() && writes == 4);
  fake_now += 1000;
  assert(lease.HandleWindowMessage(WM_TIMER, timer));
  assert(formats.empty());
}
