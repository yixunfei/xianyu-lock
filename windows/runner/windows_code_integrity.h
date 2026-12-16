#ifndef RUNNER_WINDOWS_CODE_INTEGRITY_H_
#define RUNNER_WINDOWS_CODE_INTEGRITY_H_

#include <windows.h>

// Loads the native crypto core from the pinned application directory. When
// the executable is Authenticode-signed, the DLL must be signed by the exact
// same certificate. Unsigned development/portable builds retain the pinned
// path and file-identity boundary but do not claim publisher integrity.
HMODULE LoadTrustedApplicationCore() noexcept;

#endif  // RUNNER_WINDOWS_CODE_INTEGRITY_H_
