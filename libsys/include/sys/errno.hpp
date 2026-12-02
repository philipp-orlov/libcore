// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <string>

namespace sys {

// Thread-safe text for an errno value (strerror_r / FormatMessage), never the shared buffer of std::strerror.
std::string errnoMessage(int e);

// "<what>: <errnoMessage(e)>"
std::string errnoMessage(const char* what, int e);

#if defined(_WIN32)
// The errno value of a Win32 or Winsock error code (GetLastError, WSAGetLastError), as libuv maps them; EIO for one
// without a counterpart.
int errnoOfWin32(unsigned long code) noexcept;
#endif

}  // namespace sys
