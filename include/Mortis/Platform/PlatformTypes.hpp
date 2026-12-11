#pragma once

#include <Mortis/Config.hpp>

namespace Mortis::PlatformDetail {

#ifdef MORTIS_OS_WINDOWS
using NativeThreadHandle = void*;
#elif defined(MORTIS_OS_MACOS)
using NativeThreadHandle = unsigned int;
#else
using NativeThreadHandle = int;
#endif

} // namespace Mortis::PlatformDetail
