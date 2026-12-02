#include <gtest/gtest.h>
#include "ed2k/version.hpp"
TEST(Smoke, VersionNonEmpty) { EXPECT_FALSE(ed2k::version().empty()); }
TEST(Smoke, VersionMatchesRelease) { EXPECT_EQ(ed2k::version(), "2.12.1"); }
TEST(Smoke, CompileTimeVersionConstants) {
  static_assert(ed2k::version_major == 2);
  static_assert(ed2k::version_minor == 12);
  static_assert(ed2k::version_patch == 1);
  static_assert(ED2K_VERSION_AT_LEAST(2, 12, 1));
  static_assert(ED2K_VERSION_AT_LEAST(2, 1, 0));
  static_assert(!ED2K_VERSION_AT_LEAST(2, 12, 2));
  static_assert(!ED2K_VERSION_AT_LEAST(3, 0, 0));
}
