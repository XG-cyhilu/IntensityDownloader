cmake_minimum_required(VERSION 3.24)
project(ed2kengine LANGUAGES CXX VERSION 2.12.1)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
option(ED2K_BUILD_TESTS "Build tests" ON)

# MSVC 默认在**一个项目内部**串行编译源文件; `cmake --build -- -m` 只在项目之间并行。本工程的
# 140 个 TU 里有 76 个挤在 ed2k_tests 这一个目标下(还都是重模板 + 协程的大 TU), 不开 /MP 时整台
# 机器只有一个核在编译。/MP 让 cl.exe 自己按核数开子进程, 是这里唯一的瓶颈开关。
# 与 Ninja 生成器无关(那边本来就并行), 故只对 MSVC 生成器加。
if(MSVC)
  add_compile_options(/MP)
endif()

find_package(spdlog CONFIG REQUIRED)
find_package(tl-expected CONFIG REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(boost_asio CONFIG REQUIRED)
find_package(Threads REQUIRED)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(GenerateExportHeader)

configure_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/include/ed2k/version.hpp.in
  ${CMAKE_CURRENT_BINARY_DIR}/include/ed2k/version.hpp
  @ONLY)

add_library(ed2k_core)
add_library(ed2k::core ALIAS ed2k_core)
set_target_properties(ed2k_core PROPERTIES EXPORT_NAME core)
generate_export_header(ed2k_core
  BASE_NAME ED2K
  EXPORT_FILE_NAME ${CMAKE_CURRENT_BINARY_DIR}/include/ed2k/export.hpp
  STATIC_DEFINE ED2K_STATIC_DEFINE)
if(NOT BUILD_SHARED_LIBS)
  target_compile_definitions(ed2k_core PUBLIC ED2K_STATIC_DEFINE)
endif()
target_compile_features(ed2k_core PUBLIC cxx_std_20)
target_include_directories(ed2k_core
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(ed2k_core PUBLIC tl::expected Boost::asio Threads::Threads spdlog::spdlog)
target_link_libraries(ed2k_core PRIVATE ZLIB::ZLIB OpenSSL::SSL OpenSSL::Crypto)
if(WIN32)
  target_link_libraries(ed2k_core PRIVATE crypt32)
endif()
# Boost.Asio 在 Windows 上需明确目标版本（否则默认假设 Win7 并告警）；本项目目标 Win10/11。
target_compile_definitions(ed2k_core PUBLIC $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0A00>)
# 后续任务用 target_sources(ed2k_core PRIVATE ...) 追加源文件
target_sources(ed2k_core PRIVATE src/util/version.cpp)
target_sources(ed2k_core PRIVATE src/util/error.cpp)
target_sources(ed2k_core PRIVATE src/crypto/md4.cpp)
target_sources(ed2k_core PRIVATE src/crypto/md5.cpp)
target_sources(ed2k_core PRIVATE src/crypto/rc4.cpp)
target_sources(ed2k_core PRIVATE src/crypto/sha1.cpp)
target_sources(ed2k_core PRIVATE src/core/hash.cpp)
target_sources(ed2k_core PRIVATE src/infra/category.cpp)
target_sources(ed2k_core PRIVATE src/infra/client_list.cpp)
target_sources(ed2k_core PRIVATE src/infra/chat_relay.cpp)
target_sources(ed2k_core PRIVATE src/infra/collection.cpp)
target_sources(ed2k_core PRIVATE src/infra/friend_list.cpp)
target_sources(ed2k_core PRIVATE src/infra/http_download.cpp)
target_sources(ed2k_core PRIVATE src/infra/tls_trust_store.cpp)
target_sources(ed2k_core PRIVATE src/infra/ip_filter.cpp)
target_sources(ed2k_core PRIVATE src/infra/preferences.cpp)
target_sources(ed2k_core PRIVATE src/infra/proxy.cpp)
target_sources(ed2k_core PRIVATE src/infra/scheduler.cpp)
target_sources(ed2k_core PRIVATE src/infra/statistics.cpp)
target_sources(ed2k_core PRIVATE src/codec/byte_io.cpp)
target_sources(ed2k_core PRIVATE src/codec/tag.cpp)
target_sources(ed2k_core PRIVATE src/hash/ed2k_hasher.cpp)
target_sources(ed2k_core PRIVATE src/hash/aich_hasher.cpp)
target_sources(ed2k_core PRIVATE src/link/ed2k_link.cpp)
target_sources(ed2k_core PRIVATE src/metfile/server_met.cpp)
target_sources(ed2k_core PRIVATE src/metfile/known_part_met.cpp)
target_sources(ed2k_core PRIVATE src/share/client_credits.cpp)
target_sources(ed2k_core PRIVATE src/share/known_file.cpp)
target_sources(ed2k_core PRIVATE src/share/upload_queue.cpp)
target_sources(ed2k_core PRIVATE src/share/upload_session.cpp)
target_sources(ed2k_core PRIVATE src/share/upload_throttler.cpp)
target_sources(ed2k_core PRIVATE src/util/log.cpp)
target_sources(ed2k_core PRIVATE src/util/diag.cpp)
target_sources(ed2k_core PRIVATE src/net/framing.cpp)
target_sources(ed2k_core PRIVATE src/net/inflate.cpp)
target_sources(ed2k_core PRIVATE src/net/runtime.cpp)
target_sources(ed2k_core PRIVATE src/net/connection.cpp)
target_sources(ed2k_core PRIVATE src/net/udp_framing.cpp)
target_sources(ed2k_core PRIVATE src/net/udp_socket.cpp)
target_sources(ed2k_core PRIVATE src/net/udp_obfuscation.cpp)
target_sources(ed2k_core PRIVATE src/net/encrypted_stream_socket.cpp)
target_sources(ed2k_core PRIVATE src/server/search_query.cpp)
target_sources(ed2k_core PRIVATE src/server/messages.cpp)
target_sources(ed2k_core PRIVATE src/server/udp_messages.cpp)
target_sources(ed2k_core PRIVATE src/server/connection.cpp)
target_sources(ed2k_core PRIVATE src/server/udp_connection.cpp)
target_sources(ed2k_core PRIVATE src/peer/c2c_messages.cpp)
target_sources(ed2k_core PRIVATE src/peer/c2c_connection.cpp)
target_sources(ed2k_core PRIVATE src/peer/inbound_listener.cpp)
target_sources(ed2k_core PRIVATE src/peer/peer_reask.cpp)
target_sources(ed2k_core PRIVATE src/download/part_file.cpp)
target_sources(ed2k_core PRIVATE src/download/block_allocator.cpp)
target_sources(ed2k_core PRIVATE src/download/aich_checker.cpp)
target_sources(ed2k_core PRIVATE src/download/download.cpp)
target_sources(ed2k_core PRIVATE src/app/server_session.cpp)
target_sources(ed2k_core PRIVATE src/kad/kad_id.cpp)
target_sources(ed2k_core PRIVATE src/kad/routing_table.cpp)
target_sources(ed2k_core PRIVATE src/kad/nodes_dat.cpp)
target_sources(ed2k_core PRIVATE src/kad/keywords.cpp)
target_sources(ed2k_core PRIVATE src/kad/messages.cpp)
target_sources(ed2k_core PRIVATE src/kad/udp_crypto.cpp)
target_sources(ed2k_core PRIVATE src/kad/indexed.cpp)
target_sources(ed2k_core PRIVATE src/kad/network.cpp)
target_sources(ed2k_core PRIVATE src/session/session.cpp)

add_executable(ed2k-tool apps/cli/main.cpp)
target_link_libraries(ed2k-tool PRIVATE ed2k_core)

# --- 安装/打包 (R0-5) ---
# 交付形态: 可嵌入静态库 ed2k_core + CLI ed2k-tool + 公共头 include/ed2k/
set(ED2K_INSTALL_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake/ed2k")
configure_package_config_file(
  cmake/ed2kConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/ed2kConfig.cmake
  INSTALL_DESTINATION ${ED2K_INSTALL_CMAKEDIR})
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/ed2kConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion)

install(TARGETS ed2k_core ed2k-tool
  EXPORT ed2kTargets
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/ed2k
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  FILES_MATCHING PATTERN "*.hpp"
  PATTERN "version.hpp.in" EXCLUDE)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/include/ed2k/version.hpp
  ${CMAKE_CURRENT_BINARY_DIR}/include/ed2k/export.hpp
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ed2k)
install(EXPORT ed2kTargets
  FILE ed2kTargets.cmake
  NAMESPACE ed2k::
  DESTINATION ${ED2K_INSTALL_CMAKEDIR})
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/ed2kConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/ed2kConfigVersion.cmake
  DESTINATION ${ED2K_INSTALL_CMAKEDIR})
configure_file(cmake/ed2k.pc.in ${CMAKE_CURRENT_BINARY_DIR}/ed2k.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/ed2k.pc
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

if(ED2K_BUILD_TESTS)
  enable_testing()
  find_package(GTest CONFIG REQUIRED)
  add_executable(ed2k_tests tests/smoke_test.cpp tests/error_test.cpp tests/diag_test.cpp tests/md4_test.cpp tests/md5_test.cpp tests/rc4_test.cpp tests/sha1_test.cpp tests/core_hash_test.cpp tests/api_pimpl_test.cpp tests/ip_filter_test.cpp tests/preferences_test.cpp tests/statistics_test.cpp tests/category_test.cpp tests/friend_client_list_test.cpp tests/proxy_test.cpp tests/http_download_test.cpp tests/collection_test.cpp tests/scheduler_chat_test.cpp tests/byte_io_test.cpp tests/tag_test.cpp tests/ed2k_hasher_test.cpp tests/aich_hasher_test.cpp tests/ed2k_link_test.cpp tests/server_met_test.cpp tests/known_part_met_test.cpp tests/share_known_file_test.cpp tests/upload_queue_test.cpp tests/upload_throttler_test.cpp tests/client_credits_test.cpp tests/cli_smoke_test.cpp tests/net_smoke_test.cpp tests/framing_test.cpp tests/runtime_test.cpp tests/mock_peer.cpp tests/connection_test.cpp tests/encrypted_stream_socket_test.cpp tests/search_query_test.cpp tests/server_messages_test.cpp tests/mock_server.cpp tests/server_connection_test.cpp tests/udp_framing_test.cpp tests/udp_messages_test.cpp tests/udp_obfuscation_test.cpp tests/udp_socket_test.cpp tests/mock_udp_server.cpp tests/udp_connection_test.cpp tests/c2c_messages_test.cpp tests/c2c_connection_test.cpp tests/peer_reask_test.cpp tests/file_request_ledger_test.cpp tests/upload_session_test.cpp tests/part_file_test.cpp tests/block_allocator_test.cpp tests/aich_checker_test.cpp tests/download_test.cpp tests/app_session_test.cpp tests/app_download_test.cpp tests/download_progress_test.cpp tests/live_server_test.cpp tests/live_download_test.cpp tests/live_upload_test.cpp tests/live_kad_test.cpp tests/live_obfuscation_test.cpp tests/inbound_listener_test.cpp tests/kad_id_test.cpp tests/kad_routing_test.cpp tests/kad_nodes_dat_test.cpp tests/kad_keywords_test.cpp tests/kad_messages_test.cpp tests/kad_indexed_test.cpp tests/kad_udp_crypto_test.cpp tests/kad_network_test.cpp tests/session_test.cpp tests/session_server_test.cpp tests/session_kad_test.cpp tests/session_share_test.cpp)
  target_link_libraries(ed2k_tests PRIVATE ed2k_core GTest::gtest GTest::gtest_main ZLIB::ZLIB OpenSSL::SSL OpenSSL::Crypto)
  target_include_directories(ed2k_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  if(MSVC)
    # download_test.cpp 的节数已经撞上 COFF 目标文件上限(C1128): 每个 TEST 宏都会生成独立的
    # 静态注册对象 + 若干协程帧, 单个 .obj 的节数只增不减。/bigobj 只放宽这个上限, 不改变
    # 代码生成, 对其它平台无影响(仅 MSVC 有此限制)。
    target_compile_options(ed2k_tests PRIVATE /bigobj)
  endif()
  # Repository TLS credentials are test-only and must never be used in production.
  target_compile_definitions(ed2k_tests PRIVATE ED2K_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
  include(GoogleTest)
  gtest_discover_tests(ed2k_tests)
endif()
