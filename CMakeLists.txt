cmake_minimum_required(VERSION 3.24)
project(IntensityDownloader LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MSVC)
  add_compile_options(/utf-8 /MP)
endif()
add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)

set(XGCORE_ROOT "D:/XGstudio/cpploclib" CACHE PATH "XGStudio-cpp-Core 源码根目录")

set(XGZIP_BUILD_DEMO OFF CACHE BOOL "" FORCE)
set(XGFS_BUILD_DEMO OFF CACHE BOOL "" FORCE)
set(XGCFG_BUILD_DEMO OFF CACHE BOOL "" FORCE)
set(XGLOG_BUILD_DEMO OFF CACHE BOOL "" FORCE)
set(XGNET_BUILD_DEMO OFF CACHE BOOL "" FORCE)
set(XGPROC_BUILD_DEMO OFF CACHE BOOL "" FORCE)

add_subdirectory("${XGCORE_ROOT}/modZip"  "${CMAKE_BINARY_DIR}/xcore/zip"  EXCLUDE_FROM_ALL)
add_subdirectory("${XGCORE_ROOT}/modFs"   "${CMAKE_BINARY_DIR}/xcore/fs"   EXCLUDE_FROM_ALL)
add_subdirectory("${XGCORE_ROOT}/modCfg"  "${CMAKE_BINARY_DIR}/xcore/cfg"  EXCLUDE_FROM_ALL)
add_subdirectory("${XGCORE_ROOT}/modProc" "${CMAKE_BINARY_DIR}/xcore/proc" EXCLUDE_FROM_ALL)
add_subdirectory("${XGCORE_ROOT}/modNet"  "${CMAKE_BINARY_DIR}/xcore/net"  EXCLUDE_FROM_ALL)

add_library(volt_core STATIC
  src/volt/dispatch/dispatcher.cpp
)
target_include_directories(volt_core PUBLIC src)

add_executable(volt_smoke tests/smoke.cpp)
target_link_libraries(volt_smoke PRIVATE volt_core)
set_target_properties(volt_smoke PROPERTIES OUTPUT_NAME volt-smoke)

add_library(ints_boot STATIC
  src/app/boot.cpp
)
target_include_directories(ints_boot PUBLIC src)
target_link_libraries(ints_boot PUBLIC xgzip xgfs xgcfg advapi32)
target_link_libraries(ints_boot PRIVATE user32)

set(ZOE_ROOT "${CMAKE_SOURCE_DIR}/third_party/zoe" CACHE PATH "Zoe 源码根目录")
set(ZOE_LIB "${CMAKE_SOURCE_DIR}/build/zoe/lib/Release/zoe-static.lib" CACHE FILEPATH "已编译的 zoe-static.lib")
set(CURL_LIB "${XGCORE_ROOT}/modDownload/.deps/curl-install/lib/libcurl.lib" CACHE FILEPATH "静态 libcurl")

set(HYDRA_ROOT "${CMAKE_SOURCE_DIR}/third_party/hydra/prebuilt/libhydra-1.0.0-x86_64-pc-windows-msvc" CACHE PATH "libhydra 预编译包目录")

add_library(volt_engines STATIC
  src/volt/engines/zoe/zoe_engine.cpp
  src/volt/engines/aria2/aria2_engine.cpp
  src/volt/engines/hydra/hydra_engine.cpp
  src/volt/engines/process/process_engine.cpp
  src/volt/engines/got/got_engine.cpp
  src/volt/engines/gdl/gdl_engine.cpp
  src/volt/engines/bt/bt_engine.cpp
  src/volt/engines/registry.cpp
)
target_include_directories(volt_engines PUBLIC src "${ZOE_ROOT}/include" "${HYDRA_ROOT}/include")
target_compile_definitions(volt_engines PUBLIC ZOE_STATIC)
target_link_libraries(volt_engines PUBLIC volt_core xgnet xgproc xgcfg)
target_link_libraries(volt_engines PRIVATE "${ZOE_LIB}" "${CURL_LIB}" ws2_32 crypt32)

# ed2k：用 /MD 静态三元组单独编一份 ed2k_core.lib，再链进来
set(ED2K_ROOT "${CMAKE_SOURCE_DIR}/third_party/ed2k-engine-cpp" CACHE PATH "ed2k 源码根目录")
set(ED2K_STAGE "${CMAKE_SOURCE_DIR}/build/ed2k-md" CACHE PATH "ed2k /MD 构建目录")
set(VCPKG_MD_ROOT "D:/dev/vcpkg/installed/x64-windows-static-md" CACHE PATH "vcpkg static-md 安装目录")
if(EXISTS "${ED2K_STAGE}/Release/ed2k_core.lib")
  target_sources(volt_engines PRIVATE src/volt/engines/ed2k/ed2k_engine.cpp)
  target_include_directories(volt_engines PUBLIC
    "${ED2K_ROOT}/include"
    "${ED2K_STAGE}/include"
    "${VCPKG_MD_ROOT}/include")
  target_compile_definitions(volt_engines PUBLIC INTSDL_WITH_ED2K ED2K_STATIC_DEFINE _WIN32_WINNT=0x0A00)
  target_link_libraries(volt_engines PRIVATE
    "${ED2K_STAGE}/Release/ed2k_core.lib"
    "${VCPKG_MD_ROOT}/lib/spdlog.lib"
    "${VCPKG_MD_ROOT}/lib/fmt.lib"
    "${VCPKG_MD_ROOT}/lib/libzs.lib"
    "${VCPKG_MD_ROOT}/lib/libssl.lib"
    "${VCPKG_MD_ROOT}/lib/libcrypto.lib"
    ws2_32 crypt32 bcrypt)
endif()

add_executable(engine_smoke tests/engine_smoke.cpp)
target_link_libraries(engine_smoke PRIVATE volt_engines volt_core xgnet xgproc xgcfg xgfs xgzip)
set_target_properties(engine_smoke PROPERTIES OUTPUT_NAME engine-smoke)

add_executable(engine_more_smoke tests/engine_more_smoke.cpp)
target_link_libraries(engine_more_smoke PRIVATE volt_engines volt_core xgnet xgproc xgcfg xgfs xgzip)
set_target_properties(engine_more_smoke PROPERTIES OUTPUT_NAME engine-more-smoke)

add_executable(engine_bt_smoke tests/engine_bt_smoke.cpp)
target_link_libraries(engine_bt_smoke PRIVATE volt_engines volt_core xgnet xgproc xgcfg xgfs xgzip)
set_target_properties(engine_bt_smoke PROPERTIES OUTPUT_NAME engine-bt-smoke)

add_executable(boot_smoke tests/boot_smoke.cpp)
target_link_libraries(boot_smoke PRIVATE ints_boot xgzip xgfs xgcfg user32 advapi32)
set_target_properties(boot_smoke PROPERTIES OUTPUT_NAME boot-smoke)

# 内嵌运行时：提供 payload.zip 与 manifest.json 时打进 exe 资源
set(INTSDL_PAYLOAD_ZIP "" CACHE FILEPATH "要内嵌的 runtime payload.zip")
set(INTSDL_PAYLOAD_MANIFEST "" CACHE FILEPATH "与 payload 对应的 manifest.json")

if(EXISTS "${INTSDL_PAYLOAD_ZIP}" AND EXISTS "${INTSDL_PAYLOAD_MANIFEST}")
  file(TO_CMAKE_PATH "${INTSDL_PAYLOAD_ZIP}" _payload_native)
  file(TO_CMAKE_PATH "${INTSDL_PAYLOAD_MANIFEST}" _manifest_native)
  configure_file("${CMAKE_SOURCE_DIR}/res/payload.rc.in"
                 "${CMAKE_BINARY_DIR}/generated/payload.rc" @ONLY)
  set(INTSDL_RC "${CMAKE_BINARY_DIR}/generated/payload.rc")
endif()

set(WEBVIEW2_ROOT "${CMAKE_SOURCE_DIR}/third_party/webview2" CACHE PATH "WebView2 SDK 目录")

add_library(ints_webview STATIC
  src/app/webview_host.cpp
)
target_include_directories(ints_webview PUBLIC src "${WEBVIEW2_ROOT}/include")
target_link_libraries(ints_webview PUBLIC "${WEBVIEW2_ROOT}/lib/x64/WebView2Loader.dll.lib")

add_executable(ints-dl WIN32
  src/app/main.cpp
  ${INTSDL_RC}
)
target_link_libraries(ints-dl PRIVATE ints_boot volt_core volt_engines ints_webview xgnet xgproc xgcfg dwmapi user32 advapi32)
# WebView2Loader.dll 不打在 exe 旁边，改为延迟加载，运行时从 .ints-dl\runtime 取
target_link_options(ints-dl PRIVATE "/DELAYLOAD:WebView2Loader.dll")
target_link_libraries(ints-dl PRIVATE delayimp)

add_custom_command(TARGET ints-dl POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          "${WEBVIEW2_ROOT}/lib/x64/WebView2Loader.dll"
          "$<TARGET_FILE_DIR:ints-dl>"
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          "${CMAKE_SOURCE_DIR}/src/frontend"
          "$<TARGET_FILE_DIR:ints-dl>/frontend")

# 便携布局：引擎二进制先进 .ints-dl\runtime（打包 payload.zip 前也可以直接跑）
set(INTSDL_ENGINE_FILES
    "${HYDRA_ROOT}/lib/hydra.dll"
    "${CMAKE_SOURCE_DIR}/third_party/aria2/bin/aria2c.exe"
    "${CMAKE_SOURCE_DIR}/build/bin/got.exe"
    "${CMAKE_SOURCE_DIR}/build/bin/gdl.exe"
    "${CMAKE_SOURCE_DIR}/build/bin/bt-agent.exe")
foreach(engine_file IN LISTS INTSDL_ENGINE_FILES)
  if(EXISTS "${engine_file}")
    add_custom_command(TARGET ints-dl POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:ints-dl>/.ints-dl/runtime"
      COMMAND ${CMAKE_COMMAND} -E copy_if_different "${engine_file}"
              "$<TARGET_FILE_DIR:ints-dl>/.ints-dl/runtime/")
  endif()
endforeach()

