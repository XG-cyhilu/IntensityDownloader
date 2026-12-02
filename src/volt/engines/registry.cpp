// SPDX-License-Identifier: AGPL-3.0-only

#include "volt/engines/registry.h"

#include <windows.h>

#include "volt/dispatch/dispatcher.h"
#include "volt/engines/aria2/aria2_engine.h"
#include "volt/engines/bt/bt_engine.h"
#include "volt/engines/gdl/gdl_engine.h"
#include "volt/engines/got/got_engine.h"
#include "volt/engines/hydra/hydra_engine.h"
#ifdef INTSDL_WITH_ED2K
#include "volt/engines/ed2k/ed2k_engine.h"
#endif
#include "volt/engines/zoe/zoe_engine.h"

namespace volt::engines {

namespace {


bool FileExists(const std::wstring& path) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

}  // namespace

int RegisterBuiltinEngines(Dispatcher& dispatcher, const EngineLaunchOptions& options) {
    int count = 0;

    // Zoe 编进 exe，无外部依赖
    dispatcher.Register(std::make_shared<ZoeEngine>());
    ++count;

    const std::wstring& dir = options.runtimeDir;

    std::wstring aria2c = dir;
    if (!aria2c.empty() && aria2c.back() != L'\\') aria2c.push_back(L'\\');
    aria2c += L"aria2c.exe";
    if (FileExists(aria2c)) {
        auto engine = std::make_shared<Aria2Engine>(aria2c, options.defaultDir);
        dispatcher.Register(engine);
        ++count;
    }

    std::wstring hydra = dir;
    if (!hydra.empty() && hydra.back() != L'\\') hydra.push_back(L'\\');
    hydra += L"hydra.dll";
    if (FileExists(hydra)) {
        auto engine = std::make_shared<HydraEngine>(hydra, options.defaultDir);
        if (engine->Ready()) {
            dispatcher.Register(engine);
            ++count;
        }
    }

    std::wstring got = dir;
    if (!got.empty() && got.back() != L'\\') got.push_back(L'\\');
    got += L"got.exe";
    if (FileExists(got)) {
        dispatcher.Register(std::make_shared<GotEngine>(got, options.defaultDir));
        ++count;
    }

    std::wstring gdl = dir;
    if (!gdl.empty() && gdl.back() != L'\\') gdl.push_back(L'\\');
    gdl += L"gdl.exe";
    if (FileExists(gdl)) {
        dispatcher.Register(std::make_shared<GdlEngine>(gdl, options.defaultDir));
        ++count;
    }

    std::wstring bt = dir;
    if (!bt.empty() && bt.back() != L'\\') bt.push_back(L'\\');
    bt += L"bt-agent.exe";
    if (FileExists(bt)) {
        std::wstring btState = options.stateDir;
        if (!btState.empty() && btState.back() != L'\\') btState.push_back(L'\\');
        btState += L"bt";
        dispatcher.Register(std::make_shared<BtEngine>(bt, btState, options.defaultDir));
        ++count;
    }

#ifdef INTSDL_WITH_ED2K
    {
        std::wstring ed2kData = options.stateDir;
        if (!ed2kData.empty() && ed2kData.back() != L'\\') ed2kData.push_back(L'\\');
        ed2kData += L"ed2k";
        ::CreateDirectoryW(ed2kData.c_str(), nullptr);

        auto engine = std::make_shared<Ed2kEngine>(ed2kData, options.defaultDir);
        if (engine->Ready()) {
            dispatcher.Register(engine);
            ++count;
        }
    }
#endif

    return count;
}

}  // namespace volt::engines
