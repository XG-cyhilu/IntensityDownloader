// SPDX-License-Identifier: AGPL-3.0-only

#include <cstdio>
#include <iostream>

#include "volt/dispatch/dispatcher.h"
#include "volt/engines/IEngine.h"

namespace {

class MockEngine final : public volt::IEngine {
public:
    MockEngine(volt::EngineId id, const volt::Capability& cap) : id_(id), cap_(cap) {}

    volt::EngineId id() const override { return id_; }
    std::string name() const override { return "mock"; }
    const volt::Capability& capability() const override { return cap_; }

    bool CanHandle(const volt::Request& request) const override {
        return request.source.rfind("http", 0) == 0 && cap_.http;
    }

    bool Submit(const volt::Request& request, volt::JobId& jobIdOut) override {
        jobIdOut = next_++;
        std::cout << "  mock accepted: " << request.id << " -> " << request.source
                  << " (splits=" << request.splits << " conns=" << request.connections << ")\n";
        return true;
    }

    bool Pause(volt::JobId) override { return true; }
    bool Resume(volt::JobId) override { return true; }
    bool Cancel(volt::JobId) override { return true; }
    bool Remove(volt::JobId) override { return true; }

    bool Snapshot(volt::JobId, volt::JobSnapshot& out) override {
        out.state = volt::JobState::Done;
        return true;
    }

    void SetEventSink(volt::EventSink sink) override { sink_ = std::move(sink); }
    void Shutdown() override {}

private:
    volt::EngineId id_;
    volt::Capability cap_;
    volt::JobId next_ = 1;
    volt::EventSink sink_;
};

volt::Request MakeRequest(const std::string& id, const std::string& src,
                          bool autoPick, volt::EngineId preferred,
                          int splits, int connections) {
    volt::Request request;
    request.id = id;
    request.source = src;
    request.autoPick = autoPick;
    request.preferred = preferred;
    request.splits = splits;
    request.connections = connections;
    request.targetDir = L".ints-dl\\ints.dl.downloads";
    return request;
}

}  // namespace

int main() {
    volt::Dispatcher dispatcher;

    volt::Capability ariaCap;
    ariaCap.http = true;
    ariaCap.https = true;
    ariaCap.ftp = true;
    ariaCap.range = true;
    ariaCap.resume = true;
    ariaCap.rateLimit = true;
    ariaCap.maxConnections = 16;
    ariaCap.maxSplits = 64;

    volt::Capability zoeCap;
    zoeCap.http = true;
    zoeCap.https = true;
    zoeCap.ftp = true;
    zoeCap.range = true;
    zoeCap.resume = true;
    zoeCap.rateLimit = true;
    zoeCap.maxConnections = 32;
    zoeCap.maxSplits = 32;

    dispatcher.Register(std::make_shared<MockEngine>(volt::EngineId::Aria2, ariaCap));
    dispatcher.Register(std::make_shared<MockEngine>(volt::EngineId::Zoe, zoeCap));

    std::cout << "available engines:";
    for (auto id : dispatcher.Available()) std::cout << ' ' << static_cast<int>(id);
    std::cout << "\n";

    std::cout << "[1] auto pick, http, splits=64\n";
    auto r1 = dispatcher.Submit(MakeRequest("job-1", "https://example.com/a.bin", true, volt::EngineId::Zoe, 64, 16));
    std::cout << "    -> ok=" << r1.ok << " engine=" << static_cast<int>(r1.engine)
              << " code=" << r1.code << " msg=" << r1.message << "\n";

    std::cout << "[2] force zoe, splits=64 (zoe max 32)\n";
    auto r2 = dispatcher.Submit(MakeRequest("job-2", "https://example.com/b.bin", false, volt::EngineId::Zoe, 64, 16));
    std::cout << "    -> ok=" << r2.ok << " engine=" << static_cast<int>(r2.engine)
              << " code=" << r2.code << " msg=" << r2.message << "\n";

    std::cout << "[3] ed2k link (no engine)\n";
    auto r3 = dispatcher.Submit(MakeRequest("job-3", "ed2k://|file|x.avi|123|ABCDEF|/", true, volt::EngineId::Zoe, 0, 0));
    std::cout << "    -> ok=" << r3.ok << " code=" << r3.code << " msg=" << r3.message << "\n";

    dispatcher.Shutdown();
    return (r1.ok && !r2.ok && !r3.ok) ? 0 : 1;
}
