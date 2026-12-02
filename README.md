# Intensity Downloader

多引擎下载器，Windows 桌面端。架构代号 **Volt**，可执行文件 `ints-dl.exe`。

界面用 WebView2 承载原生 HTML/CSS/JS，核心是 C++20 的多引擎调度层：所有引擎实现同一个 `IEngine` 抽象，接收统一的 `Request`、吐出统一的 `Event`。

## 引擎

| 引擎 | 实现方式 | 状态 |
| --- | --- | --- |
| Zoe | 直接编进主程序（静态库） | 可用 |
| aria2 | `aria2c.exe` 子进程 + RPC 轮询 | 可用 |
| Hydra | `hydra.dll` 动态加载（C ABI） | 可用 |
| got | `got.exe` 子进程 | 可用 |
| gdl | `gdl.exe` 子进程 | 可用 |
| anacrolix-bt | `bt-agent.exe`（Go + anacrolix/torrent，MPL-2.0），JSON 进度行 | HTTP webseed 实测通过，magnet 待真机验证 |
| ed2k | `ed2k_core.lib` 静态链接（`x64-windows-static-md`） | 会话创建通过，真实下载待验证 |

进程型引擎共用 `ProcessEngine` 骨架：一条命令、一个子进程、300ms 监视循环；能自己报进度的（BT）走 `SelfReportsProgress`，其余按落盘文件大小推算。

## 目录

```
src/app/          宿主：启动自检、WebView2 窗口、消息循环
src/volt/         核心：模型、调度器、引擎实现、工具
src/frontend/     WebView2 页面（Fluent 2 设计令牌）
tests/            冒烟测试（启动 / 引擎 / BT）
docs/             协议与设计备忘
third_party/      第三方源码（已入库，许可见 third_party/NOTICE.md）
```

便携布局：`ints-dl.exe` 同级放 `.ints-dl/{runtime,logs,ints.dl.downloads,state}`，配置 `ints.dl.config.json` 也在 `.ints-dl` 下。引擎二进制放 `.ints-dl/runtime`，启动时按实际存在的文件注册。

## 构建

依赖：Visual Studio 2022（C++20）、CMake 3.31+、XGStudio-cpp-Core（`XGCORE_ROOT` 指向 `cpploclib`）。

```powershell
cmake -S . -B build/core -G "Visual Studio 17 2022" -A x64
cmake --build build/core --config Release --target ints-dl
```

### 单 exe 分发

运行时可执行文件（aria2c、got、gdl、bt-agent、hydra.dll、WebView2Loader.dll）和前端一起打进
`payload.zip`，再由 CMake 作为资源嵌入 `ints-dl.exe`：

```powershell
pwsh tools/make_payload.ps1
cmake -S . -B build/core -G "Visual Studio 17 2022" -A x64 `
  -DINTSDL_PAYLOAD_ZIP=build/payload/payload.zip `
  -DINTSDL_PAYLOAD_MANIFEST=build/payload/manifest.json
cmake --build build/core --config Release --target ints-dl
```

发布时只需要 `build/core/Release/ints-dl.exe` 一个文件；首次运行把 payload 解到
`.ints-dl/runtime`（带清单 CRC 校验，升级后自动替换），之后启动直接复用。WebView2Loader
走延迟加载，从 runtime 目录取，所以 exe 旁边不需要任何 DLL。目标机仍需装有 WebView2 Runtime
（Win10/11 一般随 Edge 自带）。

第三方源码随仓库提供（各自保留原许可证，清单见 `third_party/NOTICE.md`），只需编出二进制：

- `third_party/zoe` → 编出 `build/zoe/lib/Release/zoe-static.lib`
- `third_party/aria2` → `aria2c.exe`
- `third_party/hydra/prebuilt/libhydra-1.0.0-x86_64-pc-windows-msvc` → `hydra.dll`
- `third_party/got`、`third_party/gdl` → 各自 `go build` 出 `build/bin/*.exe`；got 的 `cmd/got/main.go` 已带进度补丁（stdout 输出机器可读进度，人看的进度条走 stderr）
- `third_party/torrent`（anacrolix/torrent）→ `third_party/bt-agent` 用 `replace` 指向它，`go build -o build/bin/bt-agent.exe ./cmd/bt-agent`
- `third_party/ed2k-engine-cpp` → 用 vcpkg `x64-windows-static-md` 三元组编 `ed2k_core.lib` 到 `build/ed2k-md/Release/`

可选引擎缺少产物时会被自动跳过，不影响主程序启动。

## 测试

```powershell
build\core\Release\engine-smoke.exe     # zoe + aria2
build\core\Release\engine-more-smoke.exe <runtimeDir> <targetDir>
build\core\Release\engine-bt-smoke.exe <runtimeDir> <targetDir> <torrentPath>
```

## 许可

GNU Affero General Public License v3.0，见 [LICENSE](LICENSE)。第三方依赖各自保留原许可（例如 anacrolix/torrent 为 MPL-2.0，与 AGPL-3.0 兼容）。
