# 第三方组件与许可

本项目本体为 **AGPL-3.0-only**。`third_party/` 下各目录保留其原始许可证文件，未改动授权条款；
下列组件均为独立上游项目，修改处已在备注中注明。

| 目录 | 组件 | 许可证 | 上游 | 备注 |
| --- | --- | --- | --- | --- |
| `third_party/aria2/` | aria2 1.37.0（Windows 预编译发行包） | GPL-2.0 | https://github.com/aria2/aria2 | 以独立子进程调用，未链接；`COPYING` 随包保留 |
| `third_party/zoe/` | Zoe | MIT | https://github.com/winsoft666/zoe | 静态库 |
| `third_party/hydra/` | libhydra 1.0.0 | GPL-3.0 | https://github.com/ja7ad/hydra | 动态加载；含官方预编译包 |
| `third_party/gdl/` | gdl | MIT | https://github.com/forest6511/gdl | 子进程 |
| `third_party/got/` | got | MIT | https://github.com/melbahja/got | 子进程；本仓库对其 `cmd/got/main.go` 做了进度输出补丁 |
| `third_party/torrent/` | anacrolix/torrent | MPL-2.0 | https://github.com/anacrolix/torrent | 由 `third_party/bt-agent` 以 Go module replace 引用 |
| `third_party/ed2k-engine-cpp/` | ed2k-engine-cpp | MIT | https://github.com/cool2528/ed2k | 静态库 |
| `third_party/webview2/` | WebView2 SDK 1.0.4370.26 | Microsoft SDK 许可 | https://developer.microsoft.com/microsoft-edge/webview2/ | 头文件与 Loader，按 SDK 许可随附 |
| `third_party/bt-agent/` | bt-agent（本项目自写） | AGPL-3.0-only | 本仓库 | Go 侧 BT 代理 |

`third_party/GDownload/`、`third_party/go-bt/` 不参与构建，未入库。
