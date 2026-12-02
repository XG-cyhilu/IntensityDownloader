# 协议对齐工作进度(可恢复交接单)

> 这份文件的存在理由:整个对齐工作跨多个批次、每批都是多 agent 并行,会话一旦断开,
> 没有它就只能靠 git log 反推。**每批收工后必须更新本文件**。

**目标**:按 `docs/GAP_AUDIT_vs_aria2-next.md` 的审计结论修复自研引擎,对齐 eMule/aMule 线协议。
**分支**:第七批已全部合入 `main`(tag `v2.12.0` / `v2.12.1`)
**最后更新**:2026-07-28,第七批(CI 挂死 + 多服务器搜索)

---

## 用户交代的、尚未执行的事项

1. **每批完成后**:工作分支合并进 `main`,然后推送远程(含 tag)。
2. **推送前必须验证 `D:\workspace\GDownload` 能完整跑通**改动后的引擎(见下方"GDownload 验证配方")。
3. **源码注释里不得出现 aria2-next**(含它的文件名 `Ed2kCommand.cc` / `ed2k_policy.cc` / `Ed2kKadState.cc` 等)。
   `src/ include/ tests/ apps/` 现已**清零**(`grep -rl aria2 src/ include/ tests/ apps/` 无输出);
   `docs/` 不受此限。
   做法:**删引用、留论据** —— 改写成 eMule/aMule 的对应位置(多数注释本来就同时引了两边),
   没有 eMule 侧对照的就只陈述行为理由。
   **每批收工前 grep 一次**:第七批我自己新写的注释又带进来 3 处,顺手就会复发。
   **派 agent 时要在 prompt 里就写死这条**,避免边清边生。
4. 提交信息一律**不加** `Claude-Session` 尾行。

---

## 批次状态

| 批次 | 提交 | 规模 | 测试 | 状态 |
|---|---|---|---|---|
| 第一批 协议叶子 | `4b873ee` | 27 文件 | 755/755 | ✅ |
| 第二批 传输与源策略 | `b6e7572` | 12 文件 | 787/787 | ✅ |
| 第三批 领槽与接线 | 见 git log | 35 文件 | 821/821 | ✅ |
| 第四批 闭环+剩余 P1 | `854dc64` | 39 文件 | 854/854 | ✅ |
| 第五批 收接缝 | `3979a15` | 27 文件 | 866/866 | ✅ |
| 核账 | `a49754c` 内 | `docs/ALIGN_RECONCILE.md` | — | ✅ |
| 第六批 收核账 P1 | `a49754c` | 26 文件 | 885/885 | ✅ |
| 第七批 CI 挂死 + 多服务器搜索 | `a0709df` `9cf056c` | 见下 | 913/913 | ✅ |

**核账结论**(122 条逐条对代码):P0 **5/5 闭合**;P1 闭合 20/29;总计 fixed 73 / partial 13 / open 36。

---

## 第七批:CI 挂死 + 多服务器搜索

### 起因

用户报"同样的关键词、同样的服务器,MotrixNext(= aria2-next)能搜到,GDownload 搜不到"。

### 排查结论(用 MotrixNext 自带的 aria2c 做对照,不靠推断)

1. **只搜一台 vs 搜全部**。`login_with_rotation` 是"并行竞速、首个成功者胜出、其余全部取消"
   (`src/app/server_session.cpp:136-139`),`search()` 只跑在那一条连接上。aria2 一次搜索
   **同时连全部 8 台**各搜各的再合并(其日志同一秒发起 CUID#11~#18)。
   实测(`ed2k-tool --diag:debug session-search ubuntu`,8 台 server.met):

   | 服务器 | 条数 |
   |---|---|
   | 已登录那台(ed2k-rust,最快 3~5s) | 52 |
   | 45.87.41.16 | 41 |
   | 91.208.162.182 | 89 |
   | 213.141.198.207 | 132 |
   | 91.208.162.87 / 77.42.68.79 / 176.123.5.89 / 85.121.5.137 | 各 153 |
   | **去重并集** | **724** |

   即改动前只拿到 **7%**。且丢的不是随机一份:竞速赢的恒定是登录最快那台,而慢 5~10 秒的
   lugdunum 那组恰好索引最大。

2. **"v2ray" 这个关键词现在两边都是 0**,不是引擎缺陷。服务器索引 = 当前在线客户端的分享
   文件;10:53 aria2 拿到的 2 条,11:25 它自己再搜也是 0。开/关 Kad 各跑一次都是 0,且两次
   日志都在反复 `Queued ED2K Kad bootstrap to 10 router node(s)` —— Kad 从没起来过,所以那
   2 条确实来自服务器。

3. **UDP 全局搜索走不通**。`UdpServerConnection::global_search` 此前**零调用方**;接上后实测
   8 台对 GLOBSEARCHREQ2 全部零应答(同样的 UDP 端口 `sources-udp` 是通的,265~363ms),
   lugdunum 普遍关了它。所以多服务器搜索只能走 TCP。用 `ed2k-tool search-udp` 可复现。

### 一个必须记住的排查陷阱

**用"单服务器 met 文件"做隔离是无效的**:`build_targets`(`src/app/server_session.cpp:36`)在
met 之后还会追加 `fallback_servers()`,`login_with_rotation` 竞速首批 8 台 —— 所以给它一份只
含一台的 met,它照样会连上内建 fallback 并可能赢在那里。我因此一度得出"每台都只有 46 条、
并集 84 条"的错误数字(8 次跑返回完全一致的条数就是征兆)。要真正隔离,得用不依赖引擎的裸协议
探针,或走 `session-search` 看逐台归因。

### 改动

- `SearchResultsEvent` 新增进 `SessionEvent` variant:`search()` 仍按原时机返回已登录那台的
  结果(首屏不变慢),其余服务器由后台并发登录后各搜一遍,新增条目(按 hash 去重)陆续追加。
  形态对齐 aria2-next 的渐进式结果集。开关 `SessionConfig::multi_server_search`(默认开)、
  扇出上限 `multi_server_search_fanout`(默认 8,超出部分记 diag 不静默截断)。
- GDownload 侧:`ed2k_download_manager.cxx` 的事件回调转发该事件并以 `append=true` 发布。
  UI 本来就按 `append` 走 `AppendItems`,一度以为无需改 UI —— **错了**,见下方"UI 联调
  查出的两个洞"。
- **Linux CI 挂死**(v2.11.0 起 `SessionSearch.SearchSurvivesSessionDestructionWhileAwaitingReply`
  被 ctest 120s 掐断):mock 的 `keep_alive` 在前一个读已拿到 EOF 之后又发起 `async_read`,
  Linux epoll 边沿触发下这个读永不完成(读到 0 字节那次让 asio 把 `try_speculative_[read]`
  置 false,之后只等一个再也不会来的 EPOLLET 边沿),`io_context` 排不干。修法是先做一次非阻塞
  读判定对端是否已关。实现从 8 个 test 文件的副本收进 `tests/mock_server.{hpp,cpp}`。
  已在 WSL 上用独立复现程序直接验证:旧实现 12s 超时杀掉,新实现 100ms 排干。
- `MockServer::serve` 加 `max_connections`(默认 1):`connect_server` 的竞速会对表里每一台都
  建一次连接,只 accept 一次的 mock 名额会被它用光。
- CLI:`main(int, char**)` 在 Windows 下拿到的是 ANSI(GBK)argv,中文关键词发出去是乱码、
  恒零结果(实测 `search ... 教程` 0 条,修后 19 条)。改为从宽字符命令行重建 UTF-8 argv +
  `SetConsoleOutputCP(CP_UTF8)`。GDownload 走 `toStdString()`(UTF-8),不受影响。
- 新增 `ed2k-tool search-udp` 与 `ed2k-tool session-search` 两个诊断命令。

### 第七批收尾状态(全部完成)

- 合并 `main`,打 tag `v2.12.0` 并推送;UI 联调后又出 `v2.12.1`(见下)。
- **CI 五个 job 全绿**(run 30331304118):ubuntu linux / linux-release、windows default /
  default-release、macos-release。连红三次的 Linux 挂死就此闭合。
- GDownload 验证:先用本地工作树覆盖 port 编过一遍,推送后改回 `vcpkg_from_github` +
  v2.12.0 的真实 SHA512,**再从 GitHub tag 重装 port 编了一遍**,零错误;启动实跑,登录服务器正常。
- 安装包已重打:`D:/workspace/GDownload/build-rel/release/GDownloader_windows_2.1.0.exe`(42.8MB)。
- GDownload 侧 8 个文件的改动**留在工作区未提交**(按用户"我一并更新 port"的交代)。

### UI 联调查出的两个洞(v2.12.1 + GDownload 侧)

引擎侧全对(日志里 `multi-server search: asked 7 -> 4 answered, 2 new item(s)` 一直在),
但界面一条不显示。两个洞都在**宿主**这边,而且只有真点一次 UI 才会暴露:

1. **追加批次被"防迟到守卫"全丢**。`ed2k_manager.cxx::OnSearchPayload` 开头是
   `if (!searching_) return;`,而首屏那条 payload 一到就把 `searching_` 复位成 false ——
   这道守卫是按"一次搜索只有一条 payload"写的,多服务器搜索一次会来多批,第二批起全被
   当成迟到结果丢弃。**征兆**:引擎日志有 `K new item(s)`,界面却是"没有结果"。
2. **首屏就复位状态 => 先闪"没有结果"**。首屏为空但其余服务器有货是常态(各服务器索引
   互相独立),一复位界面立刻下"没有结果"的结论,十几秒后结果又冒出来,看着像坏的。

修法:引入 `more` / `done` 两个 payload 字段。`more=true` = 后面还有批次,别复位;
`done=true` = 全部收尾,复位。判据**只看 `more`**,不能用 `append` —— "加载更多"送的也是
`append=true` 但它是终态,用 `append` 判断会让它转满 60s 超时。

这逼出引擎侧一个必须补的契约(v2.12.1):改动前只在"确实有别的服务器可问"时才起后台腿,
`server.met` 里只有一台的用户一个 `final` 都收不到,界面转满 60s 才报超时 —— 比不做多服务器
搜索还糟。现在保证 **`multi_server_search` 开着且 `search()` 成功返回 => 必有且仅有一个
`final`**,已写进 `session.hpp` 并加回归 `SessionSearch.FinalBatchIsEmittedEvenWithNoOtherServers`。

**教训**:引擎侧真网验证通过 ≠ 端到端可用。这两个洞都在宿主的事件消费层,
`session-search` 那套 CLI 验证完全看不到 —— 只要新增了"一次请求多次回调"的事件形态,
就必须真点一次 UI。

### 最终状态

- 引擎 `v2.12.1` 已推送;GDownload port 已指向它(SHA512 `6116339d...`)。
- 用户实测确认:搜索期间一直转圈,结束后结果一次出齐,不再闪"没有结果"。
- 安装包 14:36 重打:`D:/workspace/GDownload/build-rel/release/GDownloader_windows_2.1.0.exe`。
- GDownload 侧 9 个文件的改动**留在工作区未提交**(按用户"我一并更新 port"的交代)。

**下一批**:真网实测(单独一轮);剩余 ~33 条 P2/P3(见下方"剩余未做")。

---

## 编排上的教训(下次派活前先读这条)

**"造了原语没接线"在六批里出现了至少 6 次**:`.part` 分享整套只读入口有实现有测试、生产零调用;
`closest_to` 的收窄只修了 CLI/app 漏掉产品用的 Session 路径;TCP/Kad 取源节律只改了 supervisor
漏掉等待循环;`send_direct_callback_request` / `probe_external_udp_port` /
`SessionConfig::from_preferences` 三个新接口生产零调用方。

根因不是 agent 不用心,是**编排方式在制造它**:每个 agent 只能改自己的文件,而接线天然跨文件,
于是变成 CROSS-FILE 报告 —— **而 CROSS-FILE 没有任何机制保证被接**。接缝审查 agent 能*发现*它,
但发现之后仍然没人接。

**下次的做法**:接线本身要作为一个 agent 的职责,给它跨文件写权限,专门负责把上一轮所有
CROSS-FILE 落地;或者由主控自己接(跨文件的小改动,主控做比派出去快)。

**5 条 P0 全部闭环**:OFFERFILES 线格式、PARTSIZE 整倍数无限重下、AICH 小文件必失败、
上传槽泄漏、排队领槽通路。

### 第五批(脚本 `ed2k-align-wave5.js`,run id `wf_9aacd386-206`)

收第四批接缝审查报出的 9 条。四组并行 + 再跑一轮接缝审查:

| 组 | 内容 |
|---|---|
| partial-share | **P0** `.part` 分享整条链路是死码 —— 下载侧做好了但生产零调用点 |
| crypt-resume | **P1** `EncryptedStreamSocket::read_exact` 同样丢半帧,且 RC4 keystream 不推进 → 永久解密错位;顺带补 `PartialFrame` 的三条 reset 旁路 |
| kad-wiring | `closest_to` 默认收窄导致 9 个调用点行为变窄(CLI 查找刚引导完就只剩 1 个种子);Kad 从不发 0xE5 压缩包 |
| session-seams | owned_login 分支无常驻读者、`resolve_dynamic_servers` 会经 persist 落盘、陈旧注释、API 文档签名 |

### 第四批(工作流脚本 `ed2k-align-wave4.js`,run id `wf_1e7b988f-892`)

五组并行 + 末尾一个接缝审查 agent:

| 组 | 内容 |
|---|---|
| net-core | `Connection::recv` 可续读(超时丢半帧 → 流永久错位,真 bug);zlib 提升为共享原语 |
| session-close | S3 领槽闭环(需要 `UploadSession` 的"已握手"入口);链接内嵌源消费;dyn_host DNS |
| kad-client | 路由表验证/淘汰、HELLO_RES_ACK、Contact udpKey、alpha 并行、nodes.dat v2 写出 |
| hash-stream | MD4/AICH 流式哈希(现在整文件读内存,4GB 文件直接 bad_alloc) |
| download-consume | CALLBACK_FAIL 消费;`.part` 参与分享的下载侧 |
| seam-check | 只读审查:新增原语有无生产调用方、CROSS-FILE 是否落实、两侧对同一字节理解是否一致 |

---

## 剩余未做(第四批之后)

粗略 40 条,全是 P2/P3。主要:known2 与 credits 都不落盘(序列化器有、调用方无)、
没有 ICH、不用 Multipacket、块请求无跨批次流水线、下载连接不服务对端反向请求、
服务器 UDP 的 `GLOBSERVSTATREQ` 从不发、全局 UDP 恒取前 20 台无轮转、Kad 运行期从不 publish、
A4AF 与 endgame/rarest-first 都没有。

其中一批是 aria2-next **自己也刻意不做**的(UPnP、SecureIdent、Multipacket、加密传输、Kad buddy),
而我们已经把能力通告改成了真值 —— 就"对齐 aria2-next"而言这些已经算齐。

---

## 工作方法(踩过的坑)

- **批次内按文件所有权互斥分配**,agent 不许碰别人的文件;跨文件需求走 CROSS-FILE 报告,由主控裁决。
- **每批之间必须跑全量 ctest**。前几批各出过一次事故:
  - 第二批:7 个 UploadSession 用例崩溃(0xC0000409)。根因不是协议逻辑,是**测试的对象生命周期**:
    `MockPeer::serve` 是 detached 协程,`run_coro` 返回时它仍挂起,帧要到 `IoRuntime` 析构才销毁,
    而那时测试的 `UploadQueue` 局部已经没了。P0-4 把槽位归还改成析构行为后才暴露。
    修法:把 `UploadQueue` 声明提到 `IoRuntime` 之前(已在 9 个用例里做了并写了注释)。
  - 第三批:3 个 Kad 用例失败。agent 修反射攻击时**修过头**,把 `TAG_SOURCEUPORT` 也一起覆盖了。
    只有 IP 该覆盖;端口覆盖只在"Kad 与 eD2k 客户端 UDP 复用同一 socket"的实现上成立(本引擎两者
    是独立 socket),会把下载者的 REASKFILEPING 指到不监听该协议的口上。已回退并改正测试。
- **并行 agent 之间会留接缝**(A 改了接口 B 没跟上 / 新增原语没有生产调用方 / 假警报),
  前三批各出现过一次,都是人工发现的。第四批起加了专门的接缝审查 agent。

## 构建与测试

```bash
# 快速自检(带锁,供并行 agent 用;增量约 12s)
bash scripts/build-check.sh                    # 只编库
bash scripts/build-check.sh tests -- --gtest_filter='Foo.*'

# 主控的全量验证
cmake --build build/default --config Debug -- -m        # 约 30s
ctest --test-dir build/default -C Debug -E "live_|Live" # 约 5min
```

`CMakeLists.txt` 已加 `/MP`:这台机器 32 核,而 MSVC 默认在**单个项目内部**串行编译
(`-- -m` 只在项目之间并行),140 个 TU 里 76 个挤在 `ed2k_tests` 一个目标下。
**实测全量构建 12 分钟 → 30 秒。**
`.gitattributes` 钉住 `*.sh` 为 LF,否则 `core.autocrlf=true` 会把 `build-check.sh` 检出成 CRLF,
bash 直接报 `$'\r': command not found`。

---

## GDownload 验证配方

GDownload 用 vcpkg overlay port 引入本库:

- port 在 `D:/workspace/GDownload/vcpkg-ports/ed2k-engine/`
- `portfile.cmake` 用 `vcpkg_from_github(REPO cool2528/ed2k-engine-cpp REF v${VERSION} SHA512 ...)`
  —— **拿的是 GitHub 上的 tag,不是本地工作树**
- `vcpkg_check_linkage(ONLY_STATIC_LIBRARY)`:引擎大部分类没标 `ED2K_EXPORT`,动态 triplet 下会
  LNK2019。`ed2k::core` 被**静态**链进 GDownload 的 `Ed2kEngine.dll`(`src/App/Ed2kEngine/`)
- `vcpkg-ports/ed2k-engine/vcpkg.json` 的 version 需与引擎 tag 同步

所以**推送前**要验证,必须先把 port 临时指向本地目录(把 `vcpkg_from_github` 换成
`set(SOURCE_PATH "D:/workspace/ed2k-engine-cpp")`,或用 `vcpkg_from_git` 指本地路径),
重建 GDownload;**验证完记得改回去**,推送后再按新 tag 更新 REF 与 SHA512。

**已知的下游痛点(已修, 见 v2.11.1)**:GDownload 的 `src/App/Ed2kEngine/CMakeLists.txt` 里有注释说
"不要定义 UNICODE/_UNICODE",因为我们的公开头里有 `ed2k::server::srvflag::UNICODE`
(`include/ed2k/server/opcodes.hpp:50`)与 `udp_opcodes.hpp:24` 的同名常量,会被 Windows 宏原样替换。
这是**我们的**缺陷让消费方付的代价(Windows/Qt 项目定义 UNICODE 是常态)。
建议改名为不会撞的名字(如 `UNICODE_STRINGS`),调用点全在本仓库内,是个小改动。
本次未做,免得在收尾阶段扩大改动面。
