# 自研 eD2k 引擎 vs eMule/aMule — 功能差距审计

审计时间:2026-07-25  
审计对象:`ed2k-engine-cpp` @ `9bec04e`(分支 fix/queue-reask-protocol)  
参照实现:aMule fork `amule-project/amule` @ `6a11056`

> 参照物注意:该 fork 有三处本地改动(全局令牌桶 `DownloadBandwidthThrottler`、`ALPHA_QUERY` 3→5、
> Kad `RequestMoreResults`),引用处已标注 [fork]。其余为 eMule 生态标准行为。

---

## Part 0 — 最该先看的十条

| # | 问题 | 级别 | 证据 |
|---|---|---|---|
| 1 | **`OP_QUEUERANKING` 协议标记与载荷双错**:我方用 eDonkey(0xE3) 标记 + 2 字节载荷;aMule 侧 `0xE3/0x60` = `OP_ASKSHAREDFILESDIRANS`,会 `ReadString()` 一个 2 字节缓冲 → `CEOFException` → **`Disconnect()`**。**任何被我们放进上传队列的真实 eMule/aMule 对端会被其自身解析器立即断开** | P0 | 我方 `src/share/upload_session.cpp:330,350-351`;正确格式 aMule `src/UploadClient.cpp:588-590`(OP_EMULEPROT + 12 字节);校验 `src/ClientTCPSocket.cpp:1378-1380` |
| 2 | **UDP reask 通告 v4 实现 v2**:通告 `ET_UDPVER=4`/`ET_EXTENDEDREQUEST=2`,却只发裸 16 字节 hash → aMule `ProcessExtendedInfo` 命中 `if(len==16) throw CInvalidPacket` → 不回 REASKACK、不刷新 `SetLastUpRequest()` → 1 小时后被 `MAX_PURGEQUEUETIME` 清出队列。反向:对端 v4 的 REASKACK 前置 part bitmap,我们把 partcount 当 rank 读 | P0 | 我方 `src/peer/peer_reask.cpp:18-21,38-41`、`src/peer/c2c_messages.cpp:118-135`;aMule `src/UploadClient.cpp:199-211`、`src/ClientUDPSocket.cpp:203,214-222` |
| 3 | **零端口映射(UPnP/NAT-PMP 全无)**:NAT 后未手工转发即永久 LowID。这是"拿不到 HighID"的直接答案 | P0 | 我方全树零命中;aMule `src/UPnPBase.cpp`、`src/amule.cpp:997-1032` |
| 4 | **入站 `OP_CALLBACKREQUESTED` 被丢弃**:解码后 dispatch 事件,**全树无消费者** → 我方 LowID 时 HighID 对端请求回拨,我们完全无视 | P0 | 我方 `src/server/connection.cpp:109`;aMule `src/ServerSocket.cpp:508-548` |
| 5 | **3 块批次用"整批总时长"而非"空闲超时"**:批次 540 KiB / 预算 30s ⇒ **慢于 18.4 KB/s 的源永远拿不到一个批次**,且已收字节整批丢弃。aMule 的 `DOWNLOADTIMEOUT` 是 100s **无活动**超时且不丢数据 | P0 | 我方 `src/peer/c2c_connection.cpp:87-90,153-161`、`src/download/download.cpp:54,858`;aMule `Constants.h:64`、`src/DownloadClient.cpp:1209` |
| 6 | **>4 GiB opcode 宽度不匹配**:我们按文件大小一次性选宽;aMule 按每包实际偏移选宽 → 4 GiB 以下的块以窄 opcode 回来被我们静默丢弃 → 源看起来是死的 | P0 | 我方 `src/download/download.cpp:224,807`;aMule `src/UploadDiskIOThread.cpp:483,533` |
| 7 | **源一旦失败即永久剔除**:terminal 错误(含 connect_failed)后源仍留在 `known_sources`,被去重永久挡在后续 GETSOURCES 之外。无死源列表、无过期 → **源数单调衰减** | P0 | 我方 `src/download/download.cpp:83-87,1163-1167,1271-1273`;aMule `src/DeadSourceList.cpp:32-35`(分级过期) |
| 8 | **Session 层完全没有限速**:上传 throttler 传 `nullptr`,下载侧无任何限速。上行打满 → TCP ACK 饿死 → 下载卡顿 | P0 | 我方 `src/session/session.cpp:757-758`;aMule `src/UploadBandwidthThrottler.cpp:306-379` |
| 9 | **Kad 两个 inbound handler 主动伤害对端**:(a) `FIREWALLED*_REQ` 直接回 RES 而不做 TCP 回连,白耗对端检测名额;(b) `FINDBUDDY_REQ` 无条件接受 buddy 角色却不维持中继 → 对端把我们发布为 `TAG_SERVERIP`,其后所有 CALLBACK_REQ 落进我们没人读的字段 → **该客户端比没有 buddy 更不可达,且 20 分钟内不另找** | P0 | 我方 `src/kad/network.cpp:1166-1188,1222-1253,1262-1273`;aMule `KademliaUDPListener.cpp:1388-1409` |
| 10 | **无 SecureIdent + credits 不落盘**:`secure_ident` 硬编码 0,credits 从不持久化 → 在所有 eMule 对端眼里永远是 ratio 1.0 的陌生人,队列垫底 | P1 | 我方 `src/peer/c2c_messages.cpp:54`、`src/share/client_credits.cpp:13,26` |

---

## Part 1 — 架构级缺口

**eD2k 的 C2C 连接是对称的**:aMule 一个 `CUpDownClient` 在同一 socket 上同时承担上下行。
我们的 `C2CConnection`(下载)与 `UploadSession`(上传)完全分离,后者只从 `accept_loop` 产生。
**我们主动连出去下载的连接,永远不响应对端在同一 socket 上发来的任何请求**
(SETREQFILEID / STARTUPLOADREQ / MESSAGE 全被 `pump_until` 静默丢弃)→ 互惠完全不成立。

**死代码普查**:`statistics`、`scheduler`、`friend_list`、`chat_relay`、`client_list`、`category`
在 `src/session/` 与 `src/app/` 中全部零调用方。`http_download` 是 `infra/` 里唯一被 Session 真正使用的模块。

---

## Part 2 — 补齐清单(按优先级)

工作量:小 = 1 天内;中 = 2–5 天;大 = 1 周以上

### P0 — 影响"能否正常下载/上传"

| # | 项 | 量 | 依赖 |
|---|---|---|---|
| P0-1 | `OP_QUEUERANKING` 改 `proto::eMule` + 12 字节载荷(注意测试 `send_pkt` 默认 eDonkey 已固化错误行为,需一并改) | 小 | — |
| P0-2 | UDP reask 自洽:补 v4 载荷(part bitmap + complete-source count)**或**把 `ET_UDPVER` 降到 2 并同步 `misc_options1`。二选一但必须一致 | 中 | — |
| P0-3 | HELLO 补 `CT_EMULE_UDPPORTS`,`misc_options1` 的 UDP/扩展请求版本与 MuleInfo 对齐 | 小 | 与 P0-2 同批 |
| P0-4 | `accumulate_blocks` 改**空闲超时**(每收有效帧重置),已完成的连续前缀落盘而非整批丢弃 | 小 | — |
| P0-5 | I64 按**每帧 opcode** 接受(同时收 0x46/0x40 与 0xA2/0xA1);上传侧补 `OP_REQUESTPARTS_I64` | 小 | — |
| P0-6 | 源生命周期:死源列表(分级过期)、`connect_failed` 改可重试、`known_sources` 去重加过期、收紧 `servable[part]=false` | 中 | — |
| P0-7 | 关闭 Kad 两个有害 inbound handler(`FINDBUDDY_REQ`/`FIREWALLED*_REQ`)直到能真正履行 | 小 | — |
| P0-8 | Session 接上传限速器 + 下载令牌桶 | 中 | — |
| P0-9 | user hash 持久化 + 去掉硬编码默认值 | 小 | preferences 接入 |
| P0-10 | 坏 part 后 `BlockAllocator` 状态复位(补 `reset_part()`),避免单坏 part 让整任务 failed | 小 | — |
| P0-11 | AICH 应答从 `known2_64.met` 读叶子,不再全文件读内存(当前是远程可触发的内存放大) | 中 | known2 落盘 |

### P1 — 影响速度与源数量

| # | 项 | 量 |
|---|---|---|
| P1-1 | SX2 请求侧 + `ClientList` 接进生产路径(否则只索取不回馈) | 中 |
| P1-2 | 全局 UDP `GLOBGETSOURCES2` 改常态轮询整个服务器列表(不再只做零源兜底) | 中 |
| P1-3 | 部分文件参与分享(.part 进 KnownFileDB、FILESTATUS 回真实 bitmap、随 OFFERFILES 发布) | 中 |
| P1-4 | 块选择策略:rarest-first + 首尾块 + 完成度偏置 + endgame | 中 |
| P1-5 | Kad `HELLO_RES_ACK`(0x22) + Contact 存对端 UDP key + PING/PONG | 中 |
| P1-6 | Kad 路由表维护(时间戳/类型、定时 ping/淘汰、随机查找、每 IP 上限) | 中 |
| P1-7 | Kad 查找并行度 alpha≥3 + 按搜索类型设请求数 | 中 |
| P1-8 | reask/GETSOURCES 节律对齐(服务器 180s→800s,Kad 阶梯退避) | 小 |
| P1-9 | 上传队列动态重排 + 槽数随上行自适应 | 中 |
| P1-10 | pause 保留源与排队位置(当前暂停 10 秒 = 损失数小时排队积累) | 中 |
| P1-11 | A4AF(同一源服务多文件) | 大 |
| P1-12 | C2C 连接双向化 | 大 |
| P1-13 | `.part.seeds` 源持久化 | 小 |
| P1-14 | AICH 端到端启用 + 坏块归因/封禁(当前约 52/53 概率冤枉好人) | 中 |
| P1-15 | 分享/上传监听走 `accept_peer`(补 IP filter + 混淆接受方) | 小 |

### P2 — 兼容性与生态

UPnP/NAT-PMP(P2-1,LowID→HighID 唯一自助手段) · 消费 `OP_CALLBACKREQUESTED`(P2-2) ·
Kad publish 接 share + STORE 查找(P2-3) · 服务器 UDP 混淆接线 + 能力位通告(P2-4) ·
服务器保活/重连/死服清理(P2-5) · 全局 UDP 搜索接线(P2-6) · nodes.dat 写 v2 + Kad UDP key 随机化(P2-7) ·
known.met AICH tag `0x11`→`0x27` + .part.met 补 date/真实文件名/15 个固定 tag + 落盘原子化(P2-8) ·
IP filter 解析器兼容标准格式(P2-9) · canceled.met + 下载队列恢复(P2-10) ·
SecureIdent + credits 落盘(P2-11,大) · Kad 防火墙自测 + buddy + `OP_CALLBACK`(P2-12,大) ·
聊天接线 + ASKSHAREDFILES 权限门 + 协议标记校验(P2-13) · 代理覆盖 peer TCP 与 UDP(P2-14) ·
`.emulecollection` 真格式 + magnet(P2-15)

### P3
搜索结果合并去重 · 评论持久化 · 每文件优先级 · 统计/分类/好友/调度器接线 ·
目录递归扫描 · `OP_ASKSHAREDDIRS` · SX1 兼容 · `OP_CHANGE_CLIENT_ID` · 解压比率限制

---

## Part 3 — 哪些缺失解释了"源少、易停滞"

按影响排序:

1. **P0-4 批次总时长超时** — 低于 18.4 KB/s 的源永远拿不到批次且已收字节被丢弃。**单独一条即可产生"连了一堆 peer、零吞吐",最可能是当前首要成因**
2. **P0-6 源永久剔除** — 源集合单调衰减,GETSOURCES 反复返回同一批源却被去重挡住
3. **P0-1 + P0-2** — 上传队列对真实客户端 100% 断连 + UDP reask 双向失效 ⇒ 既无 credit 又熬不到出队
4. **P1-2 全局 UDP 取源只做零源兜底** — 你的服务器上有 2 个源,网络上另外 200 个永远不会知道
5. **P0-3 / P2-1 LowID 无解** — 无 UPnP、不消费回拨、Kad 无 buddy ⇒ 可用源集合腰斩
6. **P1-3 不为在下的文件做种** — 不参与互惠,credit 体系里永远垫底
7. **P1-13 无 .part.seeds** — 每次重启源从零开始
8. **P0-5 >4 GiB 宽度不匹配** — 特定文件下所有源看起来都是死的
9. **`servable[part]=false` 过度收缩** — 正常抢槽行为会把好源逐步"截肢"至看似枯竭
10. **P1-11 无 A4AF + 多下载各自 reask** — 同一 peer 合计间隔远低于 590s ⇒ 按 IP 封 2 小时

**已排除**:0xD4 packed 解包在 TCP/UDP 两路都正常,不是源少的原因。

---

## Part 4 — 不确定项(未验证,勿当结论)

- 真实服务器是否会因 180s 一次 GETSOURCES 限流/拉黑(只有 aMule 自律阈值,无服务端证据)
- 600s reask 对 590s `MIN_REQUESTTIME` 的 1.7% 余量在真实抖动下是否够
- GDownload 桌面侧用的是 `Session` 还是 `app::server_session`(决定 IP filter/代理/Preferences 是否生效)
- ed2k 链接源扩展格式:aMule 用 `|sources,ip:port|`,完全不认我们只认的 `s=`;哪种是主流未确认
- `server/opcodes.hpp:37` 的 `FT_AICH_FILEHASH = 0x11` 与 aMule `FileTags.h` 的 `0x27` 冲突,需单独复核
- `upload_queue.find_queued` 只查 `queued_` 不查 `active_` 的实际触发概率

## 文档纠偏

- `README.md:30` 与 `docs/RELEASE-PLAN.md` 的 L4/L7/L8:限速未接线;L7 那批对 Session 消费方而言基本是
  CLI-only 或死代码;`.part.met` 只写了 aMule 15 个固定 tag 中的 2 个,谈不上 "aMule-faithful"
- `docs/API.md:487-494` 声称 `enable_kad` 不参与下载增源 — 已过时

---

## Part 5 — 与 aria2-next / MotrixNext 实测对照(2026-07-25)

用户实测同一 ed2k 链接:MotrixNext 稳定 9 连接不断流,我方 2 连接且断续。读 aria2-next 源码
(`[A2]` = https://github.com/AnInsomniacy/aria2-next)后的**证据级**结论,取代此前基于协议知识的推断:

**推翻的假设**:我曾判断 MotrixNext 靠 UPnP 拿 HighID。实测 `grep -rniE "upnp|natpmp|miniupnp"` 在
aria2-next 中 **0 命中**,且 `capability-ledger.csv` CAP21 明确记录为刻意不做("Do not add a
router-control dependency")。**对方同样是 LowID,同样够不到 LowID 源** —— 差距全在取源广度。

| # | 差距 | 对方实现 | 我方现状 |
|---|------|---------|---------|
| F1 | **多服务器取源** | `[A2]/src/Ed2kKadCommand.cc:359-385` 对 server.met 中**每一台**服务器每 1300s 发一次 UDP GLOBGETSOURCES2,另每 800s 每服务器一次 TCP GETSOURCES | `src/session/session.cpp:479-501` 三重门控的一次性零源兜底,平时只问登录的那一台。**eD2k 每台服务器的源索引互相独立,这是最大头** |
| F2 | **OUTOFPARTREQS 处理** | 映射为可重试的 `NO_NEEDED_PARTS` | 零字节 → `io_error` → 非瞬时 → 源被**永久**剔除。2 源场景下直接腰斩 |
| F3 | **Kad 源类型过滤** | `[A2]/src/Ed2kAttribute.cc:229-233` 接受 0/1/3/4/5/6 | 只留 1 和 4,连普通源(type 0)都在丢 |
| F4 | **排队保活** | 收到 QUEUERANKING 即断 TCP(`[A2]/src/Ed2kCommand.cc:1923-1936`),靠与连接无关的 UDP 循环(`Ed2kKadCommand.cc:647-661`,1300s)维持槽位;排队中的 peer 不占并发额度(`ed2k_policy.cc:187-192`) | TCP 死守最多 30 分钟,掉槽后 600s 静默无 reask,排队源还占着并发名额 |
| F5 | **源交换节流** | 每连接一次,不节流(`[A2]/src/Ed2kCommand.cc:883-896`) | 40min×4 / 5min×4;且 `ClientList::attach_source` 从未被 session 调用,**我方的 SX 回答恒为空** |

## Part 6 — 后续待办(F1-F5 之后)

1. **LowID 监听器门控用错了判据**(P1,真 bug)。`session.cpp:614-628` 用**首批** GETSOURCES 是否
   含 LowID 源决定要不要建 InboundListener;`download.cpp:1378` 的 `merge_new_sources` 又在
   `!wc.listener` 时丢弃所有 LowID 候选。⇒ 首批全是 HighID 时,此后 reask/Kad/SX2 发现的每一个
   LowID 源都被永久丢弃。
   正确判据是**我们自己是不是 HighID**(LowID 自身根本无法消费回拨,服务器也会拒绝 LowID 客户端
   的 CALLBACKREQUEST),与首批构成无关。
2. **开启分享后 LowID 源完全不可用**(P1)。同一门控的 `!sharing_active` 分支:share_listener 独占
   `cfg.tcp_port`,下载侧 listener 永不创建 ⇒ 上一条无条件成立。需让下载复用 share_listener 的
   accept 路径,而不是各建各的。
3. `SessionConfig::source_reask_interval` 默认 3 分钟,GDownload 未覆写;Kad 搭同一节奏;
   `merge_new_sources` 硬上限 500。源数会"前期猛涨后走平",这是设计,不是 bug。
4. `known_sources` **只增不减**(死源不回收),UI 上"源数大、连接数小"读作"烧掉了很多死源",
   不是"手里有很多源"。这也是把两个数拆成两个 chip 而不是合成 `3 / 47` 的原因。

---

## Part 7 — F1-F6 落地后的实测标定(2026-07-26)

**测量工具**: 新增 `ed2k-tool sources-udp <server.met> <link> [--timeout:ms]`,逐台服务器发
GLOBGETSOURCES2 并打印每台的源数与耗时。存在的理由是把"只问一台到底低估多少"从截图猜测变成
可复现的数字,同时充当 "服务器 UDP 端口 = TCP + 4" 的回归护栏。

**用户机器上的 server.met(8 台),同一条 eMule 链接**:

| 服务器 | 源数 | 耗时 |
|---|---|---|
| 176.123.5.89 | 30 | 355 ms |
| 45.87.41.16 | 24 | 309 ms |
| 77.42.68.79 | 6 | 265 ms |
| 85.17.116.222 | 3 | 297 ms |
| 91.208.162.87 | 3 | 350 ms |
| 85.121.5.137 | 3 | 363 ms |
| 91.208.162.182 | 2 | 349 ms |
| 213.141.198.207 | — | 恒定超时 |
| **并集** | **68,全部 HighID** | |

对照:单台 TCP GETSOURCES 拿到 26 个源,其中仅 6 个 HighID(其余 20 个 LowID,我方 LowID 时够不着)。
**可用源 6 → 68,约 11 倍。** 用户反复看到的"只有 2-3 个源"由此解释:登录轮换命中了低产服务器。

**由此标定的两个常数**:
1. 单台 UDP 取源超时 **2s**(`session.cpp` `udp_source_poll_timeout`)。有应答的 7 台全部在 400ms 内
   返回,`--timeout:1000` 与 `--timeout:2000` 的并集分别是 67 / 68,缩到 1s 都没丢服务器;2s 是给
   跨洲/劣化链路留的 5 倍余量。**不能用 `cfg.per_server_timeout`(30s)**:该步是 barrier 且位于
   `dl.run()` 之前,整步耗时 = 最慢那台的超时,而这 8 台里恰好有一台恒定不应答 ⇒ 每次开始下载
   先干等 30 秒。实测 RED 23.7s / GREEN 4.2s。
2. peer 并发上限 **20**(`kDefaultMaxPeerConnections`,对照 `aria2-next/src/ed2k_policy.h:35`)。
   注意此前引擎**没有**任何并发上限,每个源一个 worker,只受 500 的源上限约束——"只有 2 个连接"
   与并发上限无关,是那台服务器只给了 2 个源。

**仍待做的形态改进**:setup 阶段的 UDP 取源本质上不该是 barrier。对照实现的 `queueServerSourcePoll`
是 fire-and-forget,每 tick 把 due 的包塞进发送队列,应答何时到就何时并进去,启动零阻塞。要做到这点
需要把补源通路接进"已经在跑的 download",属于后续重构;在那之前 2s 上限把可见代价从 30s 压到 2s。
另注:`source_reask_supervisor` 的周期 UDP 腿要等 `source_reask_interval`(默认 3 分钟)才第一次触发,
所以 setup 那次不能简单删掉——它是启动阶段唯一的广度来源。

---

## Part 8 — 取源修好之后暴露出的两个真瓶颈(2026-07-26 实测)

用 vcpkg 构建的 Release `ed2k-tool download`,真实 server.met(8 台)+ nodes.dat,链接
`ed2k://|file|emule-windows-0.50a-364.exe|3389035|...|/`(3.3MB,单 part,19 个块):

| 运行 | 首次出现进度 | 传输段 | 停滞 | 结果 |
|---|---|---|---|---|
| 1 | **55.1s** | 58.6→71.1s 到 83% | 71.1→89.8s **18.7s 零进度** | 89.8s 完成(90s 里 85% 是干等) |
| 2 | **223.9s** | — | — | 600s 掐断时 **0 字节** |

### 瓶颈 A:setup 阶段严格串行(`download.cpp:2345-2380`)

```cpp
for(; setup_idx < self.sources.size(); ++setup_idx){
    auto r = co_await fetch_hashset(..., per_src /* kSetupPerSourceTimeout=15s */);
    if(r){ fr = std::move(*r); break; }
}
std::size_t n_workers = self.sources.size() - setup_idx;   // 前面失败的源被永久丢弃
```

逐个源试着拿 hashset,每个最多 15s,**在某个源成功之前一个 worker 都不会 spawn**。
223.9s ≈ 15 个源 × 15s,与实测严丝合缝。**这是"很久才开始下载"的唯一成因。**

关键在于:这个缺陷一直存在,只是被"源少"掩盖着——以前只有 2 个源,串行也就 30s 封顶;
多服务器取源把源做到 130-180 个之后,它才暴露成分钟级。**修好一个瓶颈会让下一个瓶颈显形**,
不要因此判断前一个修复失败了。

附带:`setup_idx` 之前失败的源被永久丢弃,而它们多半只是当时在排队(eD2k 常态)。

### 瓶颈 B:没有 endgame,收尾被单个慢 peer 卡住

run 1 的停滞窗口现场:
```
[71.1s] 83% (2836075 字节) 61 workers   ← 2836075 = 2764800 + 71275,某 peer 只传了一个块的
                                            71275/184320 就哑了
[71.1s → 89.8s] 18.7s 零进度,worker 61 → 57
[89.8s] 最后 3 个块同时到达
```
剩余块被分配给一个慢/哑的 peer 之后,其余 60 个 worker 无事可做(拿不到块分配),只能等。
BitTorrent 的 endgame(剩余块数低于阈值时向多个 peer 重复请求,先到先得并取消其余)正是为此。
本文件只有 19 个块,所以"收尾"几乎覆盖整个后半程;大文件上这一段的占比会小,但仍然存在。

**注意区分**:这与"排队/掉槽"无关(排队 peer 已不占并发名额),也与源数无关(149 个已知源)。
纯粹是块分配策略问题。
