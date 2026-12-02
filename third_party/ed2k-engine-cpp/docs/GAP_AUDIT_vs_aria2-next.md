# 自研 eD2k 引擎 vs aria2-next — 逐维度对比审计

审计时间:2026-07-27
审计对象:`ed2k-engine-cpp` @ `c60e29c`(v2.10.0,main)
参照实现:[`AnInsomniacy/aria2-next`](https://github.com/AnInsomniacy/aria2-next)(`src/Ed2k*.cc` + `src/ed2k_*.cc`,约 14.8k 行)
判据优先级:**eMule/aMule 线协议标准 > aria2-next 的做法 > 主观偏好**。参照实现自己也有错的地方,已单列。

方法:9 个协议维度各一个独立审计 agent 双向读码,再逐条对抗式复核(默认怀疑,复现不出即判 refuted)。
本文只收录复核后 confirmed / adjusted 的条目;`unverified` 的三条已标注。

> 与 `GAP_AUDIT_vs_aMule.md` 的关系:那份基于 `9bec04e`,此后 50+ 提交已修掉其中大部分(逐条现状见附录 A)。
> 本文是**在当前代码上重做的独立审计**,不复述旧结论。

**规模**:122 条发现(P0 5 · P1 29 · P2 44 · P3 44),复核 confirmed 90 · adjusted 24 · unverified 8。
逐条双侧 `file:line` 与复核笔记在 `GAP_AUDIT_vs_aria2-next_evidence.md`。

### 如果只修五条

1. **P0-5 + S3** —— 排队轮到我们时,对端无论走 TCP 回连还是服务器 callback,发来的槽位授予**都没人接**。
   这是"排了几小时队却下不动"的机制解释,也最贴合真网实测的"能下但像卡死"
2. **P0-4** —— 上传槽泄漏,长跑后分享能力归零(不可逆,只能重启)
3. **PS1 + PS2** —— 源表 500 上限按累计计导致补源永久停摆;worker 在块暂空时永久退休导致收尾被单个坏源拖死
4. **P0-1** —— OFFERFILES 线格式错位,分享从来就没真正发布出去过
5. **P0-2 / P0-3** —— 两类文件(恰好 9728000 字节的、≤180KB 且带 `h=` 的)**必然下载失败**,且失败方式是无限重试

---

## Part 0 — 五条 P0(会直接毁掉功能)

### P0-1 `OP_OFFERFILES` 每条目缺 `client_id`(u32)+`port`(u16),整包 wire format 错位

`encode_offer_files` 每条目写 `hash16 + u32(tagcount) + taglist`,而 eMule/aMule/aria2-next 的布局是
`hash16 + u32(client_id) + u16(port) + u32(tagcount) + taglist`。

服务器会把我们的 tagcount 当 client_id、把首个 tag 的头 2 字节当 port,再从错位偏移读出垃圾 tagcount
→ 整包解析失败。**开启共享后发布的文件永远进不了服务器索引**(别人搜不到、GETSOURCES 拿不到我们),
严格的 eserver 会因畸形包直接断连,同一连接上的取源与搜索一并被杀。

附带:第 54 行在服务器语境发了 `FT_AICH_FILEHASH` 字符串 tag,eMule 服务器协议里没有这个 tag。

- 我方:`src/server/messages.cpp:46-59`、`src/server/connection.cpp:222-228`、调用点 `src/session/session.cpp:1795`
- 对方:`src/Ed2kShareIndex.cc:251-253`、`src/Ed2kCommand.cc:669-672`(HighID 传真实 id/port,否则 0)
- 修:补 `u32 id + u16 port`(eMule 惯例:完整文件可用 `0xFBFBFBFB/0xFBFB`,部分文件 `0xFCFCFCFC/0xFCFC`);
  `tests/server_messages_test.cpp:94-108` 把错误布局固化了,需同步改

> 本条由 framing-link 与 server-tcp 两个互不通信的 agent 独立发现,证据一致。

### P0-2 文件大小恰为 `PART_SIZE`(9728000)整数倍时,part 0 永远校验不过 → 无限重下

两处 fetch 路径都用 `if(size > PART_SIZE)` 才发 `OP_HASHSETREQUEST`。`size == PART_SIZE` 时不请求 hashset,
`PartFile` 构造器自合成 `part_hashes = {file_hash}`,part 满后拿 `file_hash` 跟 part 数据的 MD4 比。

但我方自己的哈希器(Red 变体)对整倍数文件**追加一个空尾 part**:
`file_hash = MD4(MD4(data) || MD4(""))` ≠ `MD4(data)`。于是:

part 0 组装完成 → MD4 不符 → `block_corrupt` + `reset_part` → 整 part 重下 → 永远循环,每轮烧 9.28 MB。

- 我方:`src/download/download.cpp:226,639`;`src/download/part_file.cpp:125,396,486-488`;`src/hash/ed2k_hasher.cpp:16-23`
- 对方:`src/ed2k_hash.cc:216-223`(`hashSetPartCount`:`size/PARTSIZE` 非零则 +1,故 `size==PARTSIZE` 时为 2,必请求 hashset);
  `src/Ed2kCommand.cc:1865-1875` 强校验 count 与 root 重算
- 对方文档还专门记了这个坑:「原用 aria2 数据分片数而非 ED2K 理论 part-hash 数,导致恰好 PARTSIZE 整数倍的文件被拒」
- 修:条件改 `size >= PART_SIZE`,并让 part 0 校验用 `part_hashes[0]` 而非 `file_hash`

### P0-3 文件 ≤ 184320 字节 + 链接带 `h=` 时,`verify_block` 结构性恒假 → 小文件下载必失败

`root_base_` 在 `file_size <= PART_SIZE` 时取 `AICH_BLOCK_SIZE`。文件 ≤ 184320 时整棵树只有根,
`leaf_ident()` 在 `data_size <= base` 直接返回 `ident=1`;而建 proof map 时第 85 行显式 `if(p.identifier==1) continue`
把根排除掉 → 叶查找必失败 → `verify_block` 恒 `false`。

下载路径在 `aich_active` 时逐块先验后写,失败 requeue,`retry > max_retries` 即 `block_corrupt` 弃源。
**结果是:带 `h=` 的 ≤180KB 文件,轮完所有源后下载失败,数据本身完好也落不了盘。**

上传侧对同类文件还会 `collect_leaves` 出 `{ident=1, SHA1(全文件)}` 并照发 —— 这种包 eMule/aria2 的解析器整包拒收。

- 我方:`src/download/aich_checker.cpp:44,67,85-94`;`src/download/download.cpp:1786-1823`;`src/share/upload_session.cpp:49-57,66-68,92-100`
- 对方:`src/ed2k_aich.cc:256-258,269`(`partSize<=EMBLOCK` 直接拒绝生成/接受 recovery data);`src/Ed2kSharedFile.cc:203-205`
- 修:尺寸 ≤ `EMBLOCKSIZE` 时禁用 AICH 逐块校验(完整性由 part 级 MD4 兜底);上传侧回 16 字节失败 AICHANSWER

### P0-4 上传槽/队列条目在绝大多数终止路径上泄漏 → 分享能力不可逆衰减到零

`queue_->remove()` 在生产代码里的唯一调用点是 `run()` 中 recv 返回 `connection_closed` 的那一个分支。
其余退出路径全部不清理:
- 发送途中对端断开 → `handle()` 返回错误 → 第 663 行原样 `co_return`,不清理
- 非排队态 60s per-op 读超时 → 第 660 行直接返回,不清理
- `UploadSession` 无析构清理,`run_upload` 收尾也不清理
- `UploadQueue::tick()` 生产代码零调用,`Entry` 无时间戳,**没有任何基于时间的兜底清逐**

最常见的上传终止方式(对端在我们泵 `SENDINGPART` 期间关闭/RST)每次都泄漏一个 `active_` 槽。
累计 `max_upload_slots`(默认 10)次之后,`enqueue` 对所有新请求只能返回 queued/full;
而泄漏的队首 Entry 因晋升条件要求队首本人轮询、`tick()` 又没人调,会**永久堵死整条队列** —— 直到重启。

- 我方:`src/share/upload_session.cpp:638-641,660,662-663`;`src/session/session.cpp:1197-1218`;`src/share/upload_queue.cpp`(全文 92 行无时间维度)
- 对方:`src/Ed2kCommand.cc:329-334`(连接对象析构即无条件 `remove(endpoint_)`,与退出原因无关)
- 修:`run()` 用 scope guard 在一切退出路径 `remove`;另给 Entry 加 `last_seen` 并周期清逐(eMule `MAX_PURGEQUEUETIME`)

> 本条由 c2c-transfer 与 upload-share 两个 agent 独立发现。

### P0-5 排队轮到我们时对端的**回连**发不进来:`ACCEPTUPLOADREQ` 被上传 sink 吞掉 → 排几小时的队系统性作废

eD2k 的热门源必然先排队,而 eMule 上传方对排队中的下载方约 40s 就断 TCP;**轮到我们时它以回连方式发 `OP_ACCEPTUPLOADREQ`**。
我方 `InboundListener::route()` 的去向只有三条:按 client_id/ip 匹配 LowID 回调 waiter → 交 upload_sink → 丢弃。
而 `accept_peer` 的 waiter 登记全库只有 `download.cpp:612` 和 `:1518` 两处,**都在 LowID setup 阶段**;
worker 在排队退避期(600s)根本没有登记任何 waiter。`UploadSession` 只发送 `ACCEPTUPLOADREQ`,从不接收。

⇒ 对端的回连被交给分享上传 sink(或直接丢弃),`ACCEPTUPLOADREQ` 无人消费 → 对端等不到 `REQUESTPARTS`
就收回槽并把我们移出队列。**只有恰好在我方 600s 周期重拨的那次会话里被当场接受才拿得到槽。**
这与真网实测的"能下但像卡死"直接吻合。

注意:F4 的 UDP 保活(`queued_reask_supervisor`)维持住了**排队位置**,但没有解决**领槽**那一半 —— 两件事。

- 我方:`src/peer/inbound_listener.cpp:172-226`;`src/download/download.cpp:612,1518,1946-1951,2587-2591`;`src/share/upload_session.cpp:372,380,653`(仅发送)
- 对方:`src/Ed2kListenCommand.cc:102-137`(accept 后构造 incoming `Ed2kCommand` 直接挂到活跃下载);`src/Ed2kCommand.cc:1897-1902`(收到 `ACCEPTUPLOADREQ` 立即 `markAccepted` + `queuePeerPartRequest`)
- 修:`route()` 增加一步 —— HELLO 的来源 IP(或 user_hash)命中任一活跃下载的排队/退避表时,
  把连接交给该下载,复用 `run_source_session` 的 accepted 分支消费 `ACCEPTUPLOADREQ`/`QUEUERANKING`

---

## Part 1 — P1(损害速度、源数、互通性)

### 1.1 上传与分享

| # | 问题 | 后果 | 证据 |
|---|---|---|---|
| U1 | **`OP_REQUESTPARTS` 不校验请求方是否持有上传槽** | 跳过 `STARTUPLOADREQ` 直接发 REQUESTPARTS 就能拿全速数据(leech mod 的标准手法)。`max_upload_slots` / 队列公平性 / 限速语义全部形同虚设,排队者带宽被插队者挤占 | 我方 `src/share/upload_session.cpp:410-419`(全函数零 `has_slot` 调用);对方 `src/Ed2kSharedResponder.cc:281-285`(未持槽只回 QUEUERANKING,一个字节都不发) |
| U2 | **credits 评分方向与 eMule 相反** | `score = 1000 + uploaded/1024 - downloaded/1024`,`uploaded` 是**我们喂给对端**的字节 ⇒ 老 leech 反复优先占槽;而 `add_downloaded` 生产代码零调用,真正的贡献者永远拿不到优先 | 我方 `src/share/client_credits.cpp:66-72`、`upload_session.cpp:546`、`upload_queue.cpp:37-42`;对方 `src/Ed2kUploadQueue.cc:92-107`(eMule 原式 `downloaded*2/uploaded`,clamp [1,10]) |
| U3 | **上传限速链路完全未接线** | `run_upload` 的 throttler 实参恒为 `nullptr`;`prefs.upload_limit_bps` 与 `scheduler` 产出的限速值零消费者。多槽并发时上行打满 → TCP ACK 被挤压 → 自身下载与 UDP 通信同步劣化 | 我方 `src/session/session.cpp:1206-1208`、`infra/preferences.cpp:116`、`infra/scheduler.cpp:46`;对方 `src/Ed2kUploadQueue.cc:162-168` |
| U4 | **排队身份与 TCP 连接同生命周期,断线即除名** | 真实 eMule 收到 QUEUERANKING 后按惯例断 TCP、靠 UDP reask 保位;我们立刻除名,其后续 UDP reask 又被答 `QUEUEFULL`(对端解读为"仍被记住但队满")⇒ 它继续被动等待而不重新入队 —— 这类对端我们**几乎永远不会开始上传** | 我方 `src/share/upload_session.cpp:635,638-658`、`src/session/session.cpp:1245-1255`;标准语义见 eMule `MAX_PURGEQUEUETIME` |
| U5 | **进行中的 `.part` 完全不参与分享** | 上传数据源只有 `KnownFileDB`(只收完整文件),对端要我们正在下载的文件一律 `FILEREQANSNOFIL`;`FILESTATUS` 恒发空位图。在活跃 swarm 中零贡献,拿不到互惠 credit | 我方 `src/share/known_file.cpp:147-183`、`upload_session.cpp:262-263,278-279`;对方 `src/Ed2kShareIndex.cc:55-131`(`ActiveSharedSource` 用 pieceStorage 生成真实 bitfield,只放行已校验段) |

### 1.2 服务器链路

| # | 问题 | 后果 | 证据 |
|---|---|---|---|
| S1 | **登录 `CT_SERVER_FLAGS` 恒为 0** | 从不通告 ZLIB/NEWTAGS/UNICODE/LARGEFILES。服务器按 flags=0 当远古 eDonkey 客户端:不下发 zlib 压缩;严格服务器把 28 字节大文件 GETSOURCES 当格式错误(>4GiB 恒零源);非 ASCII 搜索走服务器本地编码;**且服务器会改发老式 1 字节名 tag,与下面 F1 叠加成"搜索结果 name/size 全空"** | 我方 `include/ed2k/server/messages.hpp:19`、`session.cpp:598-604`、`app/server_session.cpp:202`(全库仅测试设置过);对方 `src/ed2k_server.cc:218`(固定 `0x011d`) |
| S2 | **`get_sources` 不校验 `OP_FOUNDSOURCES` 的 hash** | `pump_until` 只按 opcode 匹配。任务 A 的 GETSOURCES 超时后释放门闸,A 的迟到应答留在 socket;任务 B 泵到的第一个 FOUNDSOURCES 是 A 的 ⇒ B 拿着文件 A 的源去连(全部白连),此后该连接上**永久 off-by-one**,直到换服务器 | 我方 `src/server/connection.cpp:114-135,193-202`、`session.cpp:731`;对方 `src/ed2k_server.cc:387-397`(带 `expectedFileHash`,不符即丢) |
| S3 | **入站 `OP_CALLBACKREQUESTED` 无任何消费者** | 解码后 dispatch 事件,唯一订阅者只处理 ServerStatus/ServerIdent;且方案 C 下登录后无常驻读者(`receive_events` 只在登录后 ≤2s 快照窗口调用),空闲期这个包**根本不会被从 socket 读出**。⇒ ① 我方 LowID + 分享时,任何 HighID 客户端请求回调都石沉大海;② **我方 LowID 且排队轮到我们时,HighID 上传方正是走这条服务器 callback 通道叫我们回连领槽** —— 与 P0-5 是同一个"领不到槽"问题的另一半 | 我方 `src/server/connection.cpp:104-111`、`session.cpp:1478-1504,1517`;对方 `src/Ed2kCommand.cc:1501-1517` |

### 1.3 Kad

| # | 问题 | 后果 | 证据 |
|---|---|---|---|
| K1 | **每个 peer 只吃第一封 `KADEMLIA2_SEARCH_RES` 就 break** | eMule 的索引侧把结果按每包 50 条切成多封(最多 300 条)。某节点存了 300 个源时我们**只拿到 50 个,83% 静默丢弃**;且该 peer 已进 `searched` 集合,下一轮不会重问 —— 丢失不可补。这是"Kad 腿源数偏少"最直接的成因 | 我方 `src/kad/network.cpp:697-707,768-799,875-881`(三处同构);对方 `src/Ed2kKadCommand.cc:1085-1117`(纯事件驱动,每封都处理) |
| K2 | **路由表无"已验证/仅听说"之分、无死节点淘汰、无替换位** | KBucket 满即丢弃新联系人,`remove()` 全库无调用者。一份陈旧 nodes.dat 灌满 bucket 后该 bucket 永远无法接纳活节点;且我们把道听途说、从未验证的联系人当可信结果外发 | 我方 `src/kad/routing_table.cpp:9-25,226-240`、`network.cpp:1050-1051`;对方 `src/Ed2kKadState.cc:148-219`(live/replacements 双列表 + confirmed + failCount) |
| K3 | **不回 `HELLO_RES_ACK`(0x22),`TAG_KADMISCOPTIONS` 解析后丢弃** | 0x22 有定义无 handler,真收到还会走 default 返回 protocol_error;我方发出的 HELLO tag count 写死 0。配合 K4,eMule 侧**永远无法把我们标为 IP-verified** ⇒ 不在 `KADEMLIA2_RES` 里把我们交给第三方 ⇒ **我们在 Kad 网络中实质不可见** | 我方 `src/kad/messages.cpp:196,247-249`、`network.cpp:1018-1040,1283-1284` |
| K4 | **Contact 无 udpKey,发出的包 `receiverVerifyKey` 恒为 0** | 收到的 `sender_verify_key` 只用于当场回包,从不写回路由表。对端 `validReceiverKey` 恒 false,永远走"未验证"分支 | 我方 `src/kad/network.cpp:238-259`、`routing_table.hpp:13-21`;对方 `src/ed2k_kad.h:30-37`、`Ed2kKadCommand.cc:247-263` |
| K5 | **Kad UDP 密钥是写死的编译期常量 `0x4b414432`** | 既不随机也不持久化,Session 从不设置。所有 verify key 是 `f(0x4b414432, ip)`,**全世界可算** ⇒ 任何第三方都能构造带正确 senderVerifyKey 的伪造包,把受害者路由表里我们那条记录劫持到任意 IP:port | 我方 `include/ed2k/kad/network.hpp:32`、`network.cpp:229`、`session.cpp:457-463,815-821`;对方 `src/Ed2kAttribute.cc:112-118` 随机生成 + 持久化 |
| K6 | **bootstrap 把整份 nodes.dat 一次性广播,seeds 零过滤** | 对每个 seed 先无条件入表再发 BOOTSTRAP_REQ,无节流无上限;若这轮没等到 RES,**紧接着又对全部 seeds 打一遍 HELLO_REQ**(两轮全量广播)。`read_contact` 不校验 `version<=1` / `ip==0` / `port==0` / `port==53` | 我方 `src/kad/network.cpp:408-422,459-466`、`nodes_dat.cpp:16-31`;对方 `validNodesDatContact` 四项校验 `src/ed2k_kad.cc:190-198` + 30s 节流 |
| K7 | 迭代查找严格串行(alpha=1),每候选 500ms 请求 + 500ms 等应答 | 死候选各独占 1 秒;20 秒预算最多触达约 20 个候选 | 我方 `src/kad/network.cpp:23,730-800`;对方 branchFactor=3 / targetNodes=8 `src/Ed2kKadState.cc:463-474` |
| K8 | `TAG_ENCRYPTION`(0xF3)/`BUDDYHASH`/`SERVERIP` 等 tag 不解析 | Kad 源的混淆要求整体丢失(`SourceEndpoint` 本身也没有 crypt 字段)。**注**:复核指出当前拨号是否混淆由 Session 级 `cfg.obfuscation` 决定,影响小于原判 | 我方 `include/ed2k/kad/messages.hpp:22-33`、`download.cpp:110-115` |
| K9 | type 6(direct callback)源整体丢弃 | 归为 `callback_only` 只计数不进源表;全库无 `OP_DIRECTCALLBACKREQ` 发送路径。**注**:复核指出这条路要求我方 TCP 可回连,LowID 下本来也用不上,重要性低于原判 | 我方 `src/download/download.cpp:365,776-782`;对方 `src/Ed2kKadCommand.cc:663-698` |

### 1.4 C2C 与编解码

| # | 问题 | 后果 | 证据 |
|---|---|---|---|
| C1 | **LowID 回调 acceptor 在握手内阻塞等 `EMULEINFO`** | 现代 eMule 收到带全套 tag 的 HELLOANSWER 后**根本不会发** EMULEINFO ⇒ 每次回调握手固定空等 5s;更糟的是对端此时若发 `ACCEPTUPLOADREQ`(aMule 给 LowID 发槽的正常路径),会被 `pump_until` 当噪声**静默吞掉**,槽位授予信号丢失。我方上传侧已经改成事件驱动了,下载 acceptor 侧没同步 | 我方 `src/peer/c2c_connection.cpp:441-463`、`download.cpp:625-627,1547`;对方 `src/Ed2kCommand.cc:1797-1806` |
| C2 | **`OP_COMPRESSEDPART` 分段缓冲不校验区间归属、不限并发条数** | 每个 `(hash,start,size)` 三元组新建缓冲并 `reserve(compressed_size)`,上限只卡到 9728000,`pending_compressed` 无条数上限。已连接对端发 ~1000 个各 30 字节、start 互异、`compressed_size=9728000` 的帧 ⇒ **~30KB 上行换约 9.7GB 立即分配** | 我方 `src/peer/c2c_connection.cpp:179-193`;对方 `src/Ed2kCommand.cc:1996-2014`(映射不到已请求区间即 `throw DL_RETRY_EX`) |
| C3 | **16 字节失败形态的 `OP_AICHANSWER` 不被识别** | eMule 无法生成 recovery data 时的标准应答就是仅含 file_hash 的 16 字节包;我方 decode 直接 underflow → 归入"校验失败" → requeue + retry,3 次后 `block_corrupt` **把一个健康源整个丢弃** | 我方 `src/peer/c2c_messages.cpp:763-782`、`c2c_connection.cpp:577-583`、`download.cpp:1808-1823`;对方 `src/ed2k_aich.cc:229-237` 显式识别 |
| C4 | **AICH 协商不看对端能力**(`supports_aich` 解析后全库无使用点) | 只要链接带 `h=` 就对每个源发 AICHFILEHASHREQ 并 pump 满 30s,且发生在拿到上传槽**之后** ⇒ 纯 eDonkey/旧客户端源:槽已授予却干等 30 秒不发第一个块请求 | 我方 `src/download/download.cpp:57,1611-1620,2150-2157`;对方 `src/Ed2kCommand.cc:857-867`(`aichVersion==0` 直接跳过) |
| C5 | **MD4/AICH 全文件哈希把整个文件一次读入内存** | `hash_file` / `aich_hash_file` 各分配 `file_size` 字节;共享扫描对每个文件调**两次**,下载完成再调一次。共享一个 4GB 文件 = 一次性 4GB+ 分配,`std::bad_alloc` 未被 `tl::expected` 捕获。而我们对外通告 `large_files=1`,`crypto::MD4/SHA1` 明明有流式接口 | 我方 `src/hash/ed2k_hasher.cpp:32-35`、`hash/aich_hasher.cpp:52-54`、`share/known_file.cpp:81-84`、`download/part_file.cpp:603` |
| F1 | **`read_tag` 不做 eMule 老式 tag 的"名字长度==1 → 折叠成数字 id"** | eMule `WriteTagToFile` 写 met 文件**一律用这种老式 1 字节名**。⇒ ① 解析标准 server.met(从 serverlist URL 下载来的就是这种)时 name/description/udp_flags/udp_key/混淆端口**全部丢失**;② 导入 eMule 写的 `.part.met` 时 FT_FILESIZE/FT_FILENAME 匹配失败,续传恢复失败;③ 配合 S1 的 flags=0,老式 tag 的搜索结果 name/size 全空。(Kad 模块已自行做了 1 字节名匹配,只有通用 codec 层缺) | 我方 `src/codec/tag.cpp:25-26`、`metfile/server_met.cpp:38-47`、`metfile/known_part_met.cpp:131-137`;对方 `src/ed2k_packet.cc:146-150` |

### 1.5 源生命周期与调度节律

这一维度**大部分是对齐的**(见 Part 5),缺口集中在两处配额口径和两处节律:

| # | 问题 | 后果 | 证据 |
|---|---|---|---|
| PS1 | **源表 500 上限按"累计见过"计,不是"当前存活"** | `known_sources` 全文件唯一写入是 `push_back`,**没有任何 erase 路径**(注释自述);terminal 死源、45min 冷却中的源全部占坑。热门文件几小时就见满 500 ⇒ **此后服务器/Kad/SX2 的每一轮补源全部被 break 掉**,存量源随对端下线只减不增。UI 上 `known=500` 恰好掩盖了补源已停摆 | 我方 `src/download/download.cpp:2308-2312,2325`;对方源表无上限 `src/Ed2kAttribute.cc:199-220`(500 只用于 SX 应答条数);aMule 比的是**当前**源数 |
| PS2 | **待下块暂空(块都在别的 worker 在途)时 worker 以成功态永久退休** | `batch.empty()` 且 `active_workers>1` 即和平退出,既不进 retry_pool 又被 `known_sources` 去重永久挡住,**整场下载不再回来**。收尾时最后几块被慢源 A 占着,好源 B..F 全部退休;A 若 terminal 失败(如 `block_corrupt`),workers 归零、supervisor 空转 3 轮后放弃 ⇒ **任务在 >99% 处失败,尽管 B..F 明明持有这些 part**。这正是旧审计 Part 8「瓶颈 B」的机制层根因 | 我方 `src/download/download.cpp:1679-1690,2526`;对方归为 `NO_NEEDED_PARTS` 留在源表 `src/ed2k_policy.cc:158-159`,另有 10s/60s 两档 stalled-range 回收让空闲对端抢走慢源的在途区间 `src/Ed2kCommand.cc:1015-1029,1057-1105` |
| PS3 | **TCP `GETSOURCES` 每文件 180s 一次**(对照 800s,4.4 倍频),且无新鲜度抑制 | supervisor 每轮无条件问一次,无独立记账。同一文件对同一服务器每小时 20 次(多任务翻倍),容易触发 eserver flood 保护被降权/临时拉黑 —— **届时合规的 1300s UDP 腿和登录会话会一起受损**。反衬:UDP 腿倒是有 1300s 记账,TCP 腿是真实遗漏 | 我方 `include/ed2k/download/download.hpp:187`、`download.cpp:2865-2877`、`session.hpp:85`;对方 `src/ed2k_policy.h:32`(800s)+ `ed2k_policy.cc:272-289`(300s 内有过源应答就不再问) |
| PS4 | **Kad 源查询每 180s 全量重跑,无递增退避、无源数封顶**(对照 1h→7h,20 倍频) | 每轮都发起完整迭代查找,无间隔记账、无 `>=50 源就跳过` 门、无同文件单 traversal 限制。多任务叠加后本机 IP 会撞上其它 eMule 节点的 Kad 包速率防护被标记/丢包,反过来拖累自己的路由表健康 | 我方 `src/download/download.cpp:2967-3019`、`session.cpp:913-918`;对方 `src/Ed2kAttribute.cc:1471-1489`(`peerStates>=50` 不查;`delay = 3600 * min(count,7)`) |

---

## Part 2 — 一条贯穿性主题:**能力真值**

aria2-next 的维护文档把这条写成了核心原则:「只广告已完整实现 send/receive/state/error/fallback 五条路径的能力位」,
并据此**刻意不做**加密传输、SecureIdent、Multipacket、Kad peer 能力位 —— 但对应的能力位也一律不通告。

我方反过来:通告了一批**根本没实现**的能力。这不是"少做了功能",是在主动招来自己处理不了的流量。

| 通告 | 实际 | 后果 |
|---|---|---|
| `ET_FEATURES = 0x03`(SecureIdent v3,`MuleInfo` 默认值,下载侧 `default_mule_info` 也没覆盖) | 全库无 `OP_SECIDENTSTATE/PUBLICKEY/SIGNATURE`(0x85/0x86/0x87) | 对端发起安全识别,我方永不应答 → 记 `IS_IDFAILED` → 我们**挣到的上传信用加成全部作废**,队列名次长期劣于如实通告 0 的客户端 |
| `misc1.source_exchange = 3`(SX1 v3) | 无 `OP_REQUESTSOURCES`(0x81)/`OP_ANSWERSOURCES`(0x82),只实现 SX2 | 只支持 SX1 的老客户端发 0x81,我们静默不答;反向也一个源都换不到 |
| `MuleInfo.extended_requests_version = 2`(上传侧默认构造带出去的) | multipacket 解析器不会跳过 `0x58` 子操作后附加的 part status | 采信 2 的下载方发来的 MULTIPACKET,后续 SETREQFILEID/SX2 子请求全部不答 → 该下载方拿不到 FILESTATUS,上传停摆。**且同一连接上我方 HELLO 的 misc1 写的是 0,自相矛盾** |
| UDP REASKACK 无条件按 v4 格式答 | 不解析对端 misc1 的 UDP 版本位 | UDP 版本 ≤3 的老客户端把 part-status 计数(0)读成排名,误以为已到队首 |
| 反向:跑着 Kad 却**不**通告 | `CT_EMULE_UDPPORTS` 高 16 位写死 0、misc2 kadVersion=0 | 对端无法从 TCP 握手得知我们是 Kad 节点,不会向我们 bootstrap,Kad 入站联系人增长受抑 |
| 反向:入站 HELLOANSWER 的 client_id / server ip:port / crypt 位**恒为 0** | 已登录拿到 HighID、triage 也按 `cfg.obfuscation` 接受混淆入站 | obfuscation=required 的会话里对端看到 crypt=0 后以明文回连,被自家 triage 拒绝 → 该对端永久失联;经 SX2 二次传播的连入方也全走明文 |

`MuleInfo::supports_obfuscation()` 还把 `ET_FEATURES` 低 2 位当混淆能力读 —— 那两位是 SecIdent 版本,混淆位在 misc2 bit7-9。

---

## Part 3 — P2/P3 清单(按维度,证据见附录 B)

**C2C 传输**:TCP 上用 `0xC5/0x93` 当 QUEUEFULL,该字节在 eMule TCP 命名空间是 `OP_MULTIPACKETANSWER`,
真实 aMule 收到空载荷会抛 `CEOFException` 并断连(eMule TCP 根本没有 QUEUEFULL 报文,只 UDP 有) ·
FILESTATUS 不校验回显 hash · 块请求无跨批次流水线(每批 540KiB 后一个 RTT 空窗,高速源损失 25-50%) ·
不用 MULTIPACKET(每源多付 2-3 个 RTT,高延迟源更容易在 15s setup 预算里超时被丢) ·
下载连接上完全不服务对端反向请求(对端按超时判死并断开,连带断掉我们的下载) ·
不识别 `OP_QUEUERANK`(0x5C) · 放弃传输时从不发 `OP_CANCELTRANSFER`

**上传/分享**:`OP_REQFILENAMEANSWER` 文件名长度写成 u32(eMule 是 u16,对端读出空/损坏名) ·
UDP reask 缺 `OP_FILENOTFOUND`(未共享也答 QUEUEFULL,僵尸源永不剔除我们) ·
REQUESTPARTS 无单块长度上限(一条 `(0, file_size)` 请求即触发 GB 级读盘+压缩) ·
AICHREQUEST 整文件读进内存重算(远程可触发的内存/CPU 放大) · credits 不持久化(序列化器无调用方) ·
排队序完全忽略等待时间(高分回头客永久插队,eMule 的"等得久必被服务"被打破) ·
`OP_FILEDESC` 方向弄反(对端可写我们共享文件的 rating/comment) · ASKSHAREDFILES 无权限门且条目零 tag

**服务器**:`decode_search_result` 不解析 `FT_FILESIZE_HI`(>4GiB 结果按模 4GiB 截断,据此建的任务必坏) ·
重连/换服后不重发 OFFERFILES(分享形同关闭) · `OP_REJECT` 一律映射为 login_rejected(良性拒绝放大成任务级失败) ·
`OP_CALLBACK_FAIL`(0x36) 未定义(离线 LowID 源白等 30s) · 搜索数值约束 u64 截断成 u32 ·
不发 `CT_EMULE_VERSION` · 无 `OP_GETSOURCES_OBFU` · 登录窗口内的 SERVERMESSAGE 被丢弃 · IDCHANGE 扩展字段未解析(自身公网 IP 恒报 0.0.0.0)

**服务器 UDP**:运行期从不发 `OP_GLOBSERVSTATREQ`(服务器 UDP 能力只能来自 server.met 静态记录,永不发现也永不刷新) ·
UDP 学到的 LowID 源不记来源服务器,却经"当前登录服务器"发回调(必然 CALLBACK_FAIL,known_sources 虚高) ·
全局 UDP 恒取前 20 台无轮转(表长 >20 时尾部永不被问) · 应答等待窗硬上限 2s 且 socket 用完即弃 ·
失败服务器无退避 · 冷却记账分裂在 Session 表与每次 `dl.run` 的新表之间

**源策略**:`FILEREQANSNOFIL` 判 terminal **永久**除名(aMule 是 45min 到期复活;稀有文件的每个 NOFIL 都是不可逆减员,
而对端稍后开始下同一文件是常态) · 源交换请求侧只发 SX2,对只支持 SX1 v2/v3 的老客户端一条都不问 ·
不识别 `OP_QUEUERANK`(0x5C),这类对端等满 30s 判超时 → 600s 退避反复重拨,既不进排队等待也不登记 UDP 保活 ·
握手阶段的 `timed_out`(连 HELLO 都没应答、根本没发过文件请求)也吃 600s 反封禁退避,起步和恢复被无谓拖慢

**Kad**:应答 SEARCH_RES 不按 50 条分包(超过 ~20-30 个源就 IP 分片,NAT 后被丢,我们的索引服务"有内容后反而失效") ·
Kad 包从不 zlib · 索引侧无容量上限且 load 恒回 0(纯远程可触发的内存 DoS,还主动吸引更多发布流量) ·
publish 采信发布者自报的 `TAG_SOURCEIP`(**我方成为源注入反射器**:批量 publish 指向受害者的条目,
此后每个向我们查该 hash 的下载者都会去拨受害者) · 无条件接受 buddy 角色但 `CALLBACK_REQ` 是黑洞
(那个 LowID 节点从此对全网不可达,我们主动废掉一个真实源) · `FIREWALLED2_REQ` 只回 IP 不做 TCP 回连 ·
受限搜索(0x8000)判错不应答、`start_position` 忽略 · nodes.dat 写私有格式 eMule 读不了 · 运行期从不 publish

**编解码/链接**:ed2k 链接不解析 `|sources,ip:port|` 段 · 不做百分号解码(`ed2k://%7Cfile%7C...` 整条拒收,
文件名保留 `%20`) · UDP 应答泵遇单个畸形报文即中止整个请求(一个伪造的 1 字节包就能杀死在途取源) ·
tag 类型 Bool/BoolArray 无分支(带一个 bool tag 就丢弃整批搜索结果) · TCP 帧未知协议字节不断连 ·
AICH base32 只认大写 · `to_string` 不输出 `p=`、不百分号编码 · server.met 的 dynip tag 不支持

---

## Part 4 — 我方是对的,不要照抄 aria2-next

复核过程中确认参照实现有错、**我方按 eMule 标准写得对**的地方,记下来防止后续被"对齐"带偏:

1. **`OP_QUEUERANKING`**:我方 `0xC5` + 12 字节载荷(aMule `UploadClient.cpp:588-590` 同款);
   aria2-next 用 eDonkey 协议 + 4 字节 u32 —— 那个会被真实 eMule 判协议错并断连
2. **I64 数据/请求包的协议标记**:我方按 aMule 用 eMule 协议且逐包按实际偏移选宽窄;
   aria2-next 恒用 eDonkey 协议、整请求锁定一个宽度
3. **Kad 关键字 target 的字节序**:我方与 eMule 一致;照抄 aria2-next 会把关键字搜索打到错误的 Kad 地址,结果恒空
4. **`LARGEFILES` 有而 `EXT_GETSOURCES2` 无的服务器**:我方照发老版 `0x9A` 裸 hash(与 eMule 一致,能拿到源);
   aria2-next 直接放弃这些腿
5. **MULTIPACKET 以多个独立标准应答包回复**而非聚合 `OP_MULTIPACKETANSWER`:eMule/aMule 对这些 opcode 都有同语义的独立处理器,行为等价
6. **数据包按 10240 字节分片发送**(eMule 惯例);aria2-next 每个请求区间一整包
7. **AICH 用作全量逐块前置校验**而非 eMule 的失败后恢复(ICH):每 part 多一次 RTT + ~1-2KB,
   换来坏块在 180KB 粒度即时发现(eMule 要等 9.28MB 组装完)。受信 root 来自链接,密码学上不弱于标准做法,属合理分歧
8. **收到 QUEUERANKING 后保持 TCP 被动等 `ACCEPTUPLOADREQ`**(aria2-next 是收到即断连):
   对端若在 40s 空闲窗口内发槽,我们能在原连接上零延迟接受;排队期间已交还并发名额,代价只是一个空闲 socket。
   净优势 —— 但**前提是 P0-5 修好**,否则对端断开后那半边通路是断的

---

## Part 5 — 已核对且对齐的部分(覆盖面证明)

源生命周期与调度策略这一维度,复核确认**大部分已经对齐甚至更保守**,缺口只是 1.5 节那 4 条:

- 并发上限 20 = 对照 `DEFAULT_PEER_CONNECTIONS`;排队/退避/LowID 回调等待均不占额度
- 反封禁:TCP `STARTUPLOADREQ` 与两条 UDP `REASKFILEPING` 共用一份 per-(ip,port) 相位账本,
  间隔 600s > `MIN_REQUESTTIME` 590s;影子计分 +3/-1/阈值 10 对齐 aMule `CheckForAggressive`
- 排队保活与 TCP 连接解耦的常驻 UDP reask 循环(600s,比对照的 1300s 更频但仍在 590s 下限之上)
- 死源冷却 45min / LowID 60min 对齐 aMule `CDeadSourceList` per-file 档,到期由 supervisor 直接复活
- `OUTOFPARTREQS` 按 `NO_NEEDED_PARTS` 语义:断开、短冷却复活、不判死源
- 全局 UDP 取源 per-server 1300s 节律 + GETSOURCES2/LARGEFILES 能力分流
- `REASKFILEPING` 裸 16 字节 hash + 通告 `udp_version=4`/`extended_requests=0` 的自洽组合;REASKACK 自适应解析 v4 前置 part 状态
- LowID 处理:自己 HighID 走服务器 CALLBACKREQUEST + 入站按 client_id 精确路由;自己 LowID 时不建 listener、LowID 候选跳过;双 LowID 不秒失败
- Kad 源 type 0/1/4=直连、3/5/6=callback-only 的分类与对照完全一致
- SX2 节流 per-peer 40min/160min + 应答 500 上限 + 自身回环过滤,比对照(per-connection 一次)更保守
- 块分配:3 槽 `REQUESTPARTS` 流水线、块不跨 part 边界、>4GiB 走 I64、部分服务精确按 (start,end) 匹配 requeue
- setup 竞速窗口 = `max_peer_connections`,竞速失败者不丢弃全部转 worker(旧审计 Part 8「瓶颈 A」已修)
- pause/resume 的反封禁账本 Session 级存活 + grace 提前放行,是**比对照多出来**的合理扩展

其余维度也各有一份 aligned 清单(HELLO/MuleInfo 字段布局、`0xD4` 解包、tag 编码、bitmap 语义、
`REQUESTPARTS` 结束偏移 exclusive、Kad 关键字 target 计算等),见工作流产物。

---

## 附录 A — `GAP_AUDIT_vs_aMule.md` 条目在 v2.10.0 的现状

逐条查代码(不看提交信息)后的判定:

**已修**(21):Part0-1/2/5/6/7、P0-1..P0-6、P0-10、P1-1、P1-2、P1-15、F1..F5、Part6-1、Part6-2

**部分**(4):P1-8(peer 侧 590s ledger 已达标,服务器 GETSOURCES 仍 3 分钟未对齐 800s) ·
P1-9(按 credits 插队排序已有,无周期重排、槽数不自适应) · P1-10(反封禁 ledger 跨 pause 存活,
但 resume 仍从 GETSOURCES 重来,源集合与排队位置不保留) · P1-14(引擎内 AICH 已通,
但 `session.cpp:996` Builder 固定 `.aich(std::nullopt)`,Session 路径实际没启用) ·
Part6-4(known_sources 仍只增不减作去重表,但死源经 retry_pool 冷却复活)

**仍开**(15):Part0-3 UPnP/NAT-PMP 零代码 · Part0-4 = 本文 S3 · Part0-8 = 本文 U3 ·
Part0-9 / P0-7 Kad 有害 handler(本文 Part 3 Kad 段) · Part0-10 / P0-9 user hash 硬编码 + credits 不落盘 ·
P0-11 AICH 全文件读内存 = 本文 C5 · P1-3 部分文件分享 = 本文 U5 · P1-4 rearest-first/endgame(`grep` 零命中) ·
P1-5/6/7 Kad = 本文 K2/K3/K7 · P1-11 A4AF · P1-12 C2C 双向化 · P1-13 `.part.seeds` · Part6-3(既定设计)

**注意**:`user hash 默认值仍是硬编码 `0123456789abcdef...``(`session.cpp:479`,`preferences.cpp` 无该字段)。
aria2-next 把这条记为踩过的坑:「原实现从每进程 sessionId 派生 client hash,重启即换身份,
远端队列与积分被重置」—— 我们比那个更糟,是**所有部署共用同一个身份**。

## 附录 B — 完整证据表

`GAP_AUDIT_vs_aria2-next_evidence.md`:全部 122 条,含双侧 `file:line`、后果描述、修复提示,
以及每条的对抗式复核笔记(**被下调严重度的理由都在笔记里**,例如 K8/K9 的影响范围被复核缩小)。
文末还附了各维度"已核对且双方一致"的清单。

8 条 `unverified`(复核未覆盖,勿当结论):Kad 路由表验证位与死节点淘汰的细节部分、
`KADEMLIA2_REQ` 首字节语义、`FIREWALLED2_REQ` 的 TCP 回连义务,以及 kad 维度另外几条。

## 审计方法

9 个协议维度(C2C 握手 / C2C 传输 / 服务器 TCP / 服务器 UDP / Kad / 上传分享 / 哈希与 AICH /
源策略 / 编解码与链接)各一个独立 agent 双向读码,再各配一个对抗式复核 agent 重新亲自读被引用的位置,
逐条尝试反驳:行号内容是否属实、对我方行为的描述是否断章取义(漏看别处的处理路径、调用方、
或被测试固化的行为)、对参照实现的描述是否属实、严重度是否夸大。默认怀疑,复现不出即判 refuted。

另有两个上下文 agent:一个读 aria2-next 的 `docs/maintenance/` 与 capability-ledger 提取其"刻意不做"
与"踩坑后加固"清单(Part 2 的组织原则来自这里),一个逐条核对旧审计条目在当前代码的真实状态(附录 A)。
