# 附:逐条证据表 — ed2k-engine-cpp v2.10.0 vs aria2-next

生成自 2026-07-27 的 9 维度对比工作流(20 个 agent,每条发现都过了一遍对抗式复核)。
正文与优先级解读见 `GAP_AUDIT_vs_aria2-next.md`,本文件是它的证据底稿。

`verdict`:`confirmed` = 复核完全站住 · `adjusted` = 结论成立但严重度/细节已修正(理由见复核笔记) · `unverified` = 复核未覆盖,**不要当结论用**

`kind`:`wrong` = 实现错误(违反协议或行为有害) · `flaw` = 有瑕疵/次优 · `missing` = 缺失 · `divergent-ok` = 不一致但我方做法同样合理甚至更对

共 122 条:P0 5 · P1 29 · P2 44 · P3 44;复核 confirmed 90 · adjusted 24 · unverified 8

## [P0 · wrong · confirmed] (hash-aich) 文件大小恰为 PARTSIZE(9728000)时下载侧跳过 hashset 请求并把 file_hash 当作 part0 的 MD4,该 part 永远校验不过,下载死循环

**我方**:两处 fetch 路径都用 `if(size > PART_SIZE)` 才请求 OP_HASHSETREQUEST(download.cpp:226 与 :639);size==PART_SIZE 时传空 part_hashes,PartFile 构造器自合成 part_hashes={file_hash}(part_file.cpp:125),part 满后用它做 MD4 比对(part_file.cpp:396, :488)。但我方自己的哈希器(Red 变体)对恰整倍数文件追加空尾 part,file_hash=MD4(parthash||MD4(""))≠该 part 数据的 MD4(ed2k_hasher.cpp:16-23)

**aria2-next / eMule 标准**:aria2-next hashSetPartCount: size/PARTSIZE 为 0 才免 hashset,否则 fullParts+1——size==PARTSIZE 时=2,必请求 hashset 并强校验 count 与 root 重算(ed2k_hash.cc:216-223, Ed2kCommand.cc:848-851, 1865-1875)。eMule 同义:ED2KPartHashCount = size/PARTSIZE(非零则+1),恰 1 个 PARTSIZE 的文件有 2 hash 的 hashset,part0 校验用 hashset[0] 而非 file_hash

**后果**:下载任何 9728000 字节整(及协议上被视为 2-hash hashset 的恰整倍数单数据 part)文件:part0 组装完成 → MD4(数据) != file_hash → block_corrupt + reset_part → 整 part 重下,无限循环,永不 complete;每轮浪费 9.28MB 流量

**证据** — 我方 `src/download/download.cpp:226,639; src/download/part_file.cpp:125,396; src/hash/ed2k_hasher.cpp:16-23` · 对方 `aria2-next src/ed2k_hash.cc:216-223; src/Ed2kCommand.cc:1826-1831,1865-1875`

**修**:把请求条件改为 size >= PART_SIZE(即 hashSetPartCount>0),并让 PartFile 校验用 hashset 的 part_hashes[0];或校验 hashset count == size/PARTSIZE+1

**复核笔记**:重读 download.cpp:226/:639 均为 `if(size > PART_SIZE)` 才 request_hashset,size==PART_SIZE 走空 part_hashes;part_file.cpp:125 构造器 `if(part_hashes.empty()) part_hashes.push_back(file_hash)`,:394-406(sync) 与 :486-488(async) 用 part_hashes[p] 做 MD4 比对;ed2k_hasher.cpp:16-17 确认 Red 变体对 n%CHUNK_SIZE==0 追加 MD4("") 空尾,故协议标准 file_hash=MD4(h0||MD4(""))≠MD4(9728000B 数据)。aria2-next ed2k_hash.cc:216-223 hashSetPartCount(PARTSIZE)=2,Ed2kCommand.cc:848-851/1826-1831 必请求 hashset,1865-1875 强校验 count+root。唯一措辞瑕疵:block_corrupt 为 terminal 错误(download.cpp:95,2547),每个源被永久弃用而非同源死循环——但有新源就继续整 part 重下,文件永不 complete,P0/wrong 成立。

## [P0 · wrong · confirmed] (hash-aich) 文件 ≤ 184320 字节且 AICH 激活时 verify_block 结构性永假(根即叶,ident==1 被排除),导致小文件下载全源耗尽失败;上传侧对同类文件还会发出带 ident=1 的非法 recovery 包

**我方**:AICHChecker::verify_block:叶 ident 经 leaf_ident 求得;文件 ≤ AICH_BLOCK_SIZE 时整树只有根(ident=1),而构建 map 时显式跳过 identifier==1(aich_checker.cpp:85-87),叶查找必失败(:91-94);rebuild 在 data_size<=base 且未提供时返回 nullopt(:44)。下载路径 aich_active 时逐块先 verify 再写盘,失败 requeue,retry>max_retries 即 block_corrupt 弃源(download.cpp:1786-1823)。上传侧 recovery_for 对整文件≤EMBLOCK 会 collect_leaves 出 {ident=1, SHA1(全文件)} 并照发(upload_session.cpp:51-57,66-68,92-100)

**aria2-next / eMule 标准**:eMule/aria2 对 partSize<=EMBLOCKSIZE 根本不生成/不接受 recovery data:aria2 parseAichRecoveryData 直接拒 partSize<=EMBLOCK(ed2k_aich.cc:256-258),识别符==1 视为非法(:269),Ed2kSharedFile 拒绝为 partSize<=EMBLOCK 造包(Ed2kSharedFile.cc:203-205);且二者只在 part 级 MD4 失败后才用 AICH,小文件用不到

**后果**:带 h= 的 ed2k 链接下载 ≤180KB 文件:每个支持 AICH 的源协商成功后,首块 verify_block 必失败(对 eMule 源:eMule 只回 16 字节失败 AICHANSWER,我方 decode 也报错),3 次重试后 block_corrupt 弃源,轮完所有源后下载失败——数据本身完好也无法落盘。上传侧发出的 ident=1 包会被 eMule/aria2 解析器整包拒收

**证据** — 我方 `src/download/aich_checker.cpp:44,85-94; src/download/download.cpp:1786-1823; src/share/upload_session.cpp:51-68,92-100` · 对方 `aria2-next src/ed2k_aich.cc:256-258,269; src/Ed2kSharedFile.cc:203-205`

**修**:文件(或 part)尺寸 ≤ EMBLOCKSIZE 时禁用 AICH 逐块校验(该块的完整性由 part 级 MD4 兜底);上传侧对此类请求回 16 字节失败 AICHANSWER

**复核笔记**:重读 aich_checker.cpp:67 root_base=(size<=PART_SIZE)?AICH_BLOCK_SIZE:PART_SIZE、:84-87 建 map 跳过 identifier==1、:91-94 叶查找(文件≤184320 时 leaf_ident 返回 1,必 miss)、:44 rebuild 对叶级未提供返回 nullopt;download.cpp:1786-1823 确认 aich_active 时 proof 失败/verify 失败 requeue+retry,>max_retries 即 block_corrupt(terminal 弃源);upload_session.cpp:49-61 collect_leaves 对 n<=base 推入 {ident, SHA1(全文件)},recovery_for(:90-101) 对 n<=AICH_BLOCK_SIZE 时 ident=1 照收照发。aria2-next ed2k_aich.cc:256-258 拒 partSize<=EMBLOCK、:269 拒 ident==1,Ed2kSharedFile.cc:203-205 拒造包。AICH_BLOCK_SIZE=184320 已核(aich_hasher.hpp:9)。注:协商失败/不支持 AICH 的源仍可正常下载,但主流 eMule 源均会应答 AICHFILEHASHANS(小文件根=SHA1(全文件),与链接 h= 相符)→ aich_active=true → 必死。P0/wrong 成立。

## [P0 · wrong · confirmed] (policy-sources) 入站连接从不路由给下载状态机, 对端回连发槽的 ACCEPTUPLOADREQ 被上传 sink 吞掉, 排队到头即丢槽

**我方**:InboundListener::route 只有三条去向: 按 client_id/ip 匹配 LowID 回调 waiter、交 upload_sink、丢弃 (inbound_listener.cpp:172-226); 下载 worker 收到 QUEUERANKING 后只在自己拨出的那条 TCP 上等 ACCEPTUPLOADREQ, 对端约 40s 断开后 worker 转入 600s 退避 (download.cpp:1946-1951, 2587-2591), 期间没有任何 waiter 登记; upload_session 只发送 ACCEPTUPLOADREQ, 从不处理接收 (upload_session.cpp 仅 372/380/653 三处发送)

**aria2-next / eMule 标准**:aria2-next 把每条入站 peer 连接直接挂到活跃下载 (Ed2kListenCommand.cc:104-131 accept 后构造 incoming Ed2kCommand), 其 handlePeerPacket 对 OP_ACCEPTUPLOADREQ 立即 markEd2kPeerAccepted + queuePeerPartRequest (Ed2kCommand.cc:1897-1902); eMule 标准流程正是: 上传方轮到排队者时若 TCP 已断, 主动回连并发 ACCEPTUPLOADREQ

**后果**:eD2k 热门源几乎必然先排队, 而 eMule 上传方对排队中的下载方 ~40s 即断 TCP, 轮到我们时以回连方式发槽——该回连被我方分诊交给分享上传 sink(或直接丢弃), ACCEPTUPLOADREQ 无人消费, 对端等不到 REQUESTPARTS 便收回槽并把我们移出队列。排几小时队的结果系统性作废, 只有恰好在我方 600s 周期重拨的那次会话里被当场接受才拿得到槽——与真网实测『能下但像卡死』直接吻合

**证据** — 我方 `src/peer/inbound_listener.cpp:200-226; src/download/download.cpp:1946-1951` · 对方 `src/Ed2kListenCommand.cc:104-131; src/Ed2kCommand.cc:1897-1902`

**修**:route() 增加第 0 步: HELLO 的来源 IP(或 user_hash)命中任一活跃下载的排队/死源表时, 把连接交给该下载(新起一个『入站 worker』复用 run_source_session 的 accepted 分支), 使 ACCEPTUPLOADREQ/QUEUERANKING 能在入站连接上被消费

**复核笔记**:重读 inbound_listener.cpp:172-226: route() 实际五步(client_id waiter → ip waiter → upload_sink → 无期望FIFO兜底(仅无sink时) → 丢弃), 生产路径下等价于发现所说的三条去向; accept_peer 的 waiter 登记全仓库仅 download.cpp:612/1518 两处, 都在 LowID setup 阶段, 排队退避期间确无登记。queue_wait_phase 1946-1951 把 connection_closed 转 upload_queued, 2533/2587-2591 使其吃 max(backoff,600s); upload_session.cpp 372/380/653 仅发送 ACCEPTUPLOADREQ, 收侧无任何 0x55 消费。aria2-next Ed2kListenCommand.cc:102-137 accept 后构造 incoming Ed2kCommand 挂到活跃下载, Ed2kCommand.cc:1897-1902 对 OP_ACCEPTUPLOADREQ 立即 markAccepted+queuePeerPartRequest, 引用属实。F4 的 UDP 保活(queued_reask_supervisor)维持了排队位, 反而加重后果: 位置保住了、发槽时刻的回连却被吞, 只剩 600s 周期重拨恰好撞上发槽窗口这一条晋升路。P0/wrong 成立。

## [P0 · wrong · confirmed] (server-tcp) OP_OFFERFILES 条目缺少 client_id(4B)+port(2B) 字段, 整包 wire format 错误

**我方**:encode_offer_files 每条目只写 hash16 后直接写 u32 tagcount + taglist(messages.cpp:49-56), 且该错误布局被单测锁定(tests/server_messages_test.cpp:94-108 断言 hash 后紧跟 tagcount)。另附带发了服务器语境下非标准的 0x11 字符串 AICH tag。

**aria2-next / eMule 标准**:aria2-next createOfferFilesPayload 在 hash 后写 packUInt32(clientId)+packUInt16(clientPort) 再写 tagcount(Ed2kShareIndex.cc:251-253, 传入 highId 时的真实 id/port); eMule 标准还有 0xFBFBFBFB/0xFBFB(完整文件)与 0xFCFCFCFC/0xFCFC(部分文件)特殊标记。

**后果**:调用 set_shared_dirs 发布分享时, 服务器把我方 tagcount 的 4 字节读成 client_id、把首个 tag 的前 2 字节读成 port, 再从错位偏移读出垃圾 tagcount → 整包解析失败, eserver 通常直接断连甚至临时拉黑; 分享文件永远不会进入服务器索引, 别人搜不到也取不到我方为源。

**证据** — 我方 `src/server/messages.cpp:46-59` · 对方 `Ed2kShareIndex.cc:230-274 (esp. 251-253)`

**修**:hash 后补写 client_id(u32 LE)+port(u16); 参照 eMule: 支持压缩的服务器用 0xFBFBFBFB/0xFBFB(完整)与 0xFCFCFCFC/0xFCFC(部分), 否则用登录获得的真实 id/port; 去掉非标准 AICH tag; 同步修正单测。

**复核笔记**:重读 src/server/messages.cpp:46-59: encode_offer_files 确实 hash16 后直接 u32(tagcount)+taglist, 无 client_id/port。tests/server_messages_test.cpp:94-108 确实锁定该布局(r.hash16() 后立即 read_taglist(r, r.u32()))。AICH 0x11 字符串 tag 属实(opcodes.hpp:37 FT_AICH_FILEHASH=0x11, messages.cpp:54)。aria2 侧属实: Ed2kShareIndex.cc:251-253 hash 后写 packUInt32(clientId)+packUInt16(clientPort), 调用方 Ed2kCommand.cc:671-672 传 state->highId ? 真实 id/port : 0。缺 6 字节导致服务器从错位偏移读 tagcount, 整包必然解析失败, 分享发布功能整体不可用 → P0/wrong 成立。

## [P0 · wrong · confirmed] (upload-share) 上传槽/队列条目在绝大多数会话终止路径上永久泄漏:清理只挂在 recv 的 connection_closed 分支,handle()/发送路径的断连与超时不清理,且 tick() 无人调用

**我方**:run() 仅当 recv_packet 返回 connection_closed 时才 queue_->remove(upload_session.cpp:638-640);handle() 内部发送失败(send_requested_parts 途中对端断开,net/connection.cpp:114 把所有读写错误都映射为 connection_closed)经 663 行 `co_return tl::unexpected(hr.error())` 原样退出,不清理;非排队态 60s per-op 超时(session.cpp:1214 传 60s)同样直接退出不清理。UploadSession 无析构清理(upload_session.hpp:21-117),run_upload 收尾也不清理(session.cpp:1197-1218),UploadQueue::tick() 在生产代码零调用、Entry 无时间戳无法过期(upload_queue.hpp:59-63)

**aria2-next / eMule 标准**:aria2-next 在连接关闭钩子 onClosed 里无条件 getEd2kUploadQueue()->remove(endpoint_)(Ed2kCommand.cc:329-334),任何退出路径都会走到;eMule 另有 MAX_PURGEQUEUETIME 定时清逐兜底

**后果**:最常见的上传终止方式——对端在我们泵 SENDINGPART 期间关闭/RST——每次都泄漏一个 active_ 槽位;累计 max_upload_slots(默认 10)次后 enqueue 对所有新请求只能返回 queued/full,且泄漏的队首 Entry 因 tick() 无人调用、晋升条件要求队首本人轮询(upload_queue.cpp:16)而永久堵死整条队列:长时间运行后分享能力不可逆地衰减到零,直到重启

**证据** — 我方 `src/share/upload_session.cpp:638-640,662-663; src/net/connection.cpp:114; src/session/session.cpp:1214` · 对方 `src/Ed2kCommand.cc:329-334`

**修**:run() 以 scope guard 在一切退出路径调用 queue_->remove(peer_->user_hash);另给 UploadQueue 条目加时间戳并周期清逐(eMule MAX_PURGEQUEUETIME)

**复核笔记**:重读 upload_session.cpp:627-665(run 主循环)、638-640(唯一 queue_->remove 调用点)、662-663(handle 错误原样退出)、upload_session.hpp(无析构清理)、session.cpp:1197-1218(run_upload 只 (void) 丢弃结果、60s per-op)、upload_queue.{hpp,cpp}(Entry 无时间戳;grep 证实 tick() 在 src/ 零调用、remove 仅 638 一处)。net/connection.cpp:212/226/238 证实 send/recv 错误(除 operation_aborted→timed_out)均映射为 connection_closed,故对端 RST 于 SENDINGPART 泵送期间 → send 失败 → handle 错误 → 663 行退出不清理;非排队态 60s 超时走 660 行同样不清理。默认 max_upload_slots=10(session.hpp:99)。aria2-next 侧核实为 ~Ed2kCommand 析构(Ed2kCommand.cc:323-334)而非 'onClosed 钩子',但任何退出路径必经析构,语义等同。两处细节偏差:引用的 connection.cpp:114 实为 SOCKS5 代理路径(真正映射在 212),'onClosed' 应为析构函数;另注意同 user_hash 重连后 enqueue 命中 has_slot 复用泄漏槽、若该次以 recv connection_closed 收尾可回收——但依赖泄漏者本人回归且优雅断开,不改变系统性泄漏结论。P0/wrong 成立。

## [P1 · flaw · confirmed] (c2c-handshake) LowID 回调 acceptor 握手内阻塞等待对端 EMULEINFO, 而现代 eMule 系客户端在收到带全套 eMule tag 的 HELLOANSWER 后根本不会发 EMULEINFO

**我方**:handshake_acceptor_with_mule_info 在发出 HELLOANSWER 后同步 pump_until(op::EMULEINFO, min(timeout, kMuleHandshakeTimeout=5000ms)); pump_until 对等待期间到达的其它包(除 QUEUERANKING/FILEREQANSNOFIL 转错误外)一律 continue 丢弃。该路径用于所有 LowID 回调源的首次握手(download.cpp:625)与排队重握手(download.cpp:1547)。

**aria2-next / eMule 标准**:aria2-next 完全事件驱动: 收到 HELLO 立即答 HELLOANSWER 并 queuePeerFileRequest(Ed2kCommand.cc:1797-1806), 不等任何 EMULEINFO; EMULEINFO 仅在真的到达时才应答(Ed2kCommand.cc:1607-1613), queueEmuleInfo 只以 answer=true 被调用过一次(1610)。所需能力信息直接从 HELLO tag 解析(parsePeerHelloPayload)。我方引擎自己也在 upload_session.cpp:237-244 记录了同一结论并在上传侧改成了事件驱动, 但下载 acceptor 侧未同步。

**后果**:对真实 eMule/aMule(HELLO 含 tag 时对端标记 IP_EMULEPROTPACK, 永不发 EMULEINFO): 每次 LowID 回调握手固定空等 ~5s 才发出第一个文件请求, 排队保活的每轮重握手同样 +5s; 若对端回连即发 ACCEPTUPLOADREQ(aMule 的 LowID 发槽路径, 正是本仓库 download.cpp:124-126 注释所述场景), 该包在 5s 窗口内被 pump_until 当噪声静默吞掉, 槽位授予信号丢失。

**证据** — 我方 `src/peer/c2c_connection.cpp:455-457; include/ed2k/peer/c2c_connection.hpp:62; src/download/download.cpp:625-627,1547` · 对方 `src/Ed2kCommand.cc:1607-1613,1797-1814; src/ed2k_peer.cc:679-720`

**修**:acceptor 侧照搬 upload_session 的 A8 方案: 不在握手内等 EMULEINFO, 改为握手后消息循环里遇到 EMULEINFO 才应答并合并信息; 对端能力以 HELLO tag(decode_hello 已解出)为准。

**复核笔记**:重读 c2c_connection.cpp:441-464(handshake_acceptor_with_mule_info 在 455-456 pump_until(EMULEINFO, min(timeout, kMuleHandshakeTimeout=5000ms)))与 364-378(pump_until 对非目标包除 QUEUERANKING/FILEREQANSNOFIL 外一律 continue 丢弃, ACCEPTUPLOADREQ 确会被静默吞), hpp:62 确认 5000ms。两个调用点属实: download.cpp:625(fetch_hashset 首次握手)与 1547(setup_source_phase; 2054 行注释证实 peer_worker 外层重连循环每次尝试都走它——严格说是『每次重连尝试』而非『排队保活每轮』, 措辞略宽但不改变结论)。upload_session.cpp:237-244 A8 注释确认上传侧已改事件驱动且明文记录了同一缺陷机理。aria2 侧属实: Ed2kCommand.cc:1797-1806 收 HELLO 即答 HELLOANSWER+queuePeerFileRequest, 1607-1613 EMULEINFO 仅到达才应答, queueEmuleInfo(true) 全仓库仅 1610 一处。download.cpp:123-126 注释确证 LowID 发槽场景(对端回连即发 ACCEPTUPLOADREQ)存在, 该包落在 5s 窗口内即被吞且无恢复路径(eMule 对已授槽客户端的重复 STARTUPLOADREQ 不重发 ACCEPT)。P1/flaw 成立。

## [P1 · wrong · confirmed] (c2c-transfer) 上传侧 OP_REQUESTPARTS 不校验请求方是否持有上传槽, 排队中的对端可直接抽数据

**我方**:handle() 收到 REQUESTPARTS/REQUESTPARTS_I64 后只查文件存在性, 立刻 send_requested_parts 发数据 (upload_session.cpp:410-419), 完全不查 queue_->has_slot(peer_->user_hash)。也就是说被我们答过 QUEUERANKING(排队中)、甚至从没发过 STARTUPLOADREQ 的对端, 只要直接发 OP_REQUESTPARTS 就能拿到全速数据。

**aria2-next / eMule 标准**:queuePartAnswers 在发任何 SENDINGPART 之前先判 `uploadQueue_->isUploading(endpoint_)`, 不是上传态就改回 OP_QUEUERANKING 并且一个字节都不发 (Ed2kSharedResponder.cc:281-285); aMule 同样只由 m_uploadinglist 里的 client 触发上传线程发包。

**后果**:max_upload_slots / max_upload_queue_length / UploadBandwidthThrottler 的槽位语义全部失效: 任意多个排队中的对端(或一个不守规矩的客户端)并发发 REQUESTPARTS 即可无限占用上行带宽, 我方仍以为只有 N 个活跃上传; 排在队首的合法对端反而因上行被抢占而拿不到速度。

**证据** — 我方 `src/share/upload_session.cpp:410` · 对方 `src/Ed2kSharedResponder.cc:281`

**修**:send_requested_parts 之前加 `if(queue_ && (!peer_ || !queue_->has_slot(peer_->user_hash))) 回 QUEUERANKING 并 return`。

**复核笔记**:完全属实。upload_session.cpp:410-419 的 REQUESTPARTS/REQUESTPARTS_I64 分支只做 decode + files_.find, 随后直接 send_requested_parts, 全文件无 has_slot 调用(grep has_slot: 仅 upload_queue.cpp:11/72、头文件与 3 个测试, 生产上传路径零调用)。handle() 是平铺分派, 没有任何"必须先 STARTUPLOADREQ/ACCEPTUPLOADREQ"的前置状态门。UploadQueue::has_slot 已存在且语义正确。参考侧属实: Ed2kSharedResponder.cc:281-285 在任何 SENDINGPART 之前判 `uploadQueue_->isUploading(endpoint_)`, 不是上传态就改回 OP_QUEUERANKING 且一字节不发。
补充(有利于修复而非反驳): tests/upload_session_test.cpp:448/498/539/600 确实存在"握手后直接 REQUESTPARTS"的用例, 但它们都用不带 queue 的构造器(UploadSession(socket, db, hello, disk_executor)), queue_==nullptr, 因此 fix_hint 里 `queue_ &&` 的守卫不会打破既有测试。P1 维持。

## [P1 · wrong · confirmed] (c2c-transfer) 上传会话非正常结束(超时/handle 出错)不释放上传队列条目, 槽位永久泄漏

**我方**:UploadSession::run 只在 recv 返回 connection_closed 时调 queue_->remove (upload_session.cpp:638-641); 读超时 (`co_return tl::unexpected(rp.error())`, :660) 与 handle() 失败 (:663) 两条路径直接返回, 既不 release 也不 remove。session.cpp::run_upload 也只是 --active_uploads, 不碰队列 (session.cpp:1214-1217)。UploadQueue 没有任何基于时间的过期机制 (upload_queue.cpp 全文只有 enqueue/tick/release/remove)。

**aria2-next / eMule 标准**:Ed2kCommand 析构函数无条件把该端点从上传队列移除, 与退出原因无关: `getEd2kUploadQueue()->remove(endpoint_)` (Ed2kCommand.cc:329-334)。

**后果**:任何一个拿到槽位后静默 60s 的对端(NAT 超时、对端崩溃、半开连接)会在 active_ 里永久占位。达到 max_upload_slots 次之后, UploadQueue::enqueue 对所有新请求恒返回 queued/full: 我方对外表现为"永远不再接受任何上传", 排队者永远等不到晋升, 分享侧完全停摆, 且 credits 因零上传持续恶化, 反过来降低我方在别人队列里的优先级。

**证据** — 我方 `src/share/upload_session.cpp:660; src/share/upload_queue.cpp:65` · 对方 `src/Ed2kCommand.cc:331`

**修**:在 UploadSession::run 的所有返回路径(或析构/RAII guard)统一 queue_->remove(peer_->user_hash); 另外给 UploadQueue 加基于 last_seen 的过期清理。

**复核笔记**:逐行核对属实。upload_session.cpp:637-641 只有 connection_closed 一条路径调 queue_->remove; :642-659 的排队短轮询 timeout 走 continue; :660 `co_return tl::unexpected(rp.error())`(非排队态读超时, run 的 timeout 由 session.cpp:1214 传入 60s)与 :663 handle() 失败两条路径都直接返回, 既不 release 也不 remove。session.cpp:1197-1219 run_upload 只 --active_uploads。upload_queue.cpp 全文只有 enqueue/tick/release/remove/has_slot/rank/find_queued, 无任何时间维度过期。参考侧属实: Ed2kCommand.cc:323-334 析构函数无条件 `getEd2kUploadQueue()->remove(endpoint_)`。
影响链复核成立: active_ 被泄漏条目占满后 enqueue(upload_queue.cpp:26 `active_.size() < max_slots_`)恒不成立, 新请求全部落进 queued_; tick() 的 `while(active_.size() < max_slots_)` 也永远不放行 -> 分享侧永久停摆。max_upload_slots 默认 10, 10 次静默超时即可触发。P1 维持。

## [P1 · wrong · confirmed] (c2c-transfer) OP_COMPRESSEDPART 分段缓冲既不校验 start 属于已请求区间, 也不限制并发挂起分段数, 可被远程放大成 GB 级分配

**我方**:accumulate_blocks 对每个 (hash,start,compressed_size) 三元组新建一个 PendingCompressed 并 `pending.data.reserve(seg->compressed_size)` (c2c_connection.cpp:181-193)。compressed_size 上限只卡到 PART_SIZE=9728000 (:179), 但 pending_compressed 向量本身无条数上限, 且从不检查 seg->start 是否落在本次请求的三个区间内 —— 任何 hash 匹配的分段都会开一个新缓冲。

**aria2-next / eMule 标准**:aria2-next 收到 COMPRESSEDPART 后必须先把 header.begin 映射到该 peer 当前 requestedParts 里的某个区间, 映射不到就 `throw DL_RETRY_EX("Unexpected compressed ED2K part range.")` (Ed2kCommand.cc:2001-2015); 且每个区间只有一个流式 inflater, 输出上限 min(BLOCK_LENGTH, block.end-writeBegin) (:2023-2030), 不做按压缩长度预留。

**后果**:已连接的对端(任何我们主动拨号的源都可以)发 ~1000 个各 30 字节、start 互不相同、compressed_size=9728000 的 COMPRESSEDPART 帧, 即 ~30KB 上行换我方约 9.7GB 立即分配 -> 进程 OOM/被 OOM-killer 杀掉, 整个下载与分享一并终止。即便不做恶意构造, 一个乱序/重发 start 的实现也会让内存随连接时长线性增长。

**证据** — 我方 `src/peer/c2c_connection.cpp:190` · 对方 `src/Ed2kCommand.cc:2013`

**修**:收到分段先判 start 是否命中 starts[i]<=start<ends[i], 否则丢弃; pending_compressed 限制为最多 3 条(每区间一条); reserve 改为 min(compressed_size, 区间长度+slack) 或按到达增量增长。

**复核笔记**:行号与逻辑属实。c2c_connection.cpp:181-193: 按 (hash,start,compressed_size) 三元组 find_if, 找不到就 push_back 一条新 PendingCompressed 并在 :190 `pending.data.reserve(seg->compressed_size)`。:179-180 的上限只卡 PART_SIZE(9728000), pending_compressed 是无上限 std::vector, 且 start 是否落在本次请求的 starts[i]/ends[i] 内在此处**完全不检查**——区间归属判定只发生在 inflate 完成后的 consume_block(:104-122), 永远到不了。攻击构造成立: 每帧 hash16+u32 start+u32 size+≥1 字节数据 ≈ 25 字节即可换 9.28MiB reserve, 且 :157/:169 每帧还会重置 idle_deadline 使连接不超时。find_if 线性扫描还带来二次方 CPU(次要)。
参考侧属实: Ed2kCommand.cc:1998-2015 必须把 header.begin 映射进 peerState->requestedParts 的某个区间, 映射不到直接 `throw DL_RETRY_EX("Unexpected compressed ED2K part range.")`; :2023-2030 流式 inflater + maxOutput=min(BLOCK_LENGTH, block.end-writeBegin), 不按压缩长度预留。P1 维持。

## [P1 · wrong · confirmed] (framing-link) read_tag 不做 eMule 约定的"长度为 1 的字符串 tag 名 → 数字 name_id"归一化, 全部仅按 name_id 匹配的解码器对老式 tag 失配

**我方**:src/codec/tag.cpp:25-26: 0x80 位未置时把名字读进 name_str, name_id 恒为 0, 不做 length==1 映射。下游 decode_hello_answer(src/peer/c2c_messages.cpp:325-346)、decode_mule_info(:374-390)、decode_search_result(src/server/messages.cpp:135-142)、parse_server_met(src/metfile/server_met.cpp:39-46)、parse_amule_part_met 的 FT_FILESIZE/FT_FILESIZE_HI(src/metfile/known_part_met.cpp:131-137) 全部只比较 t.name_id。只有 kad 模块自带 fallback(src/kad/messages.cpp:29-36)。

**aria2-next / eMule 标准**:aria2-next readTag 在读到字符串名后执行 `if (tag.name.size() == 1) tag.id = name[0]`(src/ed2k_packet.cc:146-150), 与 eMule CTag(CFileDataIO) `if (length==1) m_uName=ReadUInt8()` 的标准读侧归一化一致; 其 tagMatches 还兼匹配长文本名(src/ed2k_server.cc:95-98)。

**后果**:eMule/aMule 的 HELLO/HELLOANSWER/EMULEINFO tag 均经 WriteTagToFile 以老式"u16 len=1 + 1 字节名"写出(Kulbak 协议规范同述), 我方对真实 eMule 对端的 CT_EMULE_MISCOPTIONS1/2、CT_EMULE_UDPPORTS 全部读丢 → 误判对端不支持 AICH/压缩/SX2/MULTIPACKET/大文件/混淆, UDP reask 端口拿不到; 导入 eMule 写出的 server.met 丢失全部服务器名/描述/UDP key/混淆端口; 导入 eMule .part.met 时 FT_FILESIZE 读丢导致恢复 size=0; 服务器以老 tag 格式应答时(见下条)搜索结果 name/size 全空。

**证据** — 我方 `src/codec/tag.cpp:25-26; src/peer/c2c_messages.cpp:325-346; src/metfile/server_met.cpp:39-46; src/metfile/known_part_met.cpp:131-137` · 对方 `scratchpad/aria2-next/src/ed2k_packet.cc:146-150; src/ed2k_server.cc:95-98`

**修**:在 read_tag 里补 `if(name_str.size()==1){ name_id=name_str[0]; name_str.clear(); }`, 一处修复全仓生效; kad 的 has_name_id fallback 随后可删。

**复核笔记**:重读 src/codec/tag.cpp:25-26: 0x80 未置位时 name_str=r.string16(), name_id 恒 0, 无 length==1 归一化, 属实。下游逐一复核: decode_hello_answer(c2c_messages.cpp:325-346)、decode_mule_info(:374-390)、decode_search_result(server/messages.cpp:134-143)、decode_server_ident(:89-94)、parse_server_met(metfile/server_met.cpp:39-46)、parse_amule_part_met 的 FT_FILESIZE/FT_FILESIZE_HI(known_part_met.cpp:131,135) 全部只比较 t.name_id, 属实。grep name_str 全仓确认只有 kad(src/kad/messages.cpp:29-37, network.cpp:113-114) 有 length==1 fallback。aria2-next ed2k_packet.cc:146-150 确有 `if (tag.name.size()==1) tag.id=name[0]`, ed2k_server.cc:95-98 tagMatches 兼匹配长名, 属实。eMule CTag::WriteTagToFile 对数字名 tag 写 u16(1)+u8(name)(HELLO/EMULEINFO/server.met/part.met 均走此路径), 读侧 length==1 归一化为 m_uName, 与协议规范一致——真实 eMule 对端的 CT_EMULE_MISCOPTIONS1/2、UDPPORTS 及 met 文件导入在我方全部失配, 影响面如述。P1/wrong 成立。

## [P1 · missing · confirmed] (framing-link) LOGINREQUEST 的 CT_SERVER_FLAGS 恒为 0, 未向服务器通告 ZLIB/NEWTAGS/UNICODE/LARGEFILES 能力

**我方**:LoginParams::server_flags 默认 0(include/ed2k/server/messages.hpp:19), 两条真实登录路径都不设置: Session::login_params 只填 nickname/port/hash(src/session/session.cpp:598-604), CLI download_link 同样(src/app/server_session.cpp:202-204); encode_login 原样写 0(src/server/messages.cpp:23)。srvflag 常量已定义却无人使用(include/ed2k/server/opcodes.hpp:45-50 仅测试引用)。

**aria2-next / eMule 标准**:aria2-next 登录写 CT_SERVER_FLAGS(0x20)=0x011d = ZLIB|0x04|NEWTAGS|UNICODE|LARGEFILES, 外加 CT_EMULE_VERSION(0xfb)(src/ed2k_server.cc:216-221); eMule/aMule 同样通告 SRVCAP_*。

**后果**:eserver 按登录 flags 决定应答格式: 不带 NEWTAGS → 服务器用老式 tag 发 SEARCHRESULT/SERVERIDENT(叠加上一条缺陷, 搜索结果文件名/大小全空, 按名搜索完全不可用); 不带 ZLIB → 大结果集不压缩浪费带宽; 不带 LARGEFILES → 服务器不返回 >4GiB 文件的结果与源且不会理解 64 位 size 扩展; 不带 UNICODE → 非 ASCII 文件名被服务器降级编码。

**证据** — 我方 `src/session/session.cpp:598-604; src/app/server_session.cpp:202-204; include/ed2k/server/messages.hpp:19; src/server/messages.cpp:23` · 对方 `scratchpad/aria2-next/src/ed2k_server.cc:216-221`

**修**:两条登录路径填 p.server_flags = srvflag::ZLIB|NEWTAGS|UNICODE|LARGEFILES(0x0119), 与已有测试 fixture(tests/server_messages_test.cpp:24)取值一致。

**复核笔记**:重读 include/ed2k/server/messages.hpp:19(server_flags=0 默认)、src/server/messages.cpp:23(encode_login 原样写入)。grep LoginParams 全仓确认仅两处真实构造: session.cpp:598-604 与 server_session.cpp:202-204, 均只填 nickname/port/hash 不设 server_flags, 属实。grep srvflag 确认 opcodes.hpp:45-50 常量仅 tests/server_messages_test.cpp:24,224 引用, 属实。aria2-next ed2k_server.cc:216-221 createLoginRequestPayload 写 tag 0x20=0x011d 外加 0xfb(CT_EMULE_VERSION), 属实。eserver 按 SRVCAP flags 决定新旧 tag 应答格式的说法与协议一致, 叠加上一条后按名搜索不可用的推断成立。P1/missing 成立。

## [P1 · wrong · confirmed] (hash-aich) 16 字节失败形态的 OP_AICHANSWER 不被识别,按解码错误计入损坏重试,3 次后把健康源整个丢弃

**我方**:decode_aich_answer 无条件要求 hash16+u16+hash20+count16[+entries]+count32 全部在场(c2c_messages.cpp:763-782);request_aich_proof 对 16 字节载荷在读 echoed master 时就 r.ok()==false → hash_mismatch(c2c_connection.cpp:577-583);pull_blocks_phase 将其归入“校验失败”分支 requeue+计 retry,超限 block_corrupt 弃源(download.cpp:1808-1823)

**aria2-next / eMule 标准**:eMule 在无法生成 recovery data 时的标准应答就是仅含 file_hash 的 16 字节 OP_AICHANSWER;aria2 parseAichAnswerPayload 显式识别该形态置 failed=true(ed2k_aich.cc:229-237),Ed2kCommand 收到 failed 静默忽略、连接照常(Ed2kCommand.cc:1736-1763)

**后果**:aich_active 时,任何一次对端合法的“无法提供恢复数据”应答(hashset 未加载/刚完成/known2 缺失)都被当作数据损坏:同一 part 重试 3 次(每次重拉块数据)后该源被判 block_corrupt 剔除——一个能正常供块的源因 AICH 辅助功能不可用而被永久弃用,源数减少、下载变慢

**证据** — 我方 `src/peer/c2c_messages.cpp:763-782; src/peer/c2c_connection.cpp:577-583; src/download/download.cpp:1808-1823` · 对方 `aria2-next src/ed2k_aich.cc:229-237; src/Ed2kCommand.cc:1736-1763`

**修**:decode 先判 payload==16B → 返回 failed 语义;调用方收到 failed 时对该源降级 aich_active=false 而非计入损坏重试

**复核笔记**:重读 c2c_connection.cpp:577-583:request_aich_proof 对 16B 载荷在读 echoed master(偏移18..38)时 r.ok()==false → hash_mismatch,连 decode_aich_answer 都到不了;c2c_messages.cpp:763-782 decode 亦无 16B 分支,无条件要求全字段。download.cpp:1804-1823:非 upload_queued 的 proof 失败 → proof=nullptr → ok=false → requeue+ ++retry>max → block_corrupt(terminal 弃源)。aria2-next ed2k_aich.cc:229-237 显式识别 payload==16B 且等于 file_hash → failed=true;Ed2kCommand.cc:1736-1763 收 failed 时 `if(!answer.failed)` 整段跳过、连接照常。P1/wrong 成立。

## [P1 · flaw · confirmed] (hash-aich) AICH 协商不看对端 HELLO 通告的 AICH 版本(supports_aich 解析后从未使用),对不支持 AICH 的源在上传槽被接受后干等 30s

**我方**:negotiate_aich_phase 只要链接带 h= 就对每个源发 OP_AICHFILEHASHREQ 并 pump_until 满 timeout(download.cpp:1611-1620),且发生在 ACCEPTUPLOADREQ 之后(download.cpp:2150-2157),timeout=kPeerOpTimeout 30s(download.cpp:57);HELLO 里解析出的 h.supports_aich(c2c_messages.cpp:332)全仓库无任何使用点

**aria2-next / eMule 标准**:aria2 queueAichFileHashRequest 在 remotePeerInfo_.miscOptions.aichVersion==0 时直接跳过(Ed2kCommand.cc:857-867);eMule 同样只向 IsSupportingAICH() 的对端发 AICH 请求,且被请求方对不支持者静默不答

**后果**:源为纯 eDonkey/旧客户端或 AICH hashset 未完成的 eMule 时:上传槽已授予却 30 秒不发第一个块请求(对端无应答,请求被静默忽略),白白消耗槽位时间,可能触发对端的空闲降级;多源场景每个此类源固定损失 30s 启动时间

**证据** — 我方 `src/download/download.cpp:57,1611-1620,2150-2157; src/peer/c2c_messages.cpp:332(唯一出现点,grep 全 src 无使用)` · 对方 `aria2-next src/Ed2kCommand.cc:857-867`

**修**:把 HELLO 解析出的 supports_aich 传入 negotiate_aich_phase,为 false 直接跳过;并把协商挪到等待上传槽之前并行进行

**复核笔记**:重读 download.cpp:1611-1620 negotiate_aich_phase 只判 st.aich.has_value()(链接带 h=)即发 OP_AICHFILEHASHREQ 并 pump_until 满 timeout;:2150-2157 调用点确在 ACCEPTUPLOADREQ/queued_wait 之后;:57 kPeerOpTimeout=30s 且 :3162 peer_op_timeout=min(total,30s) 传入 worker。grep 全仓库 supports_aich:仅 c2c_messages.cpp:332 赋值 + hpp 声明 + 一处测试断言,生产代码零消费。aria2-next Ed2kCommand.cc:857-867 aichVersion==0 直接 return。范围限定于 h= 链接 + 不应答 AICHFILEHASHREQ 的源,finding 已如实限定。P1/flaw 成立。

## [P1 · flaw · confirmed] (hash-aich) MD4/AICH 全文件哈希把整个文件一次读入内存,共享扫描与下载完成路径对大文件必然分配 file_size 字节 RAM

**我方**:hash_file 分配 size 大小 vector 一次 read 整文件(ed2k_hasher.cpp:32-35);aich_hash_file 同样(aich_hasher.cpp:52-54);共享目录扫描 known_from_path 二者都调(known_file.cpp:81-84);下载完成 to_known_file 再全量 aich_hash_file(part_file.cpp:603);而 misc_options2 通告 large_files=1(c2c_messages.cpp:87)。crypto::MD4/SHA1 本身有流式 update 接口却未被用于文件路径

**aria2-next / eMule 标准**:aria2-next 下载侧逐 piece(9.28MB)校验、共享侧直接复用下载上下文里的 pieceHashes/aichRootHash,不存在对本地文件的整文件单缓冲哈希(Ed2kShareIndex.cc:86-99);eMule 以固定小块流式读盘建 hashset

**后果**:共享或下载一个 4GB+ 文件:scan_dir/to_known_file 一次性 new 4GB+ 缓冲——32 位构建必失败,64 位低内存机器触发 std::bad_alloc(tl::expected 不捕获,进程可能直接崩溃);实际效果是引擎宣称支持大文件却无法完成大文件的入库/完成哈希

**证据** — 我方 `src/hash/ed2k_hasher.cpp:32-35; src/hash/aich_hasher.cpp:52-54; src/share/known_file.cpp:81-84; src/download/part_file.cpp:603` · 对方 `aria2-next src/Ed2kShareIndex.cc:86-99(共享哈希来自上下文而非整文件重读)`

**修**:hash_file 改为按 PARTSIZE 分块流式 MD4;aich_hash_file 按 part 流式建叶再归并(树结构允许逐 part 计算 part 根)

**复核笔记**:重读 ed2k_hasher.cpp:32-35(vector buf(size) 一次 read 全文件)、aich_hasher.cpp:52-54(同样)、known_file.cpp:81-84(scan_dir→known_from_path 两者都调)、part_file.cpp:601-604(to_known_file 全量 aich_hash_file)、c2c_messages.cpp:87(large_files=1 照常通告)。crypto::MD4/SHA1 的流式 update 在 part_file.cpp:395 等处确有使用,证明接口存在只是文件路径未用。aria2-next Ed2kShareIndex.cc:84-99 ActiveSharedSource 直接复用下载上下文 pieceHashes/aichRootHash,无本地整文件重哈希。bad_alloc 不被 tl::expected 捕获属实(hash_file 无 try/catch)。P1/flaw 成立。

## [P1 · wrong · confirmed] (kad) 每个 peer 只吃第一封 KADEMLIA2_SEARCH_RES 就 break,丢掉后续 5/6 的源

**我方**:find_sources/search_keyword 的内层循环收到第一个 target 匹配的 SEARCH_RES 后无条件 break(network.cpp:798 / 707),立刻切到下一个候选;该 peer 随后发来的第 2..6 封分片落进下一轮 request_closest 的 recv 循环,被 decode_kad2_res 判失败后 continue 丢弃(network.cpp:389-393)。

**aria2-next / eMule 标准**:eMule/aMule 的 Indexed 侧把结果按每包 50 条切成多封 KADEMLIA2_SEARCH_RES(最多 300 条)发出;aria2-next 对每一封到达的 KAD_SEARCH_RES 都跑一遍 extractKadSourceEndpointDetails + addEd2kKadSourcePeer,从不提前收束。

**后果**:某个索引节点为该 hash 存了 300 个源时,我们只拿到第一封的 50 个,83% 的源被静默丢弃;这正是"Kad 腿源数偏少"的最直接原因,且丢弃发生在协议层,上层任何重问都无法补回(下一轮重问同样只取 50)。

**证据** — 我方 `src/kad/network.cpp:782-799` · 对方 `aria2-next/src/Ed2kKadCommand.cc:1085-1117;_refs/amule/src/kademlia/kademlia/Indexed.cpp:815-857`

**修**:内层循环改为持续收包直到该候选的 step timeout 用尽(或收到 entries.size()<50 的短包),期间累积同一 target 的所有 SEARCH_RES,而不是首包即 break。

**复核笔记**:逐行核对成立。find_sources 内层 recv 循环 network.cpp:768-799,decode 在 782,target 校验 787,break 在 798 无条件执行(entries 空/非空都 break);search_keyword 同构 break 在 707。后续分片确会落进下一轮 request_closest 的 recv 循环(network.cpp:379-403):decode_kad2_res 失败→last_error/continue,该循环不 break 而是继续吃包直到 500ms 或收到合法 KAD2_RES,所以同一 peer 紧随其后的第 2..6 封几乎必然被它吞掉丢弃。theirs 亦属实:aria2-next 是逐数据报事件驱动,Ed2kKadCommand.cc:1085-1117 对每一封 KAD_SEARCH_RES 都跑 extractKadSourceEndpointDetails+addEd2kKadSourcePeer,无提前收束。两处轻微夸大但不影响定性:(a) decode_kad2_search_res 不绑定发送方、只校验 target,所以偶尔有迟到的分片会被后续候选的等待窗口顺手收下(时序依赖,常态仍是丢弃);(b) 同一 hash 的源在多个索引节点上插入序不同,跨候选聚合后实际损失小于"83%"。P1/wrong 成立。

## [P1 · wrong · confirmed] (kad) 路由表无"已验证/仅听说"之分、无死节点淘汰与替换位,且把未验证联系人直接外发

**我方**:KBucket 满即返回 false 丢弃新联系人,没有 replacement 列表、failCount、last_seen、confirmed 标志(routing_table.cpp:9-25);RoutingTable::remove() 全仓库无任何调用者,死节点永不淘汰;closest_to() 无任何过滤地返回全部联系人(routing_table.cpp:226-240),serve_once 的 KADEMLIA2_REQ 应答直接用它(network.cpp:1051)。

**aria2-next / eMule 标准**:aMule CRoutingBin::GetClosestTo 只收 `GetType() <= maxType && IsIPVerified()` 的条目;aria2-next KadRoutingTable 有 live/replacements 双列表、confirmed 标志、failCount(20 次或有替补即驱逐),响应 KAD_REQ 时用 findClosest(target, 32, false) 即只给 confirmed 节点。

**后果**:(1) 一份陈旧 nodes.dat 灌满某个 bucket 后,该 bucket 永远无法接纳任何活节点,路由表质量只降不升;(2) 我们把从 KADEMLIA2_RES 里道听途说、从未验证过的联系人当作可信结果外发,既污染别人的路由表,又让自己每次查找都在死节点上各烧 2×500ms。

**证据** — 我方 `src/kad/routing_table.cpp:9-25;src/kad/routing_table.cpp:226-240;src/kad/network.cpp:1050-1051` · 对方 `aria2-next/src/Ed2kKadState.cc:148-219;aria2-next/src/Ed2kKadCommand.cc:1044-1046;_refs/amule/src/kademlia/routing/RoutingBin.cpp:194-203`

**修**:Contact 增加 confirmed/fail_count/last_seen;KBucket 满时进 replacement;查询超时调 nodeFailed();closest_to 默认只返回 confirmed。

**复核笔记**:全部属实。KBucket::add_or_update routing_table.cpp:9-25 满即 return false;Contact(routing_table.hpp:13-21)确实只有 id/ip/udp_port/tcp_port/version,无 confirmed/fail_count/last_seen;closest_to routing_table.cpp:226-240 零过滤;serve_once 的 kad2_req 用它应答(network.cpp:1050-1051),且 kad2_res 分支(1064-1066)把道听途说的联系人无条件入表。theirs 核实无误:aria2-next KadRoutingTable 有 live/replacements(Ed2kKadState.cc:148-188)、nodeFailed 的"未 confirmed 直接删/有替补即换/failCount>=20"(191-218),KAD_REQ 应答用 findClosest(target,32,false) 只给 confirmed(Ed2kKadCommand.cc:1044-1046)。两点细节需补正但不改结论:(a) "桶满即丢"对含 self 的分支有 split_node 兜底(routing_table.cpp:82-89),受害的是非 self 分支;(b) RoutingTable::remove 并非"全仓无调用者",tests/kad_routing_test.cpp:82 调用了它,但生产代码确实零调用。P1/wrong 成立。

## [P1 · missing · adjusted] (kad) KADEMLIA2_PING/PONG 完全缺失,外部 UDP 端口从不学习,NAT 后防火墙判定恒为 firewalled

**我方**:opcode kad2_ping(0x60)/kad2_pong(0x61) 只在头文件定义(messages.hpp:59-60),serve_once 没有对应 case,落到 default 直接 protocol_error(network.cpp:1283-1284);KADEMLIA2_FIREWALLUDP 的可达判定写死为 `incoming_port == self_.udp_port`,而 self_.udp_port 是本地绑定端口(network.cpp:1219, 224)。

**aria2-next / eMule 标准**:aMule Process2Ping 收到 PING 就回 PONG 并把对端的**源端口**写进 payload;Process2Pong 用它 SetExternKadPort;Process2FirewallUDP 接受 extern 或 intern 任一端口才判定 UDP 开放。aria2-next 至少实现了 KAD_PING→KAD_PONG。

**后果**:(1) 任何需要探测自身外网 UDP 端口的 eMule/aMule 节点(版本>5 即触发)向我们发 PING 都拿不到应答,我们对网络零贡献且被记为不响应;(2) 我方在 NAT/端口映射后,对端观察到的 incoming_port 必然不等于本地绑定端口,udp_firewall_state_ 恒被判为 firewalled,后续任何依赖该状态的逻辑(如是否敢当 buddy、是否敢索引 publish)都基于错误前提。

**证据** — 我方 `src/kad/network.cpp:1213-1229;src/kad/network.cpp:1283-1284` · 对方 `aria2-next/src/Ed2kKadCommand.cc:1188-1196;_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1543-1550,1571-1581,1586-1603`

**修**:serve_once 增加 kad2_ping→回 kad2_pong(payload=对端源端口);kad2_pong→学习 extern 端口;firewall_udp 判定接受 extern||intern。

**复核笔记**:前半段完全属实:kad2_ping=0x60/kad2_pong=0x61 只在 messages.hpp:59-60 定义,全仓 grep 除测试里一处 wrong_opcode 外零使用,serve_once 无 case → 落 default protocol_error(network.cpp:1283-1284);firewall_udp 判定 network.cpp:1219 确为 incoming_port == self_.udp_port,而 self_.udp_port 来自 socket_.local_endpoint().port()(network.cpp:224)。aria2-next KAD_PING→KAD_PONG 属实(Ed2kKadCommand.cc:1186-1196)。后半段的 impact(2)需下调:udp_firewall_state_ 全仓唯一读者是 network.hpp:81 的访问器 + tests(kad_network_test.cpp:771-797),生产侧无任何逻辑依赖它——find_buddy_req 不查它、publish 不查它,所以"后续依赖该状态的逻辑基于错误前提"目前是空集;而且我方从不主动发起 UDP 防火墙检查,该分支实际近乎死码。另 aria2-next 也只回空 payload 的 PONG,不写对端源端口,"学习 extern 端口"只有 aMule 参照(本仓无 _refs/amule,无法独立核实)。P1 保留,理由收窄为"对端 v6+ 联系人存活探测(PING)得不到应答→被从别人路由表淘汰"这一条,而非防火墙态。

## [P1 · missing · adjusted] (kad) 从不回 KADEMLIA2_HELLO_RES_ACK,TAG_KADMISCOPTIONS 解析后被丢弃(含 UDP-firewalled 位)

**我方**:decode_kad2_hello 认出 0xF2(KADMISCOPTIONS)后只做 `(void)integer_value(*tag)` 把值扔掉(messages.cpp:247-249);opcode kad2_hello_res_ack(0x22)有定义无 handler、也从不主动发送;serve_once 的 hello_req/hello_res 分支无条件 routing_.add_or_update(network.cpp:1023, 1038)。ReceivedPacket::valid_receiver_key 只用于 trace 字符串,不参与任何判定(network.cpp:323-324)。

**aria2-next / eMule 标准**:aMule AddContact2 从 KADMISCOPTIONS 解出 udpFirewalled/tcpFirewalled/requestsACK 三位:UDP-firewalled 的节点**一律不加进路由表**;requestsACK 为真时 Process2HelloResponse 回一个 KADEMLIA2_HELLO_RES_ACK 完成三次握手,对端据此把我们标为 IP-verified。

**后果**:(1) 由于我们既不回 ACK、发出的包 receiverVerifyKey 又恒为 0(见另一条),eMule 侧永远无法把我们标为 IP-verified,于是永远不在 KADEMLIA2_RES 里把我们的联系人交给第三方——我们在 Kad 网络中实质不可见,没有人会向我们 publish 源、也没人会把我们当查询目标;(2) UDP 防火墙后的节点被我们照单全收进路由表,每个死候选在查找时各烧 2×500ms。

**证据** — 我方 `src/kad/messages.cpp:242-250;src/kad/network.cpp:1018-1040` · 对方 `_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:393-417,440-445,596-625;aria2-next/src/ed2k_kad.cc:317-338`

**修**:decode_kad2_hello 输出 udp_firewalled/requests_ack;firewalled 的联系人不入表;requests_ack 时回 0x22(payload=我方 KadID + tagcount 0)。

**复核笔记**:我方事实逐条属实:messages.cpp:247-249 命中 k_tag_kad_misc_options 后只 (void)integer_value 丢弃;kad2_hello_res_ack=0x22 仅 messages.hpp:41 有定义,无 handler 无发送;serve_once hello_req/hello_res 分支 network.cpp:1023/1038 无条件 add_or_update;valid_receiver_key 经 grep 只在 network.cpp:324 的 trace 字符串里出现一次(赋值在 332),不参与任何判定。需修正的是 evidence_theirs:aria2-next 并没有实现这条——全仓 grep 无 HELLO_RES_ACK、Kad 侧无 0xF2/requestsAck/udpFirewalled 处理(命中的 MISCOPTIONS 全是 ed2k_peer.cc 的 TCP CT_EMULE_MISCOPTIONS,与 Kad 无关),所引 ed2k_kad.cc:317-338 只是通用 hello tag 解析。因此参照只剩 aMule,而本仓无 _refs/amule 可核。结论与 P1 保留(与"receiverVerifyKey 恒 0"合并构成"在 Kad 里不可见"),但不要把 aria2-next 当作该项的实现范本。

## [P1 · missing · confirmed] (kad) Contact 无 udpKey 字段,发往路由表联系人的包 receiverVerifyKey 恒为 0

**我方**:Contact 结构只有 id/ip/udp_port/tcp_port/version(routing_table.hpp:13-21);send_kad_packet(const Contact&) 构造 KadUdpEncryptOptions 时只填 target_id 与 sender_verify_key,receiver_verify_key 保持默认 0(network.cpp:244-250)。收到的 sender_verify_key 只用于即刻回包,从不写回路由表。

**aria2-next / eMule 标准**:aMule 在 CContact 上存 CKadUDPKey,SendPacket 用 `targetKey.GetKeyValue(myIP)` 把对端此前给我们的 key 回填进 receiverVerifyKey;aria2-next 的 KadContact 有 uint32_t udpKey,queueKadContactPacket 直接把 contact.udpKey 当 receiverVerifyKey 传给 createKadObfuscatedDatagram。

**后果**:我们发给任何 v6+ 节点的每一个包都携带 receiverVerifyKey=0,对端 validReceiverKey 恒为 false:eMule 因此永远走"未验证"分支,拒绝把我们标记为已验证联系人(RoutingZone 的 IP 校验只认 receiver key 或 HELLO_RES_ACK,两条我们都不满足),后果同上一条——我们在 Kad 网络里长期不可见。

**证据** — 我方 `src/kad/network.cpp:238-259;include/ed2k/kad/routing_table.hpp:13-21` · 对方 `aria2-next/src/ed2k_kad.h:30-37;aria2-next/src/Ed2kKadCommand.cc:247-263;_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1606-1622`

**修**:Contact 加 udp_key,收包时把 sender_verify_key 存进对应 Contact,发包时作为 receiver_verify_key 传入。

**复核笔记**:完全属实。Contact(routing_table.hpp:13-21)无 udp_key;send_kad_packet(const Contact&) network.cpp:244-250 构造 KadUdpEncryptOptions 只填 target_id 与 sender_verify_key,receiver_verify_key 用默认 0;收到的 sender_verify_key(network.cpp:330)只被 serve_once 各分支当场回包用(1001/1027/1053/...),从不写回路由表——grep 证实。theirs 亦核实:aria2-next KadContact 有 uint32_t udpKey(ed2k_kad.h:29-36),queueKadContactPacket(Ed2kKadCommand.cc:247-263)把 contact.udpKey 直接传给 createKadObfuscatedDatagram 当 receiverVerifyKey。另注:我方 send_hello 走的是 endpoint 重载且 key 传 0(network.cpp:343),即 HELLO 明文发出、senderKey 也是 0,比结论描述的更糟一层。P1 成立。

## [P1 · flaw · confirmed] (kad) 迭代查找是严格串行(alpha=1)且没有任何收敛条件

**我方**:search_keyword/find_sources/search_notes 三者同构:每轮取距离最近的一个未查候选,先 co_await request_closest(最多 k_search_step_timeout=500ms),再 co_await 一次 SEARCH_RES(再 500ms),然后才轮到下一个候选;终止条件只有 deadline 到或已查 300 个候选,没有"最近 N 个已应答就收工"的收敛判据。

**aria2-next / eMule 标准**:aMule 的 CSearch 用 ALPHA_QUERY=5 并行发问;aria2-next 的 KadTraversal 默认 branchFactor=3、targetNodes=8,nextActions 在 inFlight>=branchFactor 或 alive>=targetNodes 时停止扩张,并在候选全部回收后才转入 SEARCH 阶段。

**后果**:路由表里混有大量失联节点时,每个死候选独占 1 秒,20 秒预算最多只能触达约 20 个候选,而其中真正落在 SEARCHTOLERANCE 内、值得发 SEARCH 的可能只有头几个;同时因为没有收敛条件,健康网络下也必然把 20 秒烧满才返回(仓库自身注释 download.cpp:718-723 记录了这个实测现象)。

**证据** — 我方 `src/kad/network.cpp:23,730-800` · 对方 `aria2-next/src/Ed2kKadState.cc:463-474,563-632;_refs/amule/src/kademlia/kademlia/Defines.h:57`

**修**:改为并行发出 alpha=3~5 个 KADEMLIA2_REQ,用一张 in-flight 表匹配应答;当最近 targetNodes 个候选都已应答且无更近节点出现时提前返回。

**复核笔记**:三处同构结构逐行核实:search_keyword 637-709、find_sources 730-800、search_notes 819-887,每轮 next_unsearched_candidate 取一个候选 → co_await request_closest(bounded 到 k_search_step_timeout=500ms,network.cpp:23) → 再 co_await 一次 SEARCH_RES(再 500ms);终止条件只有 deadline 与 searched.size()<k_search_max_candidates(=300,network.cpp:21)与候选耗尽,确无"最近 N 个已应答即收工"判据。theirs 核实无误:KadTraversal 构造默认 branchFactor=3/targetNodes=8(Ed2kKadState.cc:463-474),nextActions 在 inFlight>=branchFactor 或 alive>=targetNodes 时停止扩张、候选回收完才 startSearch(563-632)。仓库自身的实测注释也在(download.cpp 约 714-730,"24124ms ... in 20002ms")。健康网络下候选每轮补充 10 个,几乎不会提前耗尽,所以"必然烧满预算"成立。P1/flaw 成立。

## [P1 · missing · confirmed] (kad) type 6(direct callback)源被整体丢弃,没有 OP_DIRECTCALLBACKREQ 通道

**我方**:kad_source_kind 把 type 3/5/6 一律归为 callback_only,只计入统计不进源表、不 spawn worker(download.cpp:365 及 776-782);全仓库没有任何 direct callback 的发送路径。

**aria2-next / eMule 标准**:aria2-next 把 type 6 单列为 CallbackKind::DIRECT,通过 eMule UDP 直接向源自己的 UDP 端口发 OP_DIRECTCALLBACKREQ(payload = 我方 tcpPort + clientHash + connectOptions),源随后 TCP 回连;这条路只需要我方 TCP 可达,不需要任何 buddy 基础设施。

**后果**:type 6 是 eMule 0.49+ 防火墙客户端最常见的可达方式。我们已经有 InboundListener 和 UDP socket,却把这类源全部当成不可用直接丢掉,凡是这类源占比高的文件(热门文件里 LowID 比例很高)源数被系统性砍掉一大块。

**证据** — 我方 `src/download/download.cpp:356-372,776-782` · 对方 `aria2-next/src/Ed2kKadCommand.cc:663-698;aria2-next/src/ed2k_kad.cc:543-552`

**修**:对 type 6 且带 TAG_SOURCEUPORT 的条目,向 ip:udp_port 发 0xC5/OP_DIRECTCALLBACKREQ,并在 InboundListener 上按 user_hash 等待回连(与既有 LowID 回调分诊复用同一路径)。

**复核笔记**:属实。kad_source_kind(download.cpp:355-371,引用的 356-372 有 1 行漂移)把 3/5/6 一律归 callback_only;launch_open_kad_lookup(download.cpp:775-782)对 callback_only 只去重计数后 continue,不进源表不 spawn;全仓 grep 无 direct callback 发送路径(命中的 0xC5 全是 proto::eMule 协议字节)。theirs 核实无误:aria2-next CallbackKind::DIRECT 走 queueEmuleUdpPacket(endpoint=host:udpPort, OP_DIRECTCALLBACKREQ, payload=tcpPort+clientHash+connectOptions)(Ed2kKadCommand.cc:663-698),不依赖 buddy。两点补注(不改结论):(a) fix_hint 里"0xC5/OP_DIRECTCALLBACKREQ"易误读——0xC5 是 eMule 协议字节,opcode 是 0x95(aria2-next ed2k_constants.h:109);(b) 这条路要求我方 TCP 可达,而本仓既有实测结论(以及代码原注释)指出我方常处 NAT/LowID,收益以 HighID 为前提。P1 保留。

## [P1 · missing · confirmed] (policy-sources) 服务器推送的 OP_CALLBACKREQUESTED 解码后无任何消费者, 我方 LowID 时对端永远无法回连我们

**我方**:ServerConnection 把 OP_CALLBACKREQUESTED 解码成 CallbackRequestedEvent 后 dispatch (connection.cpp:109), 但 Session 的 on_event 只消费 ServerStatusEvent/ServerIdentEvent (session.cpp:1482-1492), 全仓库无其它消费者(仅测试引用); 且方案 C 单读者模型下连接空闲期根本没人在读, 推送帧滞留内核缓冲

**aria2-next / eMule 标准**:aria2-next 收到 OP_CALLBACKREQUESTED 即 addEd2kPeer 并按对端给出的 ip:port 记账/接入 (Ed2kCommand.cc:1501-1517); eMule 语义: 服务器转达『有人要你回连 ip:port』, 客户端必须立即主动 TCP 连出

**后果**:我方 LowID 时: 排队轮到我们, HighID 上传方走服务器 callback 通道叫我们回连领槽——请求被静默丢弃, 上传方 callback 超时后把我们移出队列; 同理任何想主动把我们当源接入的对端也触达不了。LowID 用户的排队晋升通道整体缺失(与 MEMORY 里『LowID 源全废』的实测同根)

**证据** — 我方 `src/server/connection.cpp:109; src/session/session.cpp:1478-1493` · 对方 `src/Ed2kCommand.cc:1501-1517`

**修**:Session 订阅 CallbackRequestedEvent → 对 ip:port 主动拨号并按入站 accepted 语义接入活跃下载; 同时需要一条能持续读服务器推送的通道(当前单读者空闲期收不到任何推送)

**复核笔记**:重读 connection.cpp:104-111: CALLBACKREQUESTED 解码后 dispatch CallbackRequestedEvent; 全仓库 grep 该事件仅 tests 引用, 唯一 on_event 订阅者 session.cpp:1478-1493 只消费 ServerStatusEvent/ServerIdentEvent。session.cpp:1497-1504 注释自证方案 C 无常驻 receive_loop, receive_events 仅在 login 后 ≤2s 快照窗口调用(1517), 空闲期推送确实无人读。aria2-next Ed2kCommand.cc:1501-1517 收到即 addEd2kPeer+markEd2kCallbackAccepted, 引用属实。eMule 语义(服务器转达回连请求, 客户端立即 TCP 连出)描述正确。P1/missing 成立。

## [P1 · wrong · confirmed] (policy-sources) 源表 500 上限按『累计见过』计而非『当前存活』计, 长时下载吸满 500 后永久停止补源

**我方**:merge_new_sources 以 known_sources.size() >= kSourceExchangeMaxSources(500) 直接 break (download.cpp:2325), 而 known_sources 只增不删(2308-2312 注释自述『全文件唯一一处写入就是 push_back, 没有任何路径 erase』), terminal 死源、45min 冷却中的源全部占坑

**aria2-next / eMule 标准**:aria2-next 的 addEd2kPeer 对源表无上限 (Ed2kAttribute.cc:199-220), 500 只用于 SX 应答条数 (Ed2kCommand.cc:902-904); aMule 的 GetMaxSourcePerFile 比较的是**当前**源数 (PartFile.cpp AddSources 的 GetSourceCount()), 死源会从源列表移除、不占配额

**后果**:热门文件几小时内即见满 500 个不同端点; 此后服务器/Kad/SX2 的每一轮补源全部被 break 掉, 而存量源随对端下线只减不增——下载越久速度越低直至归零, 且 UI 上 known=500 掩盖了补源已停摆的事实

**证据** — 我方 `src/download/download.cpp:2325, 2308-2312` · 对方 `src/Ed2kAttribute.cc:199-220`

**修**:上限改按『存活源』口径(known - terminal失败数 - 冷却中数), 或对 terminal/超期条目做逐出(LRU)腾位

**复核笔记**:重读 download.cpp:2313-2343: merge_new_sources 以 known_sources.size()>=kSourceExchangeMaxSources(500, 892行) 直接 break; grep 全 src 确认 known_sources 无任何 erase/clear 路径(唯一 erase 在 gated_sources 上, 1172行), 2308-2312 注释自证只增不删; terminal 死源与冷却中源均占坑。sx2_take_slot(1100) 同一口径再挡一层。aria2-next Ed2kAttribute.cc:194-220 addEd2kPeer 无上限, Ed2kCommand.cc:902-920 的 500 仅限 SX 应答条数, 引用属实。死源复活走 retry_pool 直连 spawn_worker 绕过本函数, 故存量源仍可轮转, 但新源摄入在 500 累计后永久停摆——影响描述准确。P1/wrong 成立。

## [P1 · wrong · confirmed] (policy-sources) 待下块队列暂空(块都在别的 worker 在途)时 worker 以成功态永久退休, 尾期一个坏源可拖死整个任务

**我方**:pull_blocks_phase 取不到批次且 active_workers>1 时按成功和平退出 (download.cpp:1679-1690), peer_worker 对成功结果 finish 后 co_return (download.cpp:2526)——既不进 retry_pool, 又被 known_sources 去重永久挡住, 该源整场下载不再回来; 在途块只有持有者自己 60s 空闲超时后才 requeue, 无人可接

**aria2-next / eMule 标准**:aria2-next 把无块可请求的对端归为 NO_NEEDED_PARTS 留在源表, 调度器后续照常再选中 (ed2k_policy.h:44, ed2k_policy.cc:158-159), 且有 10s/60s 两档 stalled-range 回收让空闲对端抢走慢源的在途区间 (Ed2kCommand.cc:1015-1029, 1057-1105, ed2k_policy.h:36-37); eMule 对 NNP 源也保留并周期重估

**后果**:收尾阶段最后几个块被慢源 A 占着, 其余好源 B..F 全部『和平退休』; A 若最终 terminal 失败(如 block_corrupt), workers 归零、supervisor 连续 3 轮空转后放弃, 任务在 >99% 处以失败收场——尽管 B..F 明明持有这些 part; A 若只是反复超时, 尾块吞吐被钉死在单个坏源上

**证据** — 我方 `src/download/download.cpp:1679-1690, 2526` · 对方 `src/ed2k_policy.cc:158-159; src/Ed2kCommand.cc:1015-1029`

**修**:batch 空且 pending 非空(块在途)时不退休: 进入短冷却重试池(等同 no_needed_parts 语义), 或实现对照的 stalled-range 抢占

**复核笔记**:重读 download.cpp:1672-1690: batch.empty() 且 active_workers>1 时按成功退出; 2526 成功即 finish+co_return, 不入 retry_pool, 且被 merge_new_sources 的 known_sources 去重永久挡住。block_allocator 仅有持有者 requeue_block, 无任何 stalled 抢占; 慢源 A 反复 timed_out 时(transient, 冷却0)由 supervisor 无限复活, 独占尾块; A terminal(如 block_corrupt, 不在 is_transient 列表)则 workers 归零, supervisor 3051-3059 连续 kMaxEmptyReaskCycles(3) 轮空转后 break, run() 以源耗尽失败——尽管已退休的 B..F 持有余块。aria2-next ed2k_policy.cc:158-159 outOfParts→NO_NEEDED_PARTS 留在源表, ed2k_policy.h:36-37 + Ed2kCommand.cc:1015-1029/1057-1105 的 10s/60s stalled-range 回收均属实。P1/wrong 成立。

## [P1 · flaw · confirmed] (policy-sources) 对登录服务器的 TCP GETSOURCES 每文件 180s 一次, 是对照 800s 节律的 4.4 倍频, 无新鲜度抑制

**我方**:source_reask_supervisor 每轮(reask_interval, 默认 kSourceReaskInterval=3min, Session cfg 同为 3min)无条件对登录服务器发一次 get_sources (download.cpp:2866, 2875-2877); run 前的等待循环同样 180s 一轮 (session.cpp:862, 871)

**aria2-next / eMule 标准**:aria2-next: SERVER_TCP_SOURCE_REASK_INTERVAL=800s (ed2k_policy.h:32), serverTcpSourceRequestDue 还叠加 300s 内有过源应答就不再问的新鲜度门 (ed2k_policy.cc:29, 284-288), 发出后 markEd2kServerTcpSourceRequestSent 推进 next=now+800 (Ed2kAttribute.cc:1231-1240); eMule 对服务器源查询节律更疏(几十分钟级), eserver/lugdunum 带源查询反 flood

**后果**:同一文件对同一服务器每小时 20 次 GETSOURCES(多任务再翻倍), 容易触发 eserver 的 flood 保护被降权/临时拉黑——届时连合规的 1300s UDP 腿和登录会话一起受损; 且源索引 3 分钟内几乎不变, 多问纯属浪费

**证据** — 我方 `include/ed2k/download/download.hpp:187; src/download/download.cpp:2866-2877; include/ed2k/session/session.hpp:85` · 对方 `src/ed2k_policy.h:32; src/ed2k_policy.cc:272-289; src/Ed2kAttribute.cc:1231-1240`

**修**:为 TCP GETSOURCES 单独记账 800s/文件节律 + 300s 新鲜度抑制, 与监督周期解耦

**复核笔记**:重读 download.hpp:187 kSourceReaskInterval=3min、session.hpp:85 source_reask_interval=3min; download.cpp:2865-2877 supervisor 每轮 cancellable_wait(reask_interval) 后只要 wc.server_conn 就无条件 get_sources, 无任何独立节律/新鲜度记账(与之对比, UDP 腿倒有 1300s 记账 2911-2935, 反衬 TCP 腿缺口是真实遗漏); session.cpp:862/871 run 前等待循环同为 180s 一轮。aria2-next ed2k_policy.h:32 SERVER_TCP_SOURCE_REASK_INTERVAL=800, ed2k_policy.cc:29/272-289 的 300s sourceResponseFresh 门与 nextSourceRequestTime 判定, Ed2kAttribute.cc:1231-1240 markSent 推进 now+800, 全部属实。800/180≈4.4 计算正确。eserver flood 降权是合理推断(未在代码中直接验证), 但频率事实本身已站住。P1/flaw 成立。

## [P1 · flaw · confirmed] (policy-sources) Kad 源查询每 180s 全量重跑一次, 无 1h 递增退避、无 50 源封顶, 对 DHT 是 20 倍频洪泛

**我方**:supervisor 每轮只要 provider 给出非空 peers 就发起一次完整 find_sources 迭代查找, 无任何独立间隔记账、无源数上限门 (download.cpp:2967-3018); session 的 run 前等待循环同样每 180s 查一次 (session.cpp:913-918)

**aria2-next / eMule 标准**:aria2-next shouldStartEd2kKadSourceSearch: peerStates>=50 即不查(MAX_SOURCES_PER_FILE_UDP), 间隔 = 3600s * 已查次数(1h→7h 递增), 且同文件同时只允许一个 traversal (Ed2kAttribute.cc:1471-1489); 由 queueSourceSearch 统一触发 (Ed2kKadCommand.cc:604-623)。eMule 同为 1 小时级 KADEMLIAREASKTIME + >50 源不查

**后果**:每次迭代查找要打一串 Kad 节点; 每文件每小时 20 次、多任务叠加后, 我方 IP 会撞上其它 eMule 节点的 Kad 包速率防护被标记/丢包, 拖累自身路由表健康; 源已足够时的查询纯属无效负载

**证据** — 我方 `src/download/download.cpp:2967-3018; src/session/session.cpp:913-918` · 对方 `src/Ed2kAttribute.cc:1471-1489; src/Ed2kKadCommand.cc:604-623`

**修**:为 Kad 腿加独立记账: 已知可连源 >= 50 跳过; 间隔 3600s * 次数递增(封顶 7h)

**复核笔记**:重读 download.cpp:2967-3019: supervisor 每轮(180s)只要 kad_peers_provider 非空即发起完整 find_sources 迭代查找, 无独立间隔记账、无源数门、无同文件单 traversal 限制; session.cpp:913-918 run 前等待循环同样每轮查 Kad。aria2-next Ed2kAttribute.cc:1471-1489 shouldStartEd2kKadSourceSearch: peerStates>=50(MAX_SOURCES_PER_FILE_UDP) 即不查, delay=3600*min(count,7) 递增, kadSourceTraversal 未完不重入; Ed2kKadCommand.cc:604-623 queueSourceSearch 统一触发, 引用属实。3600/180=20 倍频计算正确。P1/flaw 成立。

## [P1 · wrong · adjusted] (server-tcp) 登录 CT_SERVER_FLAGS 恒为 0: 真实路径从不通告 zlib/newtags/unicode/largefiles

**我方**:LoginParams.server_flags 默认 0(messages.hpp:19), Session::login_params(session.cpp:598-604)与 CLI download_link(server_session.cpp:202-204)都不赋值, 只有测试设置过。同时 encode_get_sources 对 >4GiB 无条件发 u32(0)+u64 哨兵(messages.cpp:34-39), encode_offer_files 无条件发 UINT64 tag——与自己通告的零能力自相矛盾, 也不看 IDCHANGE 返回的 tcpFlags(LoginResult.flags 全库无人读取)。

**aria2-next / eMule 标准**:aria2-next 登录发 0x20 tag = 0x011d(ZLIB|AUXPORT|NEWTAGS|UNICODE|LARGEFILES, ed2k_server.cc:218), 且发大文件 GETSOURCES 前检查 state->tcpFlags & SRV_TCPFLG_LARGEFILES, 不支持则不发(Ed2kCommand.cc:682-689)。eMule 同为 0x011d(+crypt 位)。

**后果**:服务器按 flags=0 把我方当远古 eDonkey 客户端: (a) 不下发 zlib 压缩包, 大 SEARCHRESULT/FOUNDSOURCES 浪费带宽; (b) 未通告 LARGEFILES 时严格服务器会把 28 字节大文件 GETSOURCES 当格式错误丢弃/断连, >4GiB 文件恒取不到源; (c) 未通告 UNICODE, 非 ASCII 文件名搜索与结果按服务器本地编码往返, 关键词命中率下降、结果名乱码; (d) 未通告 NEWTAGS 却发 UINT64 tag, 行为不一致。

**证据** — 我方 `src/session/session.cpp:598-604; include/ed2k/server/messages.hpp:19; src/server/messages.cpp:34-39` · 对方 `ed2k_server.cc:206-222; Ed2kCommand.cc:682-689`

**修**:login_params/download_link 固定填 srvflag::ZLIB|NEWTAGS|UNICODE|LARGEFILES(0x0119, 可再加 AUXPORT 0x0004 对齐 0x011d); 把 IDCHANGE flags 存入 LoginSession 并据其门控大文件 GETSOURCES 与 64 位 tag。

**复核笔记**:核心全部复现: messages.hpp:19 默认 0; session.cpp:598-604 login_params 与 server_session.cpp:202-204 download_link 均不赋值; grep 全库 LoginResult.flags 仅 connection.cpp:148/167 写入、src/apps 无任何读取; encode_get_sources 对 >4GiB 无条件发 u32(0)+u64(messages.cpp:34-39); aria2 发 0x011d(ed2k_server.cc:218) 且按 tcpFlags&LARGEFILES 门控(Ed2kCommand.cc:682-689)。需修正一处细节: "encode_offer_files 无条件发 UINT64 tag" 不准确 —— codec/tag.cpp:8 按值域自适应, 仅 >0xFFFFFFFF 时才用 Uint64 wire type, ≤4GiB 文件发 Uint32; 自相矛盾仅在 >4GiB 分享/取源时成立。severity/kind 不变。

## [P1 · wrong · adjusted] (server-tcp) get_sources 不校验 OP_FOUNDSOURCES 的 hash, 超时残留应答会造成永久性一位错位串扰

**我方**:pump_until 只按 opcode 匹配(connection.cpp:114-135), get_sources 直接返回 decode_found_sources 结果(connection.cpp:193-202); decode 出的 fs.hash 在调用方(session.cpp:731 起, server_session.cpp:221)从不与请求的 link.hash 比对。

**aria2-next / eMule 标准**:aria2-next parseFoundSourcesPayload 带 expectedFileHash, hash 不匹配返回 false 丢弃(ed2k_server.cc:387-397), 处理层再走 unusable 分支(Ed2kCommand.cc:1461-1474)。

**后果**:多任务共用同一 ServerConnection(B2 设计)时: 任务 A 的 GETSOURCES 超时→释放门闸→A 的迟到 FOUNDSOURCES 留在 socket; 任务 B 发 GETSOURCES 后 pump 到的第一个 FOUNDSOURCES 是 A 的应答 → B 把文件 A 的源当成自己的源去连(对端回 FILEREQANSNOFIL, 全部白连), 且此后该连接上每次 get_sources 都错拿上一次的应答(永久 off-by-one), 直到换服务器。

**证据** — 我方 `src/server/connection.cpp:193-202; src/session/session.cpp:731` · 对方 `ed2k_server.cc:387-415; Ed2kCommand.cc:1461-1474`

**修**:get_sources 在 pump_until 循环内比对 fs.hash != 请求 hash 时视为陈旧应答丢弃并继续泵, 直到匹配或超时。

**复核笔记**:主体复现: connection.cpp:193-202 只按 opcode 匹配后直接 decode 返回; session.cpp:731 与 871(等待循环重查)、server_session.cpp:221、apps/cli/main.cpp:755 均不比对 fs.hash 与请求 hash; 讽刺的是 UDP 路径有校验(udp_connection.cpp:205 if(fs.hash==h))而 TCP 没有。aria2 侧属实(ed2k_server.cc:387-397 hash 不符返回 false; Ed2kCommand.cc:1461-1474 unusable 分支)。B2 多任务共享连接 + 门闸设计使串扰场景真实存在(connection.cpp:43-49 注释自证)。需修正: "永久 off-by-one 直到换服务器"夸大 —— pump_until 对非目标响应 opcode 是跳过丢弃(connection.cpp:132-133), 任何一次 search/search_more/get_server_list 的等待都会把陈旧 FOUNDSOURCES 排干; 错位仅在连续纯 get_sources 序列内持续。跨任务错拿源集合的核心危害成立, P1/wrong 不变。

## [P1 · missing · confirmed] (server-tcp) 入站 OP_CALLBACKREQUESTED 无任何消费者, 我方 LowID 时永远不回连请求方

**我方**:connection.cpp:109 把 0x35 解码成 CallbackRequestedEvent 广播, 但唯一的订阅者(session.cpp:1473-1488)只处理 ServerStatusEvent/ServerIdentEvent; 且方案 C 下登录后无常驻读者(session.cpp:1492-1503), 空闲期该包根本不会被从 socket 读出。

**aria2-next / eMule 标准**:aria2-next 收到 OP_CALLBACKREQUESTED 后 addEd2kPeer + schedulePendingPeers 主动向给定 ip:port 发起连接(Ed2kCommand.cc:1501-1516); eMule 同样立即回连并发 OP_HELLO。

**后果**:我方登录为 LowID 且在分享时, 任何 HighID 客户端向服务器请求回调我方, 请求被静默丢弃(读都读不到)→ 对方 45s 超时收 CALLBACK_FAIL, 我方分享的文件对全网 HighID 下载者不可达, 上传/积分/源生态全废; 这使 LowID 场景下 set_shared_dirs 的整条上传链路失效。

**证据** — 我方 `src/server/connection.cpp:109; src/session/session.cpp:1473-1503` · 对方 `Ed2kCommand.cc:1501-1516`

**修**:Session 订阅 CallbackRequestedEvent → 对 ip:port 发起出站 C2CConnection 并走上传握手; 同时需要一个低频常驻读协程(或把空闲期 receive_events 纳入调度)保证空闲时也能收到推送。

**复核笔记**:connection.cpp:109 确实解码并 dispatch CallbackRequestedEvent; 全库 grep 该事件唯一订阅处理只在测试(tests/server_connection_test.cpp:339); Session 的唯一 on_event(实际在 session.cpp:1478-1493, 发现引用 1473-1488 有几行漂移但内容一致)只处理 Status/Ident。方案 C 注释(session.cpp:1497-1508)自证快照窗口后无常驻读者——空闲期该包连 socket 都读不出。aria2 侧属实: Ed2kCommand.cc:1501-1516 addEd2kPeer+schedulePendingPeers。LowID 分享上传链路对 HighID 请求方确实全断, P1/missing 成立。

## [P1 · wrong · confirmed] (upload-share) OP_REQUESTPARTS 不校验上传槽位,任何对端可完全绕过上传队列直接取数据

**我方**:REQUESTPARTS/REQUESTPARTS_I64 分支查到文件就直接 send_requested_parts(upload_session.cpp:410-419),全程不查 queue_->has_slot();has_slot 在 share 目录下除 upload_queue.cpp 自身外无任何调用方

**aria2-next / eMule 标准**:aria2-next queuePartAnswers 先查 uploadQueue_->isUploading(endpoint_),未持槽只回 QUEUERANKING 不给数据(Ed2kSharedResponder.cc:281-285);eMule 仅对 US_UPLOADING 状态的 client 处理块请求

**后果**:跳过 STARTUPLOADREQ 直接发 REQUESTPARTS 的客户端(历史上 leech mod 的标准手法)可无限取数据;max_upload_slots/max_upload_queue_length 只约束守规矩的客户端,排队者的带宽被插队者挤占,配额与排队公平性形同虚设

**证据** — 我方 `src/share/upload_session.cpp:410-419; src/share/upload_queue.cpp:72-76` · 对方 `src/Ed2kSharedResponder.cc:281-285`

**修**:REQUESTPARTS 分支入口检查 queue_ && peer_ && !queue_->has_slot(peer_->user_hash) 时回 QUEUERANKING 并拒发数据

**复核笔记**:重读 upload_session.cpp:410-419:REQUESTPARTS/I64 分支 decode → files_.find → 直接 send_requested_parts,无任何 queue_/is_queued_/has_slot 检查(排队态答过 QUEUERANKING 的会话同样放行)。grep 证实 has_slot 仅在 upload_queue.cpp:11,72 自用,无外部调用方。aria2-next Ed2kSharedResponder::queuePartAnswers 核实:uploadQueue_ && !isUploading(endpoint_) 时只回 QUEUERANKING 不发数据(约 281-285 行,与引用一致)。P1/wrong 成立。

## [P1 · wrong · confirmed] (upload-share) credits 评分方向与 eMule 完全相反(奖励我们喂过数据的对端、惩罚给过我们数据的对端),且 add_downloaded 在生产代码从未被调用

**我方**:score = 1000 + uploaded/1024 - downloaded/1024(client_credits.cpp:66-72),uploaded 是我们发给对端的字节(upload_session.cpp:546,587,609 调 add_uploaded);add_downloaded 全仓库仅有定义无调用(下载侧收到数据从不记账);UploadQueue 按此 score 降序插队(upload_queue.cpp:37-42)

**aria2-next / eMule 标准**:aria2-next scoreRatio = 从对端下载的字节*2/我们上传给它的字节,clamp [1,10] 且 sqrt 封顶(Ed2kUploadQueue.cc:92-107),即 eMule GetScoreRatio 原式;下载侧收到 SENDINGPART 时 noteDownloaded 记账(Ed2kCommand.cc:1963-1969)

**后果**:给我们上传过数据的源永远拿不到排队优先(其贡献从未被记录);而我们喂过数据的对端 score>1000 反而插到新来者前面——互惠机制被倒置成漏斗:老 leech 反复优先占槽,真正的贡献者排队末位,长期损害我们在对端 credit 体系里的回报

**证据** — 我方 `src/share/client_credits.cpp:66-72; src/share/upload_session.cpp:546; src/share/upload_queue.cpp:37-42` · 对方 `src/Ed2kUploadQueue.cc:92-107; src/Ed2kCommand.cc:1963-1969`

**修**:改成 eMule 比例式(downloaded*2/uploaded, clamp [1,10]),并在下载侧收块处调用 add_downloaded

**复核笔记**:重读 client_credits.cpp:66-72(score=1000+uploaded/1024-downloaded/1024)与 upload_session.cpp:546,587,609(add_uploaded 在我方发出数据后调用,即 uploaded=我们喂给对端的字节);grep 证实 add_downloaded 全 src/ 仅定义(client_credits.cpp:52)无调用(statistics.cpp 的 add_downloaded_bytes 是别的东西)。upload_queue.cpp:37-42 按该 score 降序插位。aria2-next 核实:scoreRatio=downloaded*2/uploaded、clamp[1,10]+sqrt 上限(Ed2kUploadQueue.cc:91-106),noteDownloaded 在收到 SENDINGPART 时记账(Ed2kCommand.cc:1964-1968)。方向确实倒置:贡献者永远 1000 基准分,被我们喂过的对端反而 >1000 插队。P1/wrong 成立。

## [P1 · missing · confirmed] (upload-share) 上传限速链路完全未接线:UploadBandwidthThrottler 生产代码从不构造,prefs.upload_limit_bps/scheduler 限速无消费者

**我方**:run_upload 构造 UploadSession 时 throttler 形参恒传 nullptr(session.cpp:1206-1208);UploadBandwidthThrottler 在 src/ 下仅 upload_session/upload_throttler 自身引用、无实例化;preferences.cpp:116 解析 upload_limit_bps、scheduler.cpp:46 产出限速值,但 session.cpp 对二者零引用

**aria2-next / eMule 标准**:aria2-next 开新槽前查 rgman->doesOverallUploadSpeedExceed()(Ed2kUploadQueue.cc:162-168),全局上传限速生效(RequestGroupMan.cc:1038-1041)

**后果**:多个上传槽并发时上行被打满,TCP ACK 被挤压,自身下载速度与服务器/UDP 通信同步劣化;用户配置的 upload_limit_bps 完全无效

**证据** — 我方 `src/session/session.cpp:1206-1208; src/infra/preferences.cpp:116; src/infra/scheduler.cpp:46` · 对方 `src/Ed2kUploadQueue.cc:162-168; src/RequestGroupMan.cc:1038-1041`

**修**:Session::Impl 持有 UploadBandwidthThrottler 单例,按 prefs/scheduler 设速率并传入 run_upload

**复核笔记**:重读 session.cpp:1206-1208:run_upload 构造 UploadSession 时 throttler 位置恒传 nullptr。grep 全 src/ 证实 UploadBandwidthThrottler 仅 upload_throttler.cpp 自身定义与 upload_session.cpp 形参引用,无任何实例化;preferences.cpp:116 解析 upload_limit_bps、scheduler.cpp:46 产出 limits.upload_limit_bps,但 session.cpp 对二者零引用(grep 无命中)。aria2-next 核实:canOpenSlot 查 rgman->doesOverallUploadSpeedExceed()(Ed2kUploadQueue.cc:162-167),后者实现于 RequestGroupMan.cc:1037-1041。P1/missing 成立。

## [P1 · missing · confirmed] (upload-share) 排队身份与 TCP 连接同生命周期,断线即除名;UDP reask 对『不在队列』一律答 QUEUEFULL,误导 eMule 对端永久空等

**我方**:对端断开即 queue_->remove(upload_session.cpp:638-640);排队晋升依赖排队会话自身 150ms 短轮询(upload_session.cpp:635,642-658),即要求对端全程保持 TCP;udp_reask_loop 里 find_queued 未命中一律回 OP_QUEUEFULL(session.cpp:1253-1255)

**aria2-next / eMule 标准**:aria2-next 同样在关连接时 remove(Ed2kCommand.cc:329-334)——参考实现共享此简化;但 eMule 标准是等待队列独立于连接存活(下载方拿到 QUEUERANKING 后约 40s 就断开,靠每 ~10min UDP REASKFILEPING / ~29min TCP reask 保位,uploader 用 MAX_PURGEQUEUETIME≈1h 清逐),且 eMule 对『发送者不在队列、队列未满』的 UDP ping 不作答,迫使对端走 TCP 重新入队

**后果**:真实 eMule/aMule 下载方收到 QUEUERANKING 后按惯例断开 TCP → 我们立刻除名;其后续 UDP reask 收到我们的 QUEUEFULL 被解读为『仍被记住但队满』(aMule SetRemoteQueueFull + UDPReaskACK(0)),于是继续被动等待而不 TCP 重连入队——对这类对端我们的分享文件几乎永远不会开始上传,只有恰逢空槽时刻首次请求的对端才被服务

**证据** — 我方 `src/share/upload_session.cpp:638-640; src/session/session.cpp:1245-1255` · 对方 `src/Ed2kCommand.cc:329-334; src/Ed2kKadCommand.cc:848-868`

**修**:队列条目与连接解耦(断线保留、按 last-ask 时间清逐);UDP 命中失败且文件在共享时不回包或回 REASKACK 之外的正确语义,促使对端 TCP 重入队

**复核笔记**:重读 upload_session.cpp:638-640(断连即 remove)、635,642-658(晋升唯一途径=排队会话自身 150ms 轮询,要求 TCP 全程存活;引擎无向排队者主动回连的机制)、session.cpp:1245-1255(find_queued 未命中一律 OP_QUEUEFULL)。aria2-next 侧核实其同样在 ~Ed2kCommand 析构时 remove(finding 已如实承认),且 Ed2kKadCommand.cc:848-868 的 REASKFILEPING 处理对 rank==0 且非 uploading 也答 QUEUEFULL——参考实现共享此简化,发现的对比锚点是 eMule 标准(队列独立于连接、MAX_PURGEQUEUETIME 清逐、对不在队列的 ping 不作答),该协议惯例描述与 eMule/aMule 源码行为一致(aMule OP_QUEUEFULL→SetRemoteQueueFull+UDPReaskACK(0),被动续等)。P1/missing 成立。

## [P1 · missing · confirmed] (upload-share) 进行中下载(.part)完全不参与分享:对端请求我们正在下载的文件一律 FILEREQANSNOFIL

**我方**:上传路径的唯一数据源是 KnownFileDB(scan_dir 只收完整文件, known_file.cpp:147-183);upload_session 各分支 files_.find 未命中即 send_not_found(upload_session.cpp:262-263,365-366,416-417),FILESTATUS 恒发空位图=完整(upload_session.cpp:278-279,475-476)

**aria2-next / eMule 标准**:aria2-next findSharedSource 覆盖活动下载:ActiveSharedSource 用 pieceStorage 生成真实 bitfield、只放行已校验 piece 的字节段(Ed2kShareIndex.cc:55-131,67-81)

**后果**:我们在活跃 swarm 中零上传贡献:正在下载同一文件的对端向我们要块只得到『没有此文件』,既减少全网源数,也无法在恰恰最重要的对端(我们的源)那里积累互惠 credit,反过来压低我们自己的下载优先级

**证据** — 我方 `src/share/known_file.cpp:147-183; src/share/upload_session.cpp:262-263,278-279` · 对方 `src/Ed2kShareIndex.cc:55-131`

**修**:把活动下载任务以已验证 part 位图接入上传查找路径,FILESTATUS/REQUESTPARTS 按位图放行

**复核笔记**:重读 known_file.cpp:147-183(scan_dir 只收目录中完整常规文件)与 session.cpp:1735(db 唯一生产填充路径是 scan_dir;下载任务不注册进 KnownFileDB);upload_session.cpp:262-263,365-366,416-417 各分支 files_.find 未命中即 send_not_found,278-279/475-476 FILESTATUS 恒 encode_file_status(hash,{})(=完整)。aria2-next 核实:findSharedSource 遍历 RequestGroups 经 sourceFromGroup 构造 ActiveSharedSource,verifiedRange 只放行已校验 piece 且 ≤BLOCK_LENGTH,bitfield 来自 pieceStorage(Ed2kShareIndex.cc:55-140,187-200)。P1/missing 成立。

## [P2 · wrong · confirmed] (c2c-handshake) EMULEINFO 的 ET_FEATURES 默认 0x03 向所有源通告 SecureIdent v3, 但引擎没有任何安全识别实现

**我方**:MuleInfo::features 默认 0x03(c2c_messages.hpp:57), encode_mule_info 原样写入 ET_FEATURES(c2c_messages.cpp:149); 下载侧 default_mule_info(download.cpp:147-162)不覆盖该字段, 故每次出站握手发的 EMULEINFO 都带 features=3。而 HELLO misc_options1 的 secure_ident 写死 0(c2c_messages.cpp:60), 且全仓库不存在 OP_SECIDENTSTATE/OP_PUBLICKEY/OP_SIGNATURE(0x85/0x86/0x87)的任何处理(grep 无命中)。ET_FEATURES 低 2 位在 eMule 语义里就是 SecIdent 版本。

**aria2-next / eMule 标准**:aria2-next 写 ET_FEATURES = secureIdentVersion & 0x03, 而 secureIdentVersion 默认 0 且 createLocalEmulePeerInfo 不置位, 即如实通告不支持(ed2k_peer.cc:569-570, ed2k_peer.h:62); 解析侧也按 SecIdent 语义读 ET_FEATURES(ed2k_peer.cc:608-611)。

**后果**:每个处理了我方 EMULEINFO 的 aMule/eMule 源会把我们标为 SupportSecIdent=3(EMULEINFO 晚于 HELLO 处理, 覆盖 HELLO 的 0), 随即发起安全识别(OP_SECIDENTSTATE→期待 PUBLICKEY/SIGNATURE); 我方永不应答 → 对端记 ident 失败(IS_IDFAILED), 我们在其信用系统里拿不到任何已挣的上传信用加成, 队列名次长期劣于如实通告 0 的客户端, 部分客户端还会记警告日志。另外 MuleInfo::supports_obfuscation() 把 ET_FEATURES 低 2 位误读为混淆能力(c2c_messages.hpp:63), 语义错误(混淆位在 misc_options2 bit7-9)。

**证据** — 我方 `include/ed2k/peer/c2c_messages.hpp:57,63; src/peer/c2c_messages.cpp:60,149; src/download/download.cpp:147-162` · 对方 `src/ed2k_peer.cc:569-570,608-611; src/ed2k_peer.h:62`

**修**:MuleInfo::features 默认改 0(未实现 SecIdent 前不得通告); 删除或改名 supports_obfuscation() 的错误位解读。

**复核笔记**:全部证据独立复现: hpp:57 features=0x03 默认, hpp:63 supports_obfuscation() 按 (features&0x03)!=0 误读(仅被 tests/c2c_messages_test.cpp:170 固化, 无生产调用), c2c_messages.cpp:149 原样写 ET_FEATURES, :60 misc1 secure_ident=0, download.cpp:147-162 default_mule_info 不覆盖 features。grep 全 src/ 无 SECIDENT/PUBLICKEY/SIGNATURE/0x85-0x87 任何处理。aria2 对照属实: ed2k_peer.cc:569-570 写 secureIdentVersion&0x03 且 createLocalEmulePeerInfo(622-638)不置位, ed2k_peer.h:62 默认 0, 解析侧 608-611 按 SecIdent 语义读。波及面广是真的: 下载侧每次出站握手(handshake_with_mule_info)都主动发 EMULEINFO, eMule 收到即按 ET_FEATURES 覆盖 HELLO 的 0 → 发起 SecIdent → 我方永不应答 → ident 失败丢信用, 与 eMule ProcessMuleInfoPacket/GetScoreRatio 行为一致。P2/wrong 成立。

## [P2 · flaw · confirmed] (c2c-handshake) 入站 HELLOANSWER 身份与能力字段缺失: client_id 恒 0、server ip/port 恒 0、crypt 位恒 0(即使会话开启混淆)

**我方**:Session::hello_info()(上传/入站侧自报身份)只填 user_hash/nickname/port/udp_port(session.cpp:627-638); client_id、server_ip/server_port、supports/requests/requires_obfuscation 全部保持 HelloInfo 默认(0/nullopt/false, c2c_messages.hpp:19,26-30), 即使已登录服务器拿到 HighID、且 TriageConfig 按 cfg.obfuscation 接受混淆入站(session.cpp:614)。下载侧 default_hello 反而如实填了这三组(download.cpp:127-138)。

**aria2-next / eMule 标准**:aria2-next 的 HELLOANSWER 与 HELLO 同源: 传 localEd2kClientId()(已完成握手服务器分配的 ID)与 localEd2kServerEndpoint()(Ed2kCommand.cc:764-772,726-752)。crypt 位 aria2-next 的 misc2 也没发(ed2k_peer.cc:81-87), 但 eMule 标准(misc2 bit7-9)要求按实际能力通告, 我方下载侧编码器已支持(c2c_messages.cpp:88-94)。

**后果**:对端把我们记为『未连服务器、无 ID、不支持混淆』: (1) obfuscation=required 的会话里, 对端看到 crypt_support=0 后续以明文回连, 被 triage 直接拒绝(inbound_listener.cpp:138-144), 该对端永久失联; (2) 对端经 SX2 传播我们时 cryptOptions=0, 二次传播的连入方也全走明文; (3) client_id=0 使对端无法对我们做基于服务器的回连/reask 关联。

**证据** — 我方 `src/session/session.cpp:627-638,614; src/download/download.cpp:127-138; src/peer/inbound_listener.cpp:138-144` · 对方 `src/Ed2kCommand.cc:726-752,764-772; src/ed2k_peer.cc:640-677`

**修**:hello_info() 补齐: client_id/server 端点取当前服务器登录态(同 CLI 路径的 DownloaderIdentity 来源), 混淆三位从 cfg.obfuscation 推导(与 default_hello 同逻辑)。

**复核笔记**:session.cpp:627-638 hello_info() 确实只填 user_hash/nickname/port/udp_port; hpp:19/26-30 确认 client_id=0、server 端点 nullopt、混淆三位 false 默认; upload_session.cpp:208-224 handshake 用该 self_ 编码 HELLOANSWER, misc_options2(c2c_messages.cpp:88-96)的 crypt 三位完全由这三个 false 推出 → 即使 session.cpp:614 TriageConfig 按 cfg.obfuscation 收混淆入站, 出站通告仍是 0。inbound_listener.cpp:138-144 required 模式拒明文属实 → 『对端记我们不支持混淆后以明文回连被拒』的链条成立。download.cpp:127-138 下载侧 default_hello 如实填三组, 两侧不一致属实。aria2 对照属实: Ed2kCommand.cc:764-772 HELLOANSWER 传 localEd2kClientId()(726-738)与 localEd2kServerEndpoint()(740-752); 发现也如实注明 aria2 misc2 无 crypt 位(ed2k_peer.cc:81-87 确认)。P2/flaw 成立。

## [P2 · wrong · adjusted] (c2c-transfer) TCP 上用 0x93 当 QUEUEFULL——该字节在 eMule TCP 命名空间是 OP_MULTIPACKETANSWER, 收发两侧都错

**我方**:上传侧队列满时发 protocol=0xC5 opcode=0x93 空载荷当 "QUEUEFULL" (upload_session.cpp:386-388); 下载侧在等上传结果时把 0xC5+0x93 解释为 UploadQueueFull 并放弃该源 (c2c_connection.cpp:398-399)。我方自己的 opcode 头就写明了这个冲突 (c2c_opcodes.hpp:23 "eMule UDP" / :40 MULTIPACKETANSWER=0x93 "same byte"), 却仍在 TCP 上使用它。

**aria2-next / eMule 标准**:OP_QUEUEFULL(0x93) 只存在于 eMule 的 **UDP** 命名空间, 是 OP_REASKFILEPING 的应答 (aria2-next Ed2kKadCommand.cc:838/863 只在 UDP 路径收发它); TCP 上 0xC5/0x93 = OP_MULTIPACKETANSWER (ed2k_constants.h:94)。TCP 队列满时 aria2-next 与 eMule 一样只回 OP_QUEUERANKING (Ed2kSharedResponder.cc:262-263)。

**后果**:真实 eMule/aMule 下载方向我方请槽、我方队列已满时收到 0xC5 0x93 空载荷 -> 它按 OP_MULTIPACKETANSWER 解析, size<16 立即抛 CInvalidPacket 并 Disconnect, 该对端把我方记为协议错误而不是"队列满稍后再来", 排队位置与 UDP reask 保活全部作废。反向: 我方在 start_upload/wait_upload_outcome 期间收到对端对我方 MULTIPACKET(request_sources2) 的 OP_MULTIPACKETANSWER 时, 会误判为 QUEUEFULL 并以 upload_queued 放弃一个本来正常的源。

**证据** — 我方 `src/share/upload_session.cpp:386; src/peer/c2c_connection.cpp:398` · 对方 `src/Ed2kKadCommand.cc:863; src/Ed2kSharedResponder.cc:262; src/ed2k_constants.h:94`

**修**:TCP 路径删除 QUEUEFULL: 队列满时回 QUEUERANKING(rank=队尾+1) 或直接不应答/断开; QUEUEFULL 只保留在 UDP reask 应答里 (session.cpp udp_reask_loop 已有该路径)。下载侧 pump_until_upload_result 相应去掉 0x93 分支。

**复核笔记**:行号全部属实。upload_session.cpp:386-388 确实在 UploadQueueState::full 分支发 protocol=eMule(0xC5)/opcode=QUEUEFULL(0x93)/空载荷; c2c_connection.cpp:398-399 确实按 0xC5+0x93 判 UploadQueueFull; c2c_opcodes.hpp:23 与 :40 两个常量同为 0x93 且注释自陈冲突。参考侧亦属实: aria2-next ed2k_constants.h:94 OP_MULTIPACKETANSWER=0x93(TCP)、:107 OP_QUEUEFULL=0x93(UDP), 且 grep 显示 OP_QUEUEFULL 只在 Ed2kKadCommand.cc:838/863 的 UDP 路径出现; Ed2kSharedResponder.cc:262-263 队列满只回 OP_QUEUERANKING。但两处需要下调:
(1) 发送侧不可达默认配置: session.hpp:103 max_upload_queue_length 默认 SIZE_MAX, upload_queue.cpp:32 `queued_.size() >= max_queued_` 永远不成立 -> UploadQueueState::full 分支只有用户显式配置队列上限时才会走到。只有 tests/upload_session_test.cpp:797-830 固化了该行为。
(2) 反向误判基本不可达: 我方唯一发 MULTIPACKET 的地方是 c2c_connection.cpp:546 request_sources2, 载荷只含一个 REQUESTSOURCES2 子命令(c2c_messages.cpp:545-552)。eMule 与 aria2-next 对纯源交换的 multipacket 都只回一个独立的 OP_ANSWERSOURCES2, 不回 MULTIPACKETANSWER(Ed2kSharedResponder.cc:204-219: answer 仍等于 16 字节 hash, `if (answer.size() > HASH_LENGTH)` 不成立)。所以"start_upload 期间把 MULTIPACKETANSWER 当 QUEUEFULL"需要对端主动发一个我们没请求过的 0xC5/0x93, 属推测而非既有路径。
结论: 线格式确实错(应改 QUEUERANKING), kind=wrong 成立, 但按实际可达性 P1 -> P2。

## [P2 · missing · adjusted] (c2c-transfer) 下载连接上完全不服务对端的反向请求, 同一 TCP 上对端的 REQUESTFILENAME/SETREQFILEID/STARTUPLOADREQ/REQUESTPARTS 被静默吞掉

**我方**:块传输循环对非数据帧一律 `continue` (c2c_connection.cpp:151), pump_until 对非目标 opcode 也一律 `continue` (c2c_connection.cpp:376)。整个下载路径没有任何分享应答逻辑, UploadSession 只挂在 InboundListener 的入站连接上 (session.cpp:1197-1214)。

**aria2-next / eMule 标准**:同一个 Ed2kCommand 在下载连接上照常应答对端的文件请求: OP_REQUESTFILENAME/OP_SETREQFILEID/OP_HASHSETREQUEST/OP_STARTUPLOADREQ 交给 createSharedResponder() (Ed2kCommand.cc:1838-1896), OP_REQUESTPARTS(_I64) 交给 queuePartAnswers (Ed2kCommand.cc:1980-1991)。eD2k 的 C2C 连接本来就是双向复用的。

**后果**:我们连上去下载的对端如果反过来向我们索取它需要的分享文件(eMule 的常规行为), 得不到任何应答: 它按超时把该连接判死并主动断开 —— 连带断掉我们正在进行的下载; 同时我方对该对端的上传量恒为 0, 其 credit 系统给我们最低优先级, 下次排队排在最后。表现为"某些源总是连上没多久就断"。

**证据** — 我方 `src/peer/c2c_connection.cpp:151` · 对方 `src/Ed2kCommand.cc:1980`

**修**:在 accumulate_blocks/pump_until 的默认分支里挂一个轻量 responder 回调(可复用 UploadSession::handle 的只读分支), 至少应答 REQUESTFILENAME/SETREQFILEID/HASHSETREQUEST 与 STARTUPLOADREQ(可直接答 QUEUERANKING)。

**复核笔记**:我方事实属实: accumulate_blocks 在 c2c_connection.cpp:151 对非 SENDINGPART/COMPRESSEDPART 帧一律 continue; pump_until 在 :376 对非目标 opcode 一律 continue(仅 QUEUERANKING/FILEREQANSNOFIL 特判); UploadSession 只从 session.cpp:1197-1219 run_upload 挂在 InboundListener 投递的入站连接上, 下载路径无任何应答逻辑。参考侧属实: 同一个 Ed2kCommand 在 PEER 模式下照常 createSharedResponder() 应答 OP_REQUESTFILENAME(:1838)/OP_SETREQFILEID(:1846)/OP_HASHSETREQUEST(:1880)/OP_STARTUPLOADREQ(:1887), 以及 OP_REQUESTPARTS(_I64)(:1980-1991)。
需要修正的是 impact 的因果链:"对端按超时把该连接判死并主动断开 -> 连带断掉我们的下载"未经证实——eMule 的 socket 超时以"最近一次收发"为准, 而我们在这条连接上持续发 REQUESTPARTS 并持续收数据, 它的计时器不断被重置, 不会因为自己的请求没被应答就拆掉一条正在上传的连接。站得住的是另一半: 该对端向我们索取的分享文件请求全部石沉大海, 我方对它的上传量恒为 0, credit/优先级得不到改善, 且这条本可复用的连接白白浪费。按"协议双向复用能力缺失"计 P2 维持。

## [P2 · flaw · adjusted] (c2c-transfer) 批次内被拒绝的区间会把对端整个 part 标为不可服务, 单 worker 时进而以 terminal 的 io_error 永久丢弃该源

**我方**:只要某个请求区间没在本批返回, 就置 `servable[part_of(pb)] = false` (download.cpp:1779) —— 该分支同时覆盖"对端 OUTOFPARTREQS 回收上传槽"这种与 part 有无完全无关的情况(accumulate_blocks 收到 OUTOFPARTREQS 直接 break 返回已凑齐区间, c2c_connection.cpp:138)。servable 被逐批削空后 batch 为空, 且 `st.active_workers <= 1` 时返回 errc::io_error (download.cpp:1689), 而 io_error 不在 is_transient 名单里 (download.cpp:102-107) = 该源永久放弃且仍留在 known_sources 里挡住后续补源。

**aria2-next / eMule 标准**:OUTOFPARTREQS 只做 markEd2kPeerOutOfParts + 断开, 从不修改该 peer 的 partStatus 位图 (Ed2kCommand.cc:1903-1907); part 可服务性只由 OP_FILESTATUS/multipacket 的位图决定 (Ed2kCommand.cc:1853-1863)。eMule 侧 OP_OUTOFPARTREQS 的语义是"上传槽被回收, 你回到我的队列", 不是"我没有这些 part"。

**后果**:对端按 eMule 常规轮转在批次中途回收槽位(发 OUTOFPARTREQS)时, 我们把它明明拥有的 part 一个个标成不可服务; 尾部只剩一个 worker 的场景下, servable 清空后直接以 io_error 永久除名一个健康源, 下载在 99% 处卡死到总超时。

**证据** — 我方 `src/download/download.cpp:1779` · 对方 `src/Ed2kCommand.cc:1903`

**修**:区分"对端主动 OUTOFPARTREQS"与"少回了区间": 前者只应像 QUEUERANKING 一样回 queue_wait_phase(errc::upload_queued 同款), 不改 servable; 另外 batch 空 + 单 worker 的收尾不要用 terminal 的 io_error。

**复核笔记**:结论成立但"ours"的描述漏了一个既有守卫, 必须修正: download.cpp:1779 实际是 `if(!stream_idled_out) servable[part_of(pb)] = false;`——已经区分了"流沉默到空闲超时"(不标记)与"对端少回区间"(标记), 不是"只要没在本批返回就置 false"。但对 OUTOFPARTREQS 而言 stream_idled_out 恒为 false(c2c_connection.cpp:138 收到即 break, 耗时远小于 block_idle_timeout), 所以核心指控——把"上传槽被收回"误当成"该 part 不可服务"——依然成立。errc::io_error 不在 is_transient(download.cpp:103-108)名单里, 属 terminal, 属实; download.cpp:1689 `if(st.active_workers <= 1) co_return io_error` 属实。参考侧属实: Ed2kCommand.cc:1903-1907 OP_OUTOFPARTREQS 只 markEd2kPeerOutOfParts + schedulePendingPeers + DONE, 不动 partStatus。
可达性复核: 若 OUTOFPARTREQS 在一个区间都没凑齐时到达, accumulate_blocks 返回 no_needed_parts(整批 requeue, 不标 servable), 走不到这条路; 需要"至少一个区间已完成 + 中途 OUTOFPARTREQS"才标记。因此"逐批削空"在大文件中途不现实, 但在收尾阶段(只剩 1-2 个 part、单 worker)一次即可让 next_blocks_for_parts 返回空 -> io_error 永久除名, 与 impact 描述的"99% 卡死"吻合。P2 维持, kind=flaw 维持。

## [P2 · flaw · confirmed] (c2c-transfer) 块请求没有跨批次流水线: 必须等 3 个区间全部收齐才发下一个 REQUESTPARTS, 期间对端无活可干

**我方**:accumulate_blocks 的循环条件是 `while(!all_done())` (c2c_connection.cpp:126), 三个区间全部覆盖完成才返回; 返回后 pull_blocks_phase 还要串行做 AICH proof 往返(每 part 首块一次 request_aich_proof, download.cpp:1796)与落盘, 才进入下一轮 next_blocks_for_parts + REQUESTPARTS (download.cpp:1678, 1713-1721)。

**aria2-next / eMule 标准**:每收到一个 SENDINGPART 就调用 queuePeerPartRequest() 补齐流水线 (Ed2kCommand.cc:1970-1977), 该函数按 `outstanding.size() >= 3 -> return; maxNewRanges = 3 - outstanding` 只补差额 (Ed2kCommand.cc:954-957), 因此对端队列里始终有未完成的请求。

**后果**:每批 540KiB 之后出现一个 RTT + (AICH proof RTT) + 磁盘写 的空窗, 对端在此期间无块可发。高速源(1MB/s、RTT 200ms、开 AICH 时首块再加一次往返)上稳态吞吐损失约 25%~50%; 更糟的是对端 eMule 会把"槽位空转"计入其上传槽轮换判据, 我方更容易被提前换下。

**证据** — 我方 `src/peer/c2c_connection.cpp:126` · 对方 `src/Ed2kCommand.cc:956`

**修**:把 request_blocks 拆成"提交区间/消费一帧"两个原语, 区间完成即写盘并立刻补发一条只填 1 个槽位的 REQUESTPARTS(另两槽填 0, 协议允许), 保持恒定 3 个在途。

**复核笔记**:属实。c2c_connection.cpp:126 `while (!all_done())`, all_done 要求三个活跃区间全部 done 才退出(:100-103), 中途只在 OUTOFPARTREQS/FILEREQANSNOFIL/QUEUERANKING/空闲超时时提前返回; 返回后 pull_blocks_phase 才逐块做 AICH proof 往返(download.cpp:1796, 有 per-part 缓存所以是每 part 首块一次)与 write_block_async 落盘, 之后回到 :1678 next_blocks_for_parts + :1713-1721 发下一个 REQUESTPARTS。即在途请求数在批次边界上归零。参考侧属实: Ed2kCommand.cc:1970-1977 每处理完一个 SENDINGPART 就 queuePeerPartRequest(), :954-957 `if (outstanding.size() >= 3) return; maxNewRanges = 3 - outstanding.size()` 只补差额, 保持恒定 3 个在途; COMPRESSEDPART 路径同样(:2036-2041)。
吞吐损失量级(1MB/s、RTT 200ms、批次 540KiB => 空窗约占 27%)自洽, AICH 首块再加一次往返也属实。P2 维持。

## [P2 · missing · confirmed] (c2c-transfer) 支持 multipacket 的对端仍走 3 次独立往返做文件请求, 未使用 OP_MULTIPACKET/OP_MULTIPACKET_EXT

**我方**:已在 HELLO 里通告 multipacket=1 (c2c_messages.cpp:72)、上传侧也实现了 MULTIPACKET 应答 (upload_session.cpp:255-306), 但下载侧只在源交换时用它 (c2c_connection.cpp:546-547); 文件请求仍是 SETREQFILEID -> FILESTATUS (download.cpp:222)、HASHSETREQUEST -> HASHSETANSWER (:227)、REQUESTFILENAME (:247)、STARTUPLOADREQ (:248) 四次串行往返, 且从不读取对端通告的 supports_multipacket/supports_ext_multipacket。

**aria2-next / eMule 标准**:只要对端通告 multiPacket 就把 文件名+文件状态+AICH root+源交换 打成一个 OP_MULTIPACKET(或 OP_MULTIPACKET_EXT, 带 u64 文件大小)一次发出 (Ed2kCommand.cc:794-814)。

**后果**:每个源在拿到第一个字节前多付 2~3 个 RTT; setup 阶段单源预算只有 kSetupPerSourceTimeout=15s (download.cpp:48), 高延迟/跨洲源因此更容易在 setup 阶段被判超时丢弃, 直接压低可用源数。>4GiB 文件还少了 MULTIPACKET_EXT 携带的文件大小校验(对端可据此确认是同一文件)。

**证据** — 我方 `src/download/download.cpp:222` · 对方 `src/Ed2kCommand.cc:797`

**修**:hello.supports_multipacket/supports_ext_multipacket 已解码 (c2c_messages.cpp:336, 344), 据此走一次 MULTIPACKET(hash + 子 opcode 列表)并解析 MULTIPACKETANSWER。

**复核笔记**:属实。c2c_messages.cpp:71-72 `const std::uint32_t multipacket = 1;` 确实在 CT_EMULE_MISCOPTIONS1 里通告; upload_session.cpp:255-306 实现了 MULTIPACKET/MULTIPACKET_EXT 的应答侧; 但下载侧只有 c2c_connection.cpp:546-547 的源交换用 MULTIPACKET, 文件请求仍是 download.cpp:222 request_file(SETREQFILEID->FILESTATUS)、:227 request_hashset、:247 request_filename、:248 start_upload 四次串行往返(request_filename 内部也 pump_until 等应答, 不是 fire-and-forget), 且全程不读 hello.supports_multipacket。decode 侧确实已解出这两个字段(c2c_messages.cpp:336 supports_multipacket, :344 supports_ext_multipacket), 生产代码零消费。参考侧属实: Ed2kCommand.cc:792-814 只要 remotePeerInfo_.miscOptions.multiPacket 就一次发 OP_MULTIPACKET(_EXT)。
kSetupPerSourceTimeout=15s 在 download.cpp:48 属实(用于 run() 的 setup 循环, :3337/:3384), 该预算覆盖 connect+handshake+FILESTATUS+HASHSET, 多 2~3 个 RTT 确实会让高延迟源更容易在 setup 阶段被判超时。P2 维持。

## [P2 · flaw · confirmed] (framing-link) 链接解析出的 h= AICH root 与 p= part hashes 被会话层无条件丢弃

**我方**:parse_link 正确解析 h=/p=(src/link/ed2k_link.cpp:30-33), 但两条下载装配路径都硬编码 .aich(std::nullopt)(src/session/session.cpp:996; src/app/server_session.cpp:261, 注释"M2: aich=nullopt"), link.part_hashes 全仓无消费者; 而下载引擎明确支持 AICH(st.aich 有值才走 request_aich_proof, src/download/download.cpp:1617,1796)。

**aria2-next / eMule 标准**:aria2-next 把 aichHash/pieceHashes 保存在 link 内(src/ed2k_link.cc:159-172)并随 Ed2kAttribute 贯穿下载(Ed2kCommand.cc:682 使用 attrs->link), 块级 AICH 校验实际启用(Ed2kPeerTransfer.cc:165)。

**后果**:带 h= 的链接(发布站标配)下载时 AICH 恢复被禁用: part 校验失败只能整个 9.28MiB part 重下而非 180KiB 块级恢复; p= 提供的 part hash 集不能预置, 拿到对端 hashset 前无法校验任何 part。

**证据** — 我方 `src/session/session.cpp:996; src/app/server_session.cpp:261; src/link/ed2k_link.cpp:30-33; src/download/download.cpp:1617` · 对方 `scratchpad/aria2-next/src/ed2k_link.cc:159-172; src/Ed2kPeerTransfer.cc:165`

**修**:Builder 传 .aich(link.aich); 有 p= 且数量与 part 数吻合时预置 BlockAllocator 的 part_hashes。

**复核笔记**:重读 src/link/ed2k_link.cpp:30-33(h=/p= 正确解析入 f.aich/f.part_hashes)、session.cpp:996 与 server_session.cpp:261(两条装配路径均硬编码 .aich(std::nullopt), 后者带 "M2: aich=nullopt" 注释), 属实。grep 确认 link 的 part_hashes 全仓无消费者(仅 ed2k_link.cpp:33 写入); 下载引擎 AICH 支持确在: download.cpp:1617 st.aich 有值才协商, :1796 request_aich_proof, :3481 checker。aria2-next: ed2k_link.cc:159-173 保存 pieceHashes/aichHash, RequestGroup.cc:406 `attrs->aichRootHash = attrs->link.aichHash` 证明链接 AICH 真被贯穿使用, Ed2kPeerTransfer.cc:144-183(:165 块级 aichHash 校验) 块级恢复启用, 属实。P2/flaw 成立。

## [P2 · missing · adjusted] (framing-link) ed2k 链接不支持标准 |sources,host:port,...| 字段, 直连源被静默丢弃

**我方**:parse_link 的可选段循环只识别 h=/s=/p= 前缀(src/link/ed2k_link.cpp:28-34), "sources,1.2.3.4:4662" 段落任何分支都不命中, 无声跳过; 且 f.sources(s= 段)也无下游消费者。

**aria2-next / eMule 标准**:aria2-next parseFileOption 解析 "sources," 列表为 host:port[:cryptOptions[:userhash]] 端点(src/ed2k_link.cc:174-182, 108-138), 写出侧对偶(:324-333); eMule CED2KFileLink 同样支持 sources 段。

**后果**:冷门文件的链接常靠 |sources,ip:port| 携带唯一可用源; 我方解析后源列表为空, 只能依赖服务器/Kad 取源, 该类下载 0 源起步甚至永远找不到源。

**证据** — 我方 `src/link/ed2k_link.cpp:28-34` · 对方 `scratchpad/aria2-next/src/ed2k_link.cc:174-182`

**修**:增加 sources, 段解析并把端点注入下载源表(与 GETSOURCES 结果同路)。

**复核笔记**:主张核心属实: parse_link 可选段循环(ed2k_link.cpp:28-34)只识别 h=/s=/p= 前缀, "sources,ip:port" 段任何分支不命中、静默跳过; aria2-next ed2k_link.cc:157-183 解析 sources, 列表(parseLinkEndpoint :108-138, 写出侧 :324-333), 属实。但"f.sources(s= 段)也无下游消费者"是错的: session.cpp:753-755(B6a) 明确消费 link.sources, parse_link_source_hint 解析 ip:port 后 merge_source 并入初始源表, 且有测试固化(session_test.cpp:1508,1944); 仅 CLI download_link 路径不消费。因此非标准 s= 形式的源提示在 Session 路径可用, 缺的只是 eMule 标准 |sources,...| 段的识别(修复也只需把该段接到已存在的同一注入点)。核心缺口与影响(标准链接的内嵌源丢失)仍成立, 维持 P2/missing, 仅删去"s= 无消费者"子claim。

## [P2 · flaw · confirmed] (framing-link) 链接解析/生成不做 percent 编解码, 浏览器复制的 %7C 链接整体拒绝, 名字里的 %20 原样保留

**我方**:parse_link 要求前缀恰为 "ed2k://|"(src/link/ed2k_link.cpp:15-16), 不做 %7C→| 归一化; f.name=parts[2] 不 percent-decode 也不清洗路径分隔符(:24); to_string 拼接原始 name 不做 percent-encode(:50-56), 名字含 '|' 时生成的链接自我破坏。

**aria2-next / eMule 标准**:aria2-next splitFields 先把 ed2k://%7C 归一化(src/ed2k_link.cc:35-38), 文件名 percentDecode+sanitize('/'与'\\'→'_')(:192, 75-81), 生成侧 percentEncode(:300); eMule 读侧同样 URLDecode。

**后果**:从浏览器/网页复制的链接(管道符被编码为 %7C)解析直接失败 malformed_link; 含空格文件名落盘成 "My%20File.avi"; 未清洗 '/' 的名字若用于输出路径可写到子目录之外。

**证据** — 我方 `src/link/ed2k_link.cpp:15-16,24,50-56` · 对方 `scratchpad/aria2-next/src/ed2k_link.cc:35-38,75-81,192,300`

**修**:解析前归一化 %7C; 逐字段 percent-decode + 文件名清洗; to_string percent-encode。

**复核笔记**:重读 ed2k_link.cpp:15-16(前缀必须恰为 "ed2k://|")、:24(f.name=parts[2] 原样)、:50-56(to_string 原样拼接 name); grep 全 src 无任何 percent/urldecode/%7C 处理, 属实。aria2-next ed2k_link.cc:32-48 splitFields 先归一化 ed2k://%7C, :192 percentDecode+sanitizeFileName(:75-81, '/'与'\\'→'_'), :300 生成侧 percentEncode, 属实。名字含 '|' 时 to_string 自我破坏、含 '/' 的名字未清洗可逃出输出目录的推断均由代码直接支持。P2/flaw 成立。

## [P2 · flaw · confirmed] (framing-link) nodes.dat 写出私有 "KAD2" magic 格式, eMule/aMule/aria2-next 均无法读取; 读侧丢弃 udpkey/verified

**我方**:write_nodes_dat 先写 0x3244414b("KAD2") 再写 25 字节裸联系人(src/kad/nodes_dat.cpp:68-81, include/ed2k/kad/nodes_dat.hpp:15), 不写标准 v2 的 udpkey(8B)+verified(1B); parse 侧把 v2/v3 的这 9 字节当不透明 metadata 跳过(nodes_dat.cpp:56-61)。

**aria2-next / eMule 标准**:aria2-next 按标准 eMule 布局读: 0 哨兵+version(1..3)+bootstrapEdition+count, v2+ 逐条读 8 字节 key 区并取 verified 位(src/ed2k_kad.cc:876-944); eMule/aMule 写侧同为该格式, 首 u32 是条目数或 0。

**后果**:把我方 nodes.dat 给任何标准客户端(或反向升级/换引擎)时, 首 u32 0x3244414b 被当作 8.4 亿条目数, 文件整体判废, Kad 引导状态丢失; verified 标志丢弃使重载后无法区分已验证联系人, 削弱 Kad 抗投毒。

**证据** — 我方 `src/kad/nodes_dat.cpp:68-81; src/kad/nodes_dat.cpp:56-61; include/ed2k/kad/nodes_dat.hpp:15` · 对方 `scratchpad/aria2-next/src/ed2k_kad.cc:876-944`

**修**:写侧改为标准 v2: u32(0)+u32(2)+count+每条 25B+udpkey(8B)+verified(1B); Contact 增加 verified/udp_key 字段并在读侧保留。

**复核笔记**:重读 src/kad/nodes_dat.cpp:68-81: write_nodes_dat 写 nodes_dat_magic(hpp:15 = 0x3244414b "KAD2")+count+25B 裸联系人, 无 udpkey/verified, 属实; parse 侧 :56-57 对 v2/v3 的 9 字节 metadata `(void)reader.blob(...)` 当不透明跳过, Contact 无 verified/udp_key 字段, 属实。aria2-next ed2k_kad.cc:876-944 parseNodesDat 按标准布局读(0 哨兵→version 1..3→bootstrapEdition→count, v2+ 每条读 8B key+verified 位), 属实。标准客户端读到首 u32=0x3244414b 会当作 count≈8.4 亿, 条目大小校验必失败→整文件判废(aria2 的 :915 检查即如此), 影响推断成立。P2/flaw 成立。

## [P2 · missing · confirmed] (framing-link) tag 解析不支持 TAGTYPE_BOOL(0x05)/BOOLARRAY(0x06), 单个此类 tag 导致整包丢弃

**我方**:tagtype 命名空间定义了 Bool/BoolArray 常量(include/ed2k/codec/tag.hpp:13)但 read_tag 的 switch 无对应分支, 落 default 返回 unsupported_version(src/codec/tag.cpp:32-45), read_taglist 随之整体失败(:52-57) → 包含该 tag 的整个 SEARCHRESULT/HELLO/met 条目被丢弃。

**aria2-next / eMule 标准**:eMule/aMule CTag 读 1 字节(BOOL)/u16 len 后跳 len/8+1 字节(BOOLARRAY)后继续; aria2-next readTag 对 0x05/0x06 落 default 什么都不读(src/ed2k_packet.cc:186-192), 会造成后续 tag 流错位——其做法同样偏离 eMule, 我方"确定性失败"至少不误读, 但代价是整包丢弃。

**后果**:任一对端/服务器/met 文件里夹带一个 bool tag(部分 mod 与旧服务器会发), 我方丢弃整个响应: 一次搜索的全部结果、一次 HELLO 的全部能力、known.met 整个文件解析失败。

**证据** — 我方 `src/codec/tag.cpp:32-45; include/ed2k/codec/tag.hpp:13` · 对方 `scratchpad/aria2-next/src/ed2k_packet.cc:186-192`

**修**:按 eMule 语义补两个分支: Bool 读 u8; BoolArray 读 u16 len 后 blob(len/8+1), 值可丢弃但必须消费字节。

**复核笔记**:重读 include/ed2k/codec/tag.hpp:13(Bool=0x05/BoolArray=0x06 已定义)与 src/codec/tag.cpp:32-45: switch 无 0x05/0x06 分支, default 返回 unsupported_version; read_taglist(:52-57) 任一 tag 失败即整体失败→整个响应/met 条目丢弃, 属实。aria2-next ed2k_packet.cc:186-192: 0x05/0x06 落 default 不消费任何值字节→后续 tag 流错位, 与发现所述一致(发现对 aria2 同样偏离 eMule 的描述是诚实的)。eMule 语义(BOOL 读 1B, BOOLARRAY 读 u16 len 后跳 len/8+1)与修复建议相符。P2/missing 成立。

## [P2 · flaw · adjusted] (framing-link) 服务器 UDP pump 循环对畸形数据报直接中止整个未决请求, 而非丢弃继续等

**我方**:pump_until 中 parse_udp_datagram 失败即 co_return unexpected(src/server/udp_connection.cpp:138-139), 混淆解码错误同样中止(:134); 不校验协议字节是否属于已知集合, 未知协议的包也会进入 opcode 匹配(:142)。

**aria2-next / eMule 标准**:aria2-next UDP 接收循环对头部不完整/协议字节不在 {0xE3,0xC5,0xD4,0xE4,0xE5} 的数据报 `continue` 跳过并继续监听(src/Ed2kKadCommand.cc:789-797); eMule 同为丢弃坏包。

**后果**:UDP 源地址可伪造: 一个伪造自服务器 IP:port 的 2 字节以下/坏压缩数据报, 就让正在等待的 GLOBGETSOURCES/GLOBSEARCH/SERVSTAT 请求立刻失败, 该轮取源/测活作废; 公网噪声也会随机打断 UDP 取源。

**证据** — 我方 `src/server/udp_connection.cpp:134,138-139` · 对方 `scratchpad/aria2-next/src/Ed2kKadCommand.cc:789-797`

**修**:parse/decode 失败与未知协议字节一律 continue, 只在预算耗尽时返回 timed_out。

**复核笔记**:核心属实: src/server/udp_connection.cpp:134(混淆解码失败 co_return unexpected)、:138-139(parse_udp_datagram 失败即中止)、:142 起不校验协议字节直接按 opcode 匹配; parse_udp_datagram(udp_framing.cpp:17-31) 仅在 <2 字节或 zlib inflate 失败时报错、不验协议集合。aria2-next Ed2kKadCommand.cc:788-797 对坏头/未知协议 continue, :807-808 inflate 失败也 continue, 属实。但影响有夸大: pump_until:125 有 `if(!from_plain && !from_obfuscated) continue` 的源端点过滤——任意公网噪声(非服务器 IP:port 来源)会被跳过, "公网噪声也会随机打断"不成立; 伪造攻击还需命中我方 ephemeral UDP 端口(session 侧为每台服务器独立临时 socket), off-path 难度显著提高。实际可触发场景收窄为: 服务器自身发出的截断/坏压缩数据报, 或能猜中四元组的攻击者。核心缺陷(应 continue 而非 abort)确与参考实现相悖, 降为 P3。

## [P2 · missing · confirmed] (hash-aich) known2 式 AICH hashset 持久化缺失:write/parse_known2_met 是死代码且格式与 aMule 不兼容,每次 OP_AICHREQUEST 都整文件重读重算 SHA1

**我方**:write_known2_met/parse_known2_met 定义于 known_file.cpp:113-145 但全 src 无调用方;其格式(magic 0x0E + [MD4 16B][root 20B][u16 part 叶数][20B×N])也不是 aMule known2.met 的 [root][u32 count][全部底层块 hash] 布局。上传侧应答 AICHREQUEST 时 read_range(0,size) 把整个文件读进内存再全树重算(upload_session.cpp:442-444)

**aria2-next / eMule 标准**:eMule 把完整底层 AICH hashset 存 known2.met,应答 recovery 请求仅查表;aria2-next 虽也从盘上按子树范围重读(Ed2kSharedFile.cc:44-55),但按范围流式、不整文件单缓冲

**后果**:对端每发一次 OP_AICHREQUEST,我方就做一次整文件读入内存 + 全文件 SHA1(4GB 文件≈数十秒 CPU+IO,且 4GB RAM 峰值);同一 part 被多个下载方请求时重复全量开销,恶意方可用连续 AICHREQUEST 打满磁盘与内存

**证据** — 我方 `src/share/known_file.cpp:113-145(无调用方); src/share/upload_session.cpp:442-444` · 对方 `aria2-next src/Ed2kSharedFile.cc:44-55,187-242`

**修**:入库时把底层块 hash 树持久化(known2 语义),AICHREQUEST 从缓存树取叶与路径,不再触盘重算

**复核笔记**:grep known2:write/parse_known2_met(known_file.cpp:113-145)仅被 tests/share_known_file_test.cpp 调用,preferences 里的 known2_met_path 无任何读写方接线——生产死代码属实;格式为 magic 0x0E+u32 条数+[MD4 16B][root 20B][u16 part叶数][20B×N],只存 part 级叶,确与 aMule known2.met([root][u32 count][全部底层块 hash])不兼容且信息量不足以服务块级 recovery。upload_session.cpp:442-444 每次 AICHREQUEST read_range(0,size) 整文件入内存再 recovery_for 全树重算,无缓存,属实。一处修正性说明:aria2-next(Ed2kSharedFile.cc:44-55)也是每请求按子树范围重读、单次最大缓冲可达约半个文件(顶层兄弟子树),说它'流式'偏宽,但它峰值内存仍小于我方的整文件单缓冲,且 eMule 查 known2 表不触盘重算——结论与 P2/missing 定级均站得住(仓库自家 GAP_AUDIT 也列了同条)。

## [P2 · missing · confirmed] (hash-aich) part 级 MD4 失败后无 ICH:直接 reset 整 part 重下,不用 AICH recovery 保留已验证的 180KB 块,也无从对端建立受信 root 的机制

**我方**:write_block/write_block_async 的 MD4 不符分支 reset_part 清空整个 part 的块位图重下(part_file.cpp:396-406, 503-516);MD4 失败路径不发 OP_AICHREQUEST。AICH 只在链接带 h= 时做逐块前置校验;链接无 h= 时(以及 negotiate 失败时)完全无 AICH,也没有 eMule 式“≥10 源一致采纳 root”的信任建立(全仓库无此逻辑)

**aria2-next / eMule 标准**:aria2 在 piece 校验失败时 applyAichRecovery:用已验证的 recovery set 对照每个 180KB 块,保留 hash 相符的块只重下坏块(Ed2kPeerTransfer.cc:133-168),且无 h= 时可从对端 AICHFILEHASHANS 采纳 root(Ed2kCommand.cc:1695-1697);eMule ICH 同理(标准做法:失败 part 请求 recovery packet,仅重下坏块)

**后果**:无 h= 链接(或对端不支持 AICH)时,一个 180KB 坏块导致整个 9.28MB part 重下;若坏源持续供块,每轮损失 9.28MB 而 eMule/aria2 只损失坏块本身——下载速度与流量在有损坏源场景明显劣化

**证据** — 我方 `src/download/part_file.cpp:396-406,503-516; src/download/download.cpp(MD4 失败路径无 AICHREQUEST 调用)` · 对方 `aria2-next src/Ed2kPeerTransfer.cc:133-168; src/Ed2kCommand.cc:1695-1697`

**修**:MD4 失败且已知受信 root 时先拉 recovery packet 按块比对,只重置 hash 不符的块;可选实现 eMule 的多源 root 信任

**复核笔记**:重读 part_file.cpp:396-406(sync)与 :503-516(async):MD4 不符即 reset_part 清整 part 位图,无任何 AICH 恢复调用;download.cpp:1830-1838 收到 block_corrupt 只做 alloc.reset_part+弃源,MD4 失败路径确无 OP_AICHREQUEST;negotiate_aich_phase(:1617)在 st.aich 为空时直接 false,grep 确认无从 AICHFILEHASHANS 采纳 root 的逻辑(request_aich_master_hash 仅用于与链接 h= 比对),亦无多源一致信任机制。aria2-next Ed2kPeerTransfer.cc:129-179 verifyPiece 失败后 applyAichRecovery 按块保留 hash 相符者;Ed2kCommand.cc:1695-1697 aichRootHash 为空时采纳对端应答。P2/missing 成立。

## [P2 · wrong · confirmed] (hash-aich) 上传侧 AICHREQUEST 服务失败(master 不符/part 越界等)以错误终止整个会话断开对端,而非回 16 字节失败 AICHANSWER

**我方**:AICHREQUEST 分支:requested_master != aich_root → tl::unexpected(hash_mismatch);read_range/recovery_for 失败同样返回错误(upload_session.cpp:441-445);run() 主循环对 handle() 的任何错误 co_return unexpected,会话结束连接关闭(upload_session.cpp:662-663)

**aria2-next / eMule 标准**:aria2 queueAichAnswer 在文件无 AICH/root 不符/造包失败时发送仅含 fileHash 的 OP_AICHANSWER 并保持连接(Ed2kSharedResponder.cc:230-241);eMule 同样以 16 字节失败包应答

**后果**:对端(如用自己信任链得到不同 master 的 eMule 下载方)发一个 master 不符的 AICHREQUEST,我们直接断链:该对端正在进行的排队/下载全部作废,我方作为源的可用性受损,对端可能将我们记为坏源

**证据** — 我方 `src/share/upload_session.cpp:441-445,662-663` · 对方 `aria2-next src/Ed2kSharedResponder.cc:223-243`

**修**:所有 AICH 服务失败路径改为发送 encode 仅 hash16 的 OP_AICHANSWER 并 co_return 成功

**复核笔记**:重读 upload_session.cpp:433-451:AICHREQUEST 分支 requested_master != aich_root → tl::unexpected(hash_mismatch)(:441),read_range/recovery_for 失败同样返回错误(:443,:445);run() 主循环 :662-663 对 handle() 错误 co_return unexpected,会话/连接终结。aria2-next Ed2kSharedResponder.cc:223-243:找不到文件/root 不符/造包失败三条路径都 queuePacket(OP_AICHANSWER, fileHash)(仅 16B)并保持连接。唯一非致命分支是 file 不存在时 send_not_found,不影响结论。P2/wrong 成立。

## [P2 · wrong · adjusted] (kad) Kad UDP 密钥是写死的编译期常量 0x4b414432,既不随机也不持久化

**我方**:KadNetworkOptions::kad_udp_key 默认值就是 0x4b414432(network.hpp:32),构造函数对传入 0 也回落到同一常量(network.cpp:229);Session 建 Kad 时完全不设置该字段(session.cpp:457-463),也没有任何持久化路径。所有 verify key 因此是 f(0x4b414432, ip),对全世界公开可算。

**aria2-next / eMule 标准**:aMule 用 GetRandomUint32() 生成 CryptoKadUDPKey 并存进配置文件;aria2-next 用 createEd2kKadUdpVerifyKey() 随机生成,并在 routing state v6 里持久化 udpVerifyKey 字段。

**后果**:senderVerifyKey 的唯一作用就是让对端确认"更新我方联系人条目的这个包确实来自我方"(aMule RoutingZone 显式做此校验)。密钥公开可算意味着任何第三方都能构造出带正确 senderVerifyKey 的伪造包,通过该校验,把受害者路由表里我们那条记录劫持到任意 IP:port;同时我们收到的 receiverVerifyKey 校验也形同虚设。

**证据** — 我方 `src/kad/network.cpp:219-232;include/ed2k/kad/network.hpp:32;src/session/session.cpp:457-463` · 对方 `aria2-next/src/Ed2kAttribute.cc:112-118;aria2-next/src/ed2k_kad.cc:769-770,822-825;_refs/amule/src/Preferences.cpp:1280`

**修**:首次启动随机生成非 0 uint32,与 nodes.dat 一起持久化到 data_dir,Session 构造时注入 opts.kad_udp_key。

**复核笔记**:事实层属实:network.hpp:32 默认 kad_udp_key = 0x4b414432,network.cpp:229 对传入 0 回落同一常量,session.cpp:456-463 建 Kad 时不设该字段、无任何持久化路径;aria2-next 侧 createEd2kKadUdpVerifyKey 随机且 ==0 时取 1(Ed2kAttribute.cc:112-118),并在 routing state v6 持久化 udpVerifyKey(ed2k_kad.cc:769/822-825)。但 impact 的机制说反了:senderVerifyKey 不是"证明这个包来自我方"的凭证,它是我方发给对端、供对端**日后回包时回填**的令牌;真正做来源 IP 校验的是收包侧对 receiverVerifyKey 的比对(我方 udp_crypto.cpp:211)。所以"第三方据此劫持受害者路由表里我方那条记录"并不成立(那需要受害者自己的密钥)。真实后果是:我方的 receiverVerifyKey 校验对全世界可伪造——而该校验当前只用于 trace(见上一条),没有任何判定依赖它,故今日不可利用,属潜伏缺陷。severity 由 P1 降为 P2。

## [P2 · missing · adjusted] (kad) KADEMLIA2_SEARCH_RES 条目里的 TAG_ENCRYPTION(0xF3) 不解析,Kad 源的混淆要求整体丢失

**我方**:kad::tag 命名空间只定义了 filename/file_size/file_type/description/sources/file_rating/source_udp_port/source_port/source_ip/source_type,没有 0xF3(ENCRYPTION)、0xF8(BUDDYHASH)、0xFA(SERVERPORT)、0xFB(SERVERIP);endpoint_from_kad_source 只从条目里取 ip 与 tcp_port 构造 SourceEndpoint,而 SourceEndpoint 本身也没有 crypt 字段。

**aria2-next / eMule 标准**:aMule ProcessResultFile 把 TAG_ENCRYPTION 读进 byCryptOptions 并随源一起交给下载队列;aria2-next 在 extractKadSourceEndpoint 里把 tag.id==0xf3 存进 source.endpoint.cryptOptions,拨号时据此决定是否走混淆。

**后果**:Kad 返回的源若设置了 SOURCE_CRYPT_REQUEST(要求混淆连接),我们会用明文 TCP 去拨号,对端在握手前就断开——该源在"已找到"之后仍然 100% 连不上,表现为"Kad 找到很多源但都握手失败"。

**证据** — 我方 `include/ed2k/kad/messages.hpp:22-33;src/download/download.cpp:110-115` · 对方 `aria2-next/src/ed2k_kad_search.cc:203-249;_refs/amule/src/kademlia/kademlia/Search.cpp:910-912`

**修**:tag 命名空间补齐 0xF3/0xF8/0xFA/0xFB,KadSearchEntry 增加 crypt_options 访问器,SourceEndpoint 携带该值到拨号层。

**复核笔记**:事实属实:messages.hpp:22-33 的 tag 命名空间确实只有 filename/file_size/file_type/description/sources/file_rating/source_udp_port/source_port/source_ip/source_type,无 0xF3/0xF8/0xFA/0xFB;server::SourceEndpoint(server/messages.hpp:35-36)只有 id+port,无 crypt 字段;endpoint_from_kad_source(download.cpp:110-115)只取 ip+tcp_port。aria2-next 侧核实无误(ed2k_kad_search.cc 里 tag.id==0xf3 → source.endpoint.cryptOptions)。需修正归因与严重度:我方拨号层本就支持混淆(peer::ObfuscationPolicy{disabled,preferred,required},PeerIdentity 也带 user_hash,peer_identity_from_kad_source 已填),但**全局默认是 disabled**(download.hpp:231/332、download.cpp:117/384/475),即对任何要求混淆的对端我们都连不上,与源来自 Kad 还是服务器无关。因此"Kad 找到很多源但都握手失败"的近因是全局策略默认关闭,补 0xF3 只是把逐源判据接上去的必要条件之一;且只有设了 CRYPT_REQUIRED 位的源才 100% 失败(仅 supports 的仍可明文)。P1 降为 P2。

## [P2 · wrong · adjusted] (kad) bootstrap 把整份 nodes.dat 一次性广播出去,且 seeds 未做任何有效性过滤

**我方**:bootstrap() 在一个 for 循环里对**每一个** seed 都先无条件 routing_.add_or_update、再发一个 KADEMLIA2_BOOTSTRAP_REQ,无节流、无数量上限、无间隔;Session 把 parse_nodes_dat 的完整结果当 seeds 传进来。parse_nodes_dat 的 read_contact 不校验 version<=1(Kad1)、ip==0.0.0.0、udp_port==0、udp_port==53。

**aria2-next / eMule 标准**:aMule 每轮 Process 只从 s_bootstrapList 弹出**一个**联系人发 bootstrap(间隔 15 秒,路由表为空时 2 秒),且 ReadFile 逐条校验 contactVersion>1 / IsGoodIPPort / 非 ipfilter / 非(port==53 && version<=5);aria2-next 有 validNodesDatContact 做同样四项校验,并用 needBootstrap() 做 30 秒节流、只向 router 节点发。

**后果**:每次启动都对 nodes.dat 里数百个地址(其中包含 Kad1 死节点和 port 53 的 DNS 地址)瞬间打出一整批 UDP,既像端口扫描容易被上游/对端拉黑,又因为在收到任何应答前就把这些死地址塞满了路由表(bucket 又永不淘汰,见第 2 条),导致此后所有查找都在死节点上空转。

**证据** — 我方 `src/kad/network.cpp:408-422;src/kad/nodes_dat.cpp:16-31;src/session/session.cpp:1287-1289` · 对方 `aria2-next/src/ed2k_kad.cc:190-198;aria2-next/src/Ed2kKadState.cc:261-271;_refs/amule/src/kademlia/kademlia/Kademlia.cpp:284-291`

**修**:parse_nodes_dat 里落地 validNodesDatContact 四项过滤;bootstrap 改为逐个联系人试探(收到应答即停),或至少限制并发批大小与间隔。

**复核笔记**:事实属实:bootstrap(network.cpp:408-422)对每个 seed 先无条件 routing_.add_or_update 再发 BOOTSTRAP_REQ,无节流无上限,之后才用 1500ms 单读者循环收包;parse_nodes_dat 的 read_contact(nodes_dat.cpp:16-31)确实零校验;Session 把 parse_nodes_dat 全量结果当 seeds(session.cpp:1287-1289)。theirs 核实无误:aria2-next validNodesDatContact(ed2k_kad.cc:190-198)正是 id 长度/host 非空非 0.0.0.0/udpPort!=0/version>1/(port!=53||version>5) 四项,needBootstrap(Ed2kKadState.cc:261-271)做 30 秒节流。下调理由:(a)"把死地址塞满路由表导致查找空转"这一半实际是第 2 条(无淘汰无验证)的后果,eMule 同样在启动时把 nodes.dat 全量灌进路由区,差别只在它会老化;(b)"像端口扫描被上游/对端拉黑"是推测,无证据;真正独有的divergence 是缺四项过滤 + 无节流的一次性突发(且每个 BOOTSTRAP_REQ 会换回一个约 500 字节的 20 联系人应答,而我们单读者只来得及读几个)。P1 降 P2。

## [P2 · wrong · confirmed] (kad) 应答 SEARCH_RES 时不按 50 条分包,单包最多塞 300 条;Kad 包也从不 zlib 打包

**我方**:三个 search_*_req 分支都是一次性 encode_kad2_search_res(全部 entries),上限 k_index_response_limit=300;发送路径只有 net::encode_udp_packet,从不生成 0xE5(KADEMLIA_PACKED)包——我们只在接收侧解 0xE5。

**aria2-next / eMule 标准**:aMule 的 SendValidSourceResult/SendValidKeywordResult 每累计 50 条就发一个 KADEMLIA2_SEARCH_RES 并重置 payload;SendPacket 里凡是 >200 字节的 Kad 包一律 PackPacket() 压成 0xE5。aria2-next 直接把上限压到 50 条一包。

**后果**:一旦某个 hash 在我们索引里超过约 20-30 个源,应答包就超过常见路径 MTU,被 IP 分片;大量 NAT/家用路由器丢弃分片 UDP,于是查询方什么也收不到——我们对外提供的索引服务在"有内容"之后反而失效。

**证据** — 我方 `src/kad/network.cpp:20,1069-1107;src/kad/network.cpp:238-299` · 对方 `aria2-next/src/Ed2kKadCommand.cc:1152-1171;_refs/amule/src/kademlia/kademlia/Indexed.cpp:815-857;_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1606-1612`

**修**:按 50 条切包多次发送;>200 字节的 Kad 包用 zlib 压成 0xE5。

**复核笔记**:属实。三个 search_*_req 分支(network.cpp:1069-1107)各自一次性 encode_kad2_search_res(全部 entries),上限 k_index_response_limit=300(network.cpp:20);encode_kad2_search_res(messages.cpp:504-516)也不切包。发送侧 network.cpp:238-299 只有 net::encode_udp_packet,而 encode_udp_packet(src/net/udp_framing.cpp:10-16)只拼 protocol+opcode+payload,永不压缩;0xE5 仅出现在 parse_udp_datagram 的解包分支(udp_framing.cpp:22-28)。aria2-next 侧核实无误:KAD_SEARCH_SOURCES_REQ 应答 kadSourceIndex.find(target, startPosition, 50) 硬上限 50(Ed2kKadCommand.cc:1152-1171)。附注:同样超 200 字节不压缩的还有 bootstrap_res(20 联系人≈519 字节,network.cpp:996-1000)。P2 成立。

## [P2 · wrong · confirmed] (kad) 索引侧无任何容量上限,publish 不做距离与自身防火墙检查,load 恒回 0

**我方**:KadIndexed::add 只按 answer_id 去重后 push_back,没有"每 key 条目数"或"全局条目数"上限,回收只靠 24 小时 TTL;kad2_publish_source_req 分支不检查 xor 距离是否在 SEARCHTOLERANCE 内、不检查自身是否 UDP 防火墙、也不要求条目必须带 TAG_SOURCETYPE,并且始终回 encode_kad2_publish_res(target, 0)。

**aria2-next / eMule 标准**:aMule Process2PublishSourceRequest 开头即 `if (CUDPFirewallTester::IsFirewalledUDP(true)) return;`,再 `if (distance.Get32BitChunk(0) > SEARCHTOLERANCE && !IsLanIP(ip)) return;`,条目里没有 TAG_SOURCETYPE 则整条丢弃;容量上限 KADEMLIAMAXINDEX=50000 / MAXENTRIES=60000 / MAXSOURCEPERFILE=1000 / MAXNOTESPERFILE=150,并把占用率折算成 load 回传。

**后果**:任何远端只要持续 publish 就能让我们的进程内存无界增长(24 小时才回收一轮),这是纯远程可触发的 DoS;同时恒回 load=0 等于告诉所有发布者"我这里完全空闲",会主动吸引更多发布流量到一个毫无上限的节点。

**证据** — 我方 `src/kad/indexed.cpp:84-95;src/kad/network.cpp:1130-1150` · 对方 `_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1113-1132,1208-1219;_refs/amule/src/include/protocol/kad/Constants.h:44-47`

**修**:加每 key / 全局条目上限并按占用率回填 load;publish 前做 SEARCHTOLERANCE 距离检查;缺 TAG_SOURCETYPE 的条目直接丢弃。

**复核笔记**:属实。KadIndexed::add(indexed.cpp:84-95)只按 answer_id 去重后 push_back,无每 key/全局上限,回收只有 clean() 的 TTL(默认 24h);kad2_publish_source_req 分支(network.cpp:1130-1150)确实不查 xor 距离、不查自身 UDP 防火墙、缺 TAG_SOURCETYPE 的条目也照存(source_type(source)!=0 只决定是否补 IP/端口标签,add_source 在 1144 无条件执行),应答恒为 encode_kad2_publish_res(file_id, 0)。keyword/notes 两条 publish 分支同样无上限。远程可触发的无界内存增长成立。aMule 侧常量(KADEMLIAMAXINDEX/MAXSOURCEPERFILE 等)因本仓无 _refs/amule 未能独立核实,但不影响我方缺陷判定。P2/wrong 成立。

## [P2 · wrong · confirmed] (kad) 索引 publish 时采信发布者自报的 TAG_SOURCEIP,使我方成为源注入反射器

**我方**:kad2_publish_source_req 分支只在条目**缺**TAG_SOURCEIP 时才补上发送方真实 IP(`if (!has_tag(source, tag::source_ip))`),发布者自带的 0xFE 标签被原样保留并在后续 SEARCH_RES 里原样转发。

**aria2-next / eMule 标准**:aMule 一律用 `entry->m_uIP = ip`(UDP 数据报的真实源 IP)生成 TAG_SOURCEIP,发布者无法指定自己的地址——这是 eMule 索引层防源伪造的核心设计。(aria2-next 在这里同样直接 store 发布者内容,是它的同类缺陷。)

**后果**:攻击者向我们批量 publish 指向受害者 IP:port 的条目,此后每个向我们查该 hash 的下载者都会拿到一整批指向受害者的"源"并去拨号——我方节点被当成 DDoS 反射器,同时给整个网络注入垃圾源。

**证据** — 我方 `src/kad/network.cpp:1130-1144` · 对方 `_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1140,1151-1155`

**修**:无条件用 endpoint_ip(sender) 覆盖(而非补充)TAG_SOURCEIP,并同样覆盖 TAG_SOURCEUPORT 为真实源端口。

**复核笔记**:属实且引用精确。network.cpp:1136-1143:`if (source_type(source) != 0) { if (!has_tag(source, tag::source_ip)) push_back(int_tag(source_ip, endpoint_ip(sender)…)); if (!has_tag(source, tag::source_udp_port)) … }` —— 是"缺则补"而非"无条件覆盖",发布者自带的 0xFE/0xFC 原样保留,并在 search_sources 应答里原样转发(indexed.cpp:32-43 不做任何 IP 校验)。攻击者可批量注入指向受害者的条目,查询方拿到即拨号。finding 自己也如实承认 aria2-next 在此处同样直接 store(已核对 Ed2kKadCommand.cc 的 KAD_PUBLISH_SOURCE_REQ 分支:parse 后直接 kadSourceIndex.store),没有拿参照实现的优点粉饰。P2 成立。

## [P2 · wrong · adjusted] (kad) 无条件接受 buddy 角色,但 KADEMLIA_CALLBACK_REQ 是彻底的黑洞

**我方**:kademlia_find_buddy_req 分支只判断 buddy_state_ != active,就把请求方记为 buddy_、把自己置成 active、并回 FINDBUDDY_RES 通告我方 user_hash 与 tcp_port;而 kademlia_callback_req 分支仅仅把事件写进 last_callback_,`last_callback()` / `buddy()` / `buddy_state()` 在 src/kad 之外没有任何读者(全仓 grep 为空)。

**aria2-next / eMule 标准**:aMule ProcessFindBuddyRequest 在自身 firewalled / UDP firewalled / 未通过 verified 检查时**一律不应答**(防火墙后的节点当不了别人的 buddy);ProcessCallbackRequest 会真的把 OP_CALLBACK 通过已建立的 TCP 连接转发给 buddy。

**后果**:我们向任意防火墙节点宣称"我给你当 buddy"(即便自己也在 NAT 后、UDP 状态还是 unknown),该节点随后把我们写进它发布的 Kad 源条目(TAG_SERVERIP/SERVERPORT/BUDDYHASH);此后所有想连它的下载者都把 KADEMLIA_CALLBACK_REQ 发给我们,而我们只记录不转发——那个 LowID 节点从此对整个网络不可达,我们主动废掉了一个真实源。

**证据** — 我方 `src/kad/network.cpp:1230-1281` · 对方 `_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1448-1459,1512-1540`

**修**:在实现 buddy 中转之前,find_buddy_req 一律不应答(直接 return);或至少要求 udp_firewall_state_==open 且 TCP 可达才接受。

**复核笔记**:代码事实属实:find_buddy_req(network.cpp:1230-1261)只判 buddy_state_ != active 就置 active、记 buddy_、回 FINDBUDDY_RES 通告 user_hash_+tcp_port;callback_req(1270-1281)只写 last_callback_,无转发。两处需修正:(1)"全仓 grep 为空"不实——tests/kad_network_test.cpp:834-844/863-864/879-899 读取 buddy()/buddy_state()/last_callback(),而且把"防火墙节点与 open 节点都被接受为 buddy"固化成了断言,改成"一律不应答"会红测;生产代码零消费者才是准确表述。(2) impact 过头:eMule 侧要拿到 FINDBUDDY_RES 后再与 buddy 建立并维持 TCP 连接才会把它写进发布的源条目,与我们握不上手它会另找 buddy,谈不上"从此对整个网络不可达"。真正稳固的残留危害是:deactivate_buddy 只在 request_buddy 的失败路径被调(network.cpp:934-950),入站路径无超时无复位,一封 FINDBUDDY_REQ 就能让我方 buddy_state_ 永久 latch 在 active。P2 保留。

## [P2 · missing · adjusted] (kad) KADEMLIA_FIREWALLED(2)_REQ 只回 IP,从不做请求方要求的 TCP 回连

**我方**:两个 firewalled 请求分支都是解析成功后立刻 encode_kademlia_firewalled_res(endpoint_ip(sender)) 回包,没有任何向请求方 tcp_port 发起 TCP 连接的动作;check_tcp_firewall 也只把 FIREWALLED_RES 里的 IP 存进 observed_external_ip_,且 Session 从不调用它。

**aria2-next / eMule 标准**:aMule ProcessFirewalledRequest / ProcessFirewalled2Request 先 `theApp->clientlist->RequestTCP(&contact, connectOptions)` 真正发起回连,只有回连被受理才发 FIREWALLED_RES;请求方的"是否被防火墙"结论来自是否真收到这个入站 TCP 连接。

**后果**:每个把防火墙检查请求发给我们的节点都白白消耗掉一个检查名额(eMule 一轮只问有限几个节点),既拿不到回连也就无法判定自己 HighID/LowID,可能因此长期误判为 firewalled;我们纯消费该协议而不提供服务。

**证据** — 我方 `src/kad/network.cpp:1174-1197,891-914` · 对方 `_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:1365-1409;aria2-next/src/Ed2kKadCommand.cc:1173-1187`

**修**:收到 firewalled(2)_req 后先尝试 TCP connect 到 sender_ip:request->tcp_port,成功再回 FIREWALLED_RES;失败则按 aMule 语义不回包。

**复核笔记**:我方事实属实:network.cpp:1174-1197 两个分支解析成功即 encode_kademlia_firewalled_res(endpoint_ip(sender)) 回包,无任何 TCP connect;check_tcp_firewall(network.cpp:892-914)只把 RES 里的 IP 存进 observed_external_ip_,grep 证实 Session 从不调用它(仅 tests/kad_network_test.cpp:809)。但 evidence_theirs 里的 aria2-next 引用是错的:aria2-next 的 KAD_FIREWALLED_REQ 处理(Ed2kKadCommand.cc:1172-1186)同样只是 createKadFirewalledResponsePayload(endpoint.host) 后直接回 KAD_FIREWALLED_RES,**与我方行为完全一致、也不做 TCP 回连**,不能拿它当"theirs 做对了"的证据。参照只剩 aMule(本仓无 _refs/amule,未能核实)。结论与 P2 保留,但请把 aria2-next 从该条的正面参照里剔除。

## [P2 · wrong · adjusted] (kad) 写出的 nodes.dat 是私有格式(自造 magic),eMule/aMule 无法读取

**我方**:write_nodes_dat 首先写 nodes_dat_magic=0x3244414b("KAD2"),再写 count 与 25 字节记录;没有 udpKey/verified 元数据,也不做 <25 条不写、>CONTACT_FILE_LIMIT 截断等约束。读取侧倒是能吃标准 v1-3。

**aria2-next / eMule 标准**:eMule/aMule 的 nodes.dat 首个 u32 恒为 0(用来让老客户端拒读),随后是 u32 version(=2)、u32 count、每条 25 字节 + CKadUDPKey + verified 字节;ReadFile 见到首个 u32 非 0 一律判为 version 0 并拒绝整个文件。

**后果**:我们生成的 nodes.dat 拿给任何 eMule/aMule 都读不出一个联系人(被判"版本过老"),用户在客户端之间迁移/共享引导数据的通路单向断开;同时我们自己写出的文件丢失了 udpKey 与 verified 信息,重启后所有联系人退回未验证、密钥全丢。

**证据** — 我方 `src/kad/nodes_dat.cpp:68-81;include/ed2k/kad/nodes_dat.hpp:15` · 对方 `_refs/amule/src/kademlia/routing/RoutingZone.cpp:149-173,311-330;aria2-next/src/ed2k_kad.cc:876-944`

**修**:按 v2 格式写:u32 0 / u32 2 / u32 count / 每条 25 字节 + u32 udpKey + u32 keyIP + u8 verified;parse_nodes_dat 相应读回这两项。

**复核笔记**:我方事实属实:nodes_dat_magic=0x3244414b("KAD2",nodes_dat.hpp:15),write_nodes_dat(nodes_dat.cpp:68-81)首写该 magic 再写 count + 25 字节记录,无 udpKey/verified、无数量约束;读取侧确实能吃 v0/v1-3(nodes_dat.cpp:83-126)。落地路径真实存在:Session::persist_nodes_dat(session.cpp:514-516)在 shutdown 时把它写到 data_dir/nodes.dat——即会**覆盖用户放在那儿的标准 nodes.dat**,这点比原文写得还严重。需修正的两处:(1) evidence_theirs 的 aria2-next 引用 ed2k_kad.cc:876-944 是 parseNodesDat(读),aria2-next 全仓没有 nodes.dat 写出路径(只有 --ed2k-node-list 读),不能当写格式参照;(2)"重启后所有联系人退回未验证、密钥全丢"目前是空话——我方本就没有 verified/udpKey 概念(见第 2、5 条),该损失要等那两条修好才成立;我方自身读写是自洽的,无自伤。P2 保留(理由改为单向互通断裂 + 覆盖用户标准文件)。

## [P2 · wrong · confirmed] (kad) KADEMLIA2_SEARCH_KEY_REQ 的受限搜索(0x8000)被判为错误而静默不应答;start_position 解析后被忽略

**我方**:decode_kad2_search_key_req 见到 start&0x8000 或有尾随字节就返回 unsupported_version,serve_once 因此直接返回错误、一个包都不回;三个 search 分支都把 request->start_position 解析出来后丢弃,查询恒从第 0 条开始。

**aria2-next / eMule 标准**:aMule Process2SearchKeyRequest 把 0x8000 解释为 restrictive 标志,后跟一棵搜索表达式树,解析后照常应答;而 CSearch::StorePacket 在关键字含多个词时**必定**带上 0x8000。aria2-next 把 request.startPosition 透传给 kadSourceIndex.find 做分页。

**后果**:(1) 任何用多词关键字搜索的 eMule/aMule 客户端向我们发的 KADEMLIA2_SEARCH_KEY_REQ 都得不到任何应答,我们对外的关键字索引对主流客户端完全不可用;(2) 对端用 start_position 翻页取更多源时,每一页拿到的都是同一批前 N 条,分页取源在我们这里失效。

**证据** — 我方 `src/kad/messages.cpp:427-438;src/kad/network.cpp:1069-1107` · 对方 `aria2-next/src/Ed2kKadCommand.cc:1152-1158;_refs/amule/src/kademlia/net/KademliaUDPListener.cpp:934-955;_refs/amule/src/kademlia/kademlia/Search.cpp:507-516`

**修**:0x8000 时跳过表达式树(或解析后本地过滤)但仍然应答;把 start_position 透传给 KadIndexed::search_*。

**复核笔记**:属实。decode_kad2_search_key_req(messages.cpp:416-439)在 431 行 `if ((start & 0x8000u) != 0 || reader.remaining() != 0) return unsupported_version`——0x8000 与任何尾随表达式树字节都会整包判错,serve_once 随即 co_return 错误,一个字节都不回。start_position 三处 search 分支(network.cpp:1069-1107)确实解析后完全未使用,indexed_.search_* 也没有分页形参(indexed.hpp/indexed.cpp:23-62)。aria2-next 的 startPosition 透传核实无误(Ed2kKadCommand.cc:1152-1158,kadSourceIndex.find(targetId, startPosition, 50))。唯一无法本地核实的是"eMule 多词关键字必带 0x8000"(需 _refs/amule/Search.cpp:507-516),但它只影响 impact(1) 的触发面,不影响"收到 0x8000 就一包不回"这个我方事实。P2 成立。

## [P2 · missing · confirmed] (kad) 引擎运行期从不 publish 源/关键字,Kad 侧是纯只读参与者

**我方**:publish_source / publish_keyword / publish_notes 只有 CLI 的一次性 publish 子命令会调用;Session 的常驻 kad_run 协程只做一次 bootstrap 然后死循环 serve_once,没有任何周期性发布逻辑。

**aria2-next / eMule 标准**:aria2-next 的 Ed2kKadCommand::queueSourcePublish 每 1800 秒把本机所有分享文件按 kadFileId 找最近 8 个节点发 KAD_PUBLISH_SOURCE_REQ,并同步写进本地 kadSourceIndex。

**后果**:我方分享的文件在 Kad 网络中永远查不到,别的下载者只能通过服务器发现我们;同时我们自己下载中的文件也不向 Kad 宣告,失去了"同在下载同一文件的对端通过 Kad 找到我们"这条常规增源路径(eD2k 网络里这条路的贡献通常与服务器相当)。

**证据** — 我方 `src/session/session.cpp:1171-1188;apps/cli/main.cpp:1067,1076` · 对方 `aria2-next/src/Ed2kKadCommand.cc:496-548,1236-1247`

**修**:在 kad_run 里加一个 30 分钟周期任务,对 db 里的分享文件与在下载文件各做一次 closest_to + publish_source。

**复核笔记**:属实。publish_source/publish_keyword/publish_notes(network.cpp:514/552/590)的调用者 grep 只有 apps/cli/main.cpp:1067(publish_source)与 1076(publish_keyword)——CLI 的一次性 publish 子命令;publish_notes 生产侧零调用。Session::kad_run(session.cpp:1173-1188)确实只做一次 bootstrap 然后 for(;;) serve_once,无任何周期任务。theirs 核实无误:aria2-next queueSourcePublish(Ed2kKadCommand.cc:496-548)按 SOURCE_PUBLISH_INTERVAL=1800(常量在 Ed2kKadCommand.cc:68)对每个分享文件 findClosest(kadFileId,8,true) 发 KAD_PUBLISH_SOURCE_REQ 并同步 store 进本地索引,execute() 每轮调用它(1246)。P2 成立。

## [P2 · flaw · confirmed] (policy-sources) FILEREQANSNOFIL 判 terminal 永久除名, 缺 aMule 45min 到期复活语义

**我方**:pump_until/pump_until_upload_result 把 FILEREQANSNOFIL 映射为 errc::file_not_found (c2c_connection.cpp:375, 400); peer_worker 对非 transient 且非 no_needed_parts 的错误不入 retry_pool、注销保活后退出 (download.cpp:2548-2577), 源永远留在 known_sources 里被去重挡住, 整场下载不再重试也不接受补源路径带回

**aria2-next / eMule 标准**:aria2-next 对 OP_FILEREQANSNOFIL 走 markEd2kPeerDead(retryWait*failCount 到期后 expireEd2kDeadSources 清 noFile 复活, Ed2kCommand.cc:1908-1917, Ed2kAttribute.cc:1042-1064); aMule 把 NOFIL 源放进 CDeadSourceList(per-file 45min), 到期后可被新一轮 GETSOURCES 重新加回

**后果**:跑数天的稀有文件下载里, 一个此刻恰巧没在共享该文件的对端(稍后开始下同一文件是常态)被永久排除; 稀有文件源池本就小, 每个 NOFIL 都是不可逆减员, 与我方引擎自己注释里对 aMule IsDeadSource 语义的理解(有 45min 期限)不符

**证据** — 我方 `src/peer/c2c_connection.cpp:375,400; src/download/download.cpp:2548-2577` · 对方 `src/Ed2kCommand.cc:1908-1917; src/Ed2kAttribute.cc:1042-1064`

**修**:file_not_found 改入 retry_pool, 冷却取 dead_source_cooldown(45min)档

**复核笔记**:重读 c2c_connection.cpp:375/400: 两个 pump 都把 FILEREQANSNOFIL 映射 errc::file_not_found; download.cpp:102-107 is_transient 不含它, 2548-2577 注释明写 terminal(file_not_found/...) 不入 retry_pool、注销保活后 finish; known_sources 无删除路径故去重永久拦截。引擎自己的 F2 注释(2535-2541)引用 aMule CDeadSourceList 45min 语义却只给了 connect_failed 档, 与 NOFIL 处理不一致——『与自身注释理解不符』的说法成立。aria2-next Ed2kCommand.cc:1908-1917 NOFIL→markEd2kPeerDead(noFile, retryWait*min(failCount,6)), Ed2kAttribute.cc:1042-1064 expireEd2kDeadSources 到期清 noFile 复活, 引用属实。P2/flaw 成立。

## [P2 · missing · confirmed] (policy-sources) 只识别 eMule OP_QUEUERANKING(0x60), 不识别 eDonkey OP_QUEUERANK(0x5C), 老客户端的排队通知被当静默超时

**我方**:pump_until_upload_result 只匹配 op::QUEUERANKING=0x60 (c2c_connection.cpp:389-399, c2c_opcodes.hpp:18), 0x5C 在循环里被 continue 跳过直至超时; 全仓库 src 无 0x5C/QUEUERANK(4 字节 u32 rank)任何处理

**aria2-next / eMule 标准**:aria2-next 对 OP_QUEUERANK(0x5c) 与 OP_QUEUERANKING 同一分支处理 (ed2k_constants.h:80-81, Ed2kCommand.cc:1923-1936), parseQueueRankPayload 兼容 2 字节与 4 字节两种载荷 (ed2k_peer.cc:255-270); aMule ClientTCPSocket 同样双路处理

**后果**:对只发经典 0x5C 的客户端(eDonkey Hybrid/老 MLDonkey 等), STARTUPLOADREQ 后我方等满 30s 判 timed_out → 按 transient 600s 退避反复重拨, 既不进入排队等待也不登记 UDP 保活, 该源事实上永远用不上, 还平添无效重拨

**证据** — 我方 `src/peer/c2c_connection.cpp:389-399; include/ed2k/peer/c2c_opcodes.hpp:18` · 对方 `src/ed2k_constants.h:80-81; src/Ed2kCommand.cc:1923-1936; src/ed2k_peer.cc:255-270`

**修**:pump_until_upload_result/wait_upload_outcome 增加 0x5C(eDonkey, u32 rank)分支, decode 兼容 4 字节

**复核笔记**:重读 c2c_opcodes.hpp: 仅 QUEUERANKING=0x60, 无 0x5C 定义; grep 全 src 无 0x5C/QUEUERANK(非 RANKING)处理; pump_until_upload_result(c2c_connection.cpp:380-403) 未匹配 opcode 一律 continue 至超时→timed_out→is_transient→asked_for_file 600s 退避(2587-2591), 且 note_queued_source 只在 UploadQueued 结果时登记(2082), 故确不进排队保活。aria2-next ed2k_constants.h:80-81 双 opcode, Ed2kCommand.cc:1923-1936 同分支处理, ed2k_peer.cc:255-270 parseQueueRankPayload 兼容 2/4 字节, 引用属实。P2/missing 成立。

## [P2 · missing · confirmed] (policy-sources) 源交换只发 SX2, SX1(v>1) 老客户端一律不问, 白丢一条补源腿

**我方**:peer_supports_source_exchange 刻意收窄为只认 supports_source_exchange2 (download.cpp:179-181), exchange_sources_phase 只会发 request_sources2 (download.cpp:2368); 注释自认『本引擎只实现了 SX2 一侧』

**aria2-next / eMule 标准**:aria2-next createRequestSourcesPayload: 支持 SX2 发 OP_REQUESTSOURCES2, 否则 sourceExchange1Version>1 发 OP_REQUESTSOURCES (ed2k_peer.cc:282-295, 由 Ed2kCommand.cc:883-896 触发); aMule IsSourceRequestAllowed 同为 (SX2 || SX1版本>1) 双路

**后果**:只支持 SX1 v2/v3 的老客户端(eMule <0.49a 系、部分兼容客户端)连上后我方不发任何源交换请求, 它们掌握的源全部拿不到; 稀有文件场景下源数低于成熟客户端(实测 5 vs 42)的成因之一

**证据** — 我方 `src/download/download.cpp:179-181, 2367-2368` · 对方 `src/ed2k_peer.cc:282-295; src/Ed2kCommand.cc:883-896`

**修**:对 sourceExchange1Version>1 且无 SX2 的对端发 OP_REQUESTSOURCES(0x81, 裸 hash), 应答走既有 SX1 解析

**复核笔记**:重读 download.cpp:164-181: peer_supports_source_exchange 只认 supports_source_exchange2, 长注释自认『本引擎只实现了 SX2 一侧』且解释了为何刻意收窄(避免向 SX1-only 对端发它不认识的 SX2 请求)——即缺口是已知的实现缺失而非误判; exchange_sources_phase:2368 只调 request_sources2。aria2-next ed2k_peer.cc:282-295 createRequestSourcesPayload 双路(SX2 优先, 否则 sourceExchange1Version>1 发 OP_REQUESTSOURCES 裸 hash), Ed2kCommand.cc:883-896 触发, 引用属实。『实测 5 vs 42』出自引擎自身注释(2347-2348)。P2/missing 成立。

## [P2 · missing · confirmed] (server-tcp) decode_search_result 不解析 FT_FILESIZE_HI(0x3A), >4GiB 结果文件大小按模 4GiB 截断

**我方**:只从 FT_FILESIZE(0x02) 取 size(messages.cpp:137-138), 无 0x3A 高 32 位合成逻辑。

**aria2-next / eMule 标准**:aria2-next applySearchTag 分别取 0x02 为 sizeLow、0x3a 为 sizeHigh, size = low | high<<32(ed2k_search.cc:110-115, 131-139); eMule 同。

**后果**:老式 tag 服务器(尤其我方 flags=0 时服务器必走老 tag 路径)对 5GiB 文件返回 FILESIZE=1GiB + FILESIZE_HI=1: 搜索结果显示 1GiB, 用户从该结果建任务后按错误 size 分 part/下载, 校验与完成判定全错, 文件必坏。

**证据** — 我方 `src/server/messages.cpp:134-143` · 对方 `ed2k_search.cc:110-115`

**修**:增加 0x3A tag 提取, item.size = low | (hi<<32)。

**复核笔记**:messages.cpp:134-143 tag 循环只认 FT_FILESIZE(0x02)/FT_SOURCES/FT_COMPLETE_SOURCES, 无 0x3A 合成(若服务器发老式 u32 低位 tag, item.size 即为截断值; 仅新式 UINT64 tag 才能幸免, 而 flags=0 时服务器正走老 tag 路径, 与 finding 2 联动属实)。aria2 侧属实: ed2k_search.cc:110-115 取 sizeLow/sizeHigh, 131-139 finishSearchResultEntry size=low|(high<<32)。P2/missing 成立。

## [P2 · flaw · confirmed] (server-tcp) 重连/换服后不重新发布分享列表, OFFERFILES 只在 set_shared_dirs 里发一次

**我方**:publish_files 唯一调用点在 set_shared_dirs(session.cpp:1792-1800); connect_server(session.cpp:1414-1519)登录成功后不发布; run_task 的独立轮换登录也不发布。

**aria2-next / eMule 标准**:aria2-next 每次收到 OP_IDCHANGE(即每次登录成功)都 queueServerOfferFiles(Ed2kCommand.cc:1440-1445); eMule 每次服务器连接建立后重发全部分享列表。

**后果**:分享期间掉线重连或用户手动换服务器后, 新服务器的索引里没有我方任何文件: 直到用户再次调用 set_shared_dirs 前, 分享形同关闭(搜索不到、GETSOURCES 不含我方), 且服务器索引是易失的, 老服务器掉线即彻底丢失。

**证据** — 我方 `src/session/session.cpp:1792-1800, 1414-1519` · 对方 `Ed2kCommand.cc:1440-1445`

**修**:connect_server 登录成功且 sharing_active 时(以及 run_task owned_login 可选)自动 publish_files(db.files())。

**复核笔记**:grep publish_files: Session 内唯一调用点 session.cpp:1800(set_shared_dirs, gated on self->login); connect_server(1418-1525) 全程无 publish; run_task 独立轮换登录(703-722)也无。另有 apps/cli/main.cpp:860 是 CLI 一次性 publish 命令(登录后立即发布), 不影响 Session 重连结论。aria2 侧属实: Ed2kCommand.cc:1440-1445 每次 OP_IDCHANGE 两个分支都先 queueServerOfferFiles。P2/flaw 成立。

## [P2 · flaw · confirmed] (server-tcp) pump_until 把任意 OP_REJECT 一律映射为 login_rejected 并中止当前前台请求

**我方**:pump_until 收到 op::REJECT 即返回 errc::login_rejected(connection.cpp:124), 不论当前在等 IDCHANGE、SEARCHRESULT 还是 FOUNDSOURCES; run_task 把 get_sources 错误直接判任务 failed(session.cpp:736-741)。

**aria2-next / eMule 标准**:aria2-next 对 OP_REJECT 仅记日志并继续读下一包(Ed2kCommand.cc:1534-1539); eMule 语义是"上一条命令被拒", 不断连不判死。

**后果**:服务器对某条无关命令(典型: 我方当前格式错误的 OFFERFILES, 或不支持的 QUERYMORERESULTS)回 REJECT 时, 恰在门闸内等待的 get_sources/search 被以"登录被拒"错误中止, run_task 直接把健康连接上的任务标为 failed——一次良性拒绝放大成任务级失败且错误码误导排障。

**证据** — 我方 `src/server/connection.cpp:124; src/session/session.cpp:736-741` · 对方 `Ed2kCommand.cc:1534-1539`

**修**:仅在 connect_and_login 等 IDCHANGE 期间把 REJECT 视为登录拒绝; 其它等待中记日志跳过(或返回专门的 request_rejected 由调用方决定是否重试)。

**复核笔记**:connection.cpp:124 属实: pump_until 是 search/search_more/get_sources/get_server_list/login 共用泵, REJECT 无差别返回 errc::login_rejected; session.cpp:736-741 属实: get_sources 错误直接 set_state(failed)。触发场景真实: publish_files 只发不收(connection.cpp:222-228), 其(按 finding 1 格式错误的)OFFERFILES 招致的 REJECT 会落进下一个正在 pump 的前台请求。aria2 侧属实: Ed2kCommand.cc:1534-1539 仅记日志继续读。P2/flaw 成立。

## [P2 · missing · unverified] (server-udp) 引擎运行期从不发 OP_GLOBSERVSTATREQ,服务器 UDP 能力(udp_flags/udp_key/混淆端口)只能来自 server.met 静态记录,永不发现也永不刷新

**我方**:UdpServerConnection::server_status() 存在(udp_connection.cpp:208-215)但全仓库只有 tests/live_server_test.cpp 与 CLI 调用;session/download 的取源编排只从 server.met 透传 udp_flags(session.cpp:121-127),fallback_servers()/add_server/TCP SERVERLIST 合并(server_met.cpp:88-93)进来的条目 flags 恒 0,且没有任何路径把 GLOBSERVSTATRES 回填进 ServerEntry 或落盘

**aria2-next / eMule 标准**:aria2-next 每 45s 对每台已握手服务器发 GLOBSERVSTATREQ(Ed2kKadCommand.cc:334-357,execute 每 tick 调用 :1232),应答回填 udpFlags/udpKey/混淆端口(Ed2kAttribute.cc:1171-1191)并随控制文件持久化(ed2k_server.cc:620-624);eMule 约每 4.3 分钟 ping 一台并写回 server.met

**后果**:对 met 无 UdpFlags 记录的服务器(内置 fallback 8 台、手工添加、SERVERLIST 交换来的全部),>4GiB 文件按 flags==0 分支盲发 0x94(udp_connection.cpp:191):仅支持 LARGEFILES 而不识别 EXT_GETSOURCES2 的服务器静默丢包,该台对这个大文件恒零源,而 eMule ping 出 flags 后会改发 0x9A 拿到源;同时 udp_key/混淆端口永远学不到,强制混淆 UDP 的服务器永久拿不到任何应答

**证据** — 我方 `src/session/session.cpp:121-127; src/server/udp_connection.cpp:190-191,208-215; src/app/server_session.cpp:20-34; src/metfile/server_met.cpp:88-93` · 对方 `aria2-next src/Ed2kKadCommand.cc:334-357,1232; src/Ed2kAttribute.cc:1171-1191; src/ed2k_server.cc:620-624`

**修**:在 session 常驻腿(或 supervisor)按 eMule 节律(~4 分钟/台)发 GLOBSERVSTATREQ(challenge=0x55AA0000|rand16),用 decode_server_stat 回填 ServerEntry 的 udp_flags/udp_key/udp_obf_port 并随 server.met 落盘

## [P2 · flaw · unverified] (server-udp) UDP GLOBFOUNDSOURCES 学到的 LowID 源不记录来源服务器,一律并入并经"当前登录服务器"发 TCP CALLBACKREQUEST

**我方**:decode_glob_found_sources 只保留 id+port(udp_messages.cpp:54-73),session 把 20 台服务器的应答无差别 merge(session.cpp:790,898-900);download 侧 LowID 源只要有 server_conn+listener 就放行(download.cpp:2332),回调一律走已登录服务器 server_conn->callback_request(id)(download.cpp:1495,605)

**aria2-next / eMule 标准**:eMule CPartFile::AddSources 明确丢弃"非当前连接服务器给的 LowID 源"(client_id 是服务器本地命名空间);aria2-next 与我方同病(lowId 源照收,Ed2kAttribute.cc:329-333),但按规则以 eMule 标准为准

**后果**:向登录服务器 X 用从服务器 Y 学到的 LowID id 发回调:X 上该 id 要么不存在(CALLBACK_FAIL,worker 白等白连)要么是无关客户端(误回调);known_sources 被这些永远连不上的条目虚高,极端场景(UDP 并集全为异服 LowID)任务进入 dl.run 后长期 0 进度,而 eMule 会把这批源直接丢掉继续等真源

**证据** — 我方 `src/server/udp_messages.cpp:54-73; src/session/session.cpp:790; src/download/download.cpp:2332,1495` · 对方 `aria2-next src/Ed2kAttribute.cc:329-333(同病); eMule PartFile.cpp AddSources 的异服 LowID 丢弃(标准语义)`

**修**:给 SourceEndpoint 附带来源服务器端点;merge/spawn 时丢弃(或仅标记不拨号)来源 != 当前登录服务器的 LowID 条目,或实现 OP_GLOBCALLBACKREQ(0x9C) 向源所在服务器发 UDP 回调

## [P2 · flaw · unverified] (server-udp) 对登录服务器的 TCP GETSOURCES 周期 180s,是参考实现 800s 的 4.4 倍频率,且无"应答新鲜则跳过"门

**我方**:SessionConfig::source_reask_interval 默认 3 分钟(session.hpp:85);等待循环每 180s 对登录服务器再发一次 TCP get_sources(session.cpp:862-871),dl.run 的 supervisor 同节律每轮必发(download.cpp:2866-2877,session.cpp:1089-1090),无冷却门

**aria2-next / eMule 标准**:aria2-next SERVER_TCP_SOURCE_REASK_INTERVAL=800s(ed2k_policy.h:32),且 sourceResponseFresh(300s 内拿过源就跳过,ed2k_policy.cc:129-134,284-285);eMule 惯例 SERVERREASKTIME≈800s

**后果**:每个活动/等待中的任务每 180s 向同一台服务器发一次该文件的 GETSOURCES,N 个任务 N 倍;远超社区节律,易触发 eserver/lugdunum 的按文件查询防洪泛(轻则忽略请求拿不到增量源,重则临时拉黑 IP,连带 LowID 回调通道一起失效)

**证据** — 我方 `include/ed2k/session/session.hpp:85; src/session/session.cpp:862-871,1089-1090; src/download/download.cpp:2866-2877` · 对方 `aria2-next src/ed2k_policy.h:32; src/ed2k_policy.cc:129-134,272-289`

**修**:TCP 腿间隔提到 ≥800s(独立于 supervisor 轮询节拍),并加 sourceResponseFresh 式的 300s 新鲜度门;Kad/UDP/死源腿保持现有更快节拍

## [P2 · flaw · unverified] (server-udp) 全局 UDP 取源恒取服务器表前 20 台且无轮转,表长超过 20 时尾部服务器永远不被询问

**我方**:kMaxUdpGlobalSourceServers=20(session.cpp:113),udp_source_targets 顺序取表前 limit 台即 break(session.cpp:131-138);初次询问、等待循环、dl.run 的 provider(session.cpp:1056-1059)三处同口径,无任何轮转/洗牌

**aria2-next / eMule 标准**:aria2-next queueServerSourcePoll 遍历 attrs->servers 全部条目无上限(Ed2kKadCommand.cc:366-383);eMule SendNextUDPPacket 用游标逐台轮转直至遍历全表

**后果**:导入 40 台的 server.met 时,第 21-40 台的源索引在整个任务生命周期内一次都不会被查询;eD2k 各服务器索引互相独立(我方自己的注释也承认这一点),源数系统性低于参考实现,恰好稀有文件只在尾部某台登记时表现为"永远找不到源"

**证据** — 我方 `src/session/session.cpp:113,131-138,1056-1059` · 对方 `aria2-next src/Ed2kKadCommand.cc:366-383`

**修**:保留 20 台/轮的在途上限,但按轮转游标(或按上次询问时间排序)滑过全表,使每台最终都在自己的 1300s 周期内被问到

## [P2 · wrong · confirmed] (upload-share) OP_REQFILENAMEANSWER 文件名长度字段写成 u32,eMule 线格式是 u16

**我方**:encode_req_filename_answer 写 hash + u32(len) + name(c2c_messages.cpp:165-171);MULTIPACKET 子应答同样复用(upload_session.cpp:272-274)。本方解码器用 u32/u16 自适应启发式兜住了自家格式(c2c_messages.cpp:435-451)

**aria2-next / eMule 标准**:aria2-next 用 u16 长度前缀(Ed2kSharedFile.cc:135-138 + createUInt16String 31-37);eMule/aMule CMemFile::WriteString/ReadString 均为 u16

**后果**:eMule/aMule 对端 ReadString 先读 u16 得到正确长度 L,再从两个多余的 0x00 处读 L 字节:得到 '\0\0'+去尾 2 字符的文件名——每一次文件名应答在真实客户端侧都呈现为空/损坏名(wx 字符串遇前导 NUL 截断),影响其源文件名统计与展示

**证据** — 我方 `src/peer/c2c_messages.cpp:165-171` · 对方 `src/Ed2kSharedFile.cc:31-37,135-138`

**修**:长度字段改 u16

**复核笔记**:重读 c2c_messages.cpp:165-171(w.u32(name.size()))、upload_session.cpp:272-274(MULTIPACKET 子应答复用同一编码器)、435-451(本方解码器 u32/u16 自适应启发式)。aria2-next 核实:createUInt16String(Ed2kSharedFile.cc:31-37)+createSharedFileNameAnswerPayload(≈135-138)用 u16 前缀,合 eMule CMemFile::WriteString。影响推演正确:eMule ReadString 读 u16 得真实长度 L(名字<64KiB 时 u32 低 16 位),再从两个 0x00 高位字节起读 L 字节,得 '\0\0'+去尾 2 字符。P2/wrong 成立。

## [P2 · wrong · confirmed] (upload-share) TCP 队满应答复用 0xC5/0x93,与 eMule TCP 命名空间的 OP_MULTIPACKETANSWER 冲突;eMule 标准 TCP 无 QUEUEFULL 报文

**我方**:STARTUPLOADREQ 遇队满发 protocol=eMule、opcode=QUEUEFULL(0x93)、空载荷(upload_session.cpp:382-388);0x93 在 eMule TCP 下是 MULTIPACKETANSWER(c2c_opcodes.hpp:23,40,自家注释亦承认);下载侧靠自家特判解码(c2c_connection.cpp:395-399)

**aria2-next / eMule 标准**:aria2-next TCP 侧从不发 QUEUEFULL,requestUploadSlot 拒绝时统一回 QUEUERANKING(Ed2kSharedResponder.cc:262-264);eMule 队满在 TCP 上不作答(仅 UDP 有 OP_QUEUEFULL 0x93)

**后果**:队列打满时,真实 aMule 对端把该包按 MULTIPACKETANSWER 解析,对空载荷 ReadHash 抛 CEOFException → 记一次非法包并断开;本意的『队满请另寻源』信息只有本引擎自己的客户端能理解

**证据** — 我方 `src/share/upload_session.cpp:382-388; src/peer/c2c_opcodes.hpp:23,40` · 对方 `src/Ed2kSharedResponder.cc:246-265`

**修**:TCP 队满改为不作答或回 QUEUERANKING(rank=队尾估计值),QUEUEFULL 仅限 UDP

**复核笔记**:重读 upload_session.cpp:382-388(队满发 protocol=eMule、QUEUEFULL(0x93)、空载荷)、c2c_opcodes.hpp:23,40(QUEUEFULL=0x93 与 MULTIPACKETANSWER=0x93 同字节,注释自认)、c2c_connection.cpp:395-399(本方下载侧特判解码)。aria2-next 核实:requestUploadSlot 拒绝时统一回 QUEUERANKING,TCP 侧无 QUEUEFULL(Ed2kSharedResponder.cc:246-264);其常量表中 OP_QUEUEFULL 0x93 归 UDP 组、OP_MULTIPACKETANSWER 0x93 归 TCP 组(ed2k_constants.h)。aMule 对 eMule-prot TCP 0x93 按 MULTIPACKETANSWER ReadHash,空载荷抛 CEOFException 断开——影响推演成立。P2/wrong 成立。

## [P2 · missing · confirmed] (upload-share) UDP reask 缺 OP_FILENOTFOUND:未共享的文件也答 QUEUEFULL

**我方**:udp_reask_loop 收 REASKFILEPING 后只按 (ip,hash) 查排队表,从不查 KnownFileDB;未命中一律 OP_QUEUEFULL(session.cpp:1245-1255);opcode 表根本没定义 UDP FILENOTFOUND 0x92(c2c_opcodes.hpp:19-23)

**aria2-next / eMule 标准**:aria2-next 对 hash 不匹配的 reask 回 OP_FILENOTFOUND(Ed2kKadCommand.cc:851-855);eMule 对 sharedfiles 查无此文件同样回 OP_FILENOTFOUND,下载方据此把我们从该文件源表移除

**后果**:我们停止分享某文件(或从未有过)后,曾把我们记为源的对端 reask 永远得到 QUEUEFULL 而非 FILENOTFOUND,不会剔除我们:僵尸源长期占用对端源表并周期性空打我们的 UDP 口

**证据** — 我方 `src/session/session.cpp:1245-1255; src/peer/c2c_opcodes.hpp:19-23` · 对方 `src/Ed2kKadCommand.cc:848-868`

**修**:reask 处理先查 files_.find(hash),未共享回 0x92 FILENOTFOUND

**复核笔记**:重读 session.cpp:1245-1255:udp_reask_loop 只做 upload_queue.find_queued(sender_ip,hash),从不查 self->db(KnownFileDB),未命中一律 OP_QUEUEFULL;c2c_opcodes.hpp:19-23 及全表确无 UDP FILENOTFOUND(0x92 仅作 TCP MULTIPACKET)。aria2-next 核实:Ed2kKadCommand.cc REASKFILEPING 分支对 hash 不匹配回 OP_FILENOTFOUND(≈851-855),常量 OP_FILENOTFOUND=0x92 在 ed2k_constants.h。P2/missing 成立。

## [P2 · flaw · confirmed] (upload-share) REQUESTPARTS 无单块长度上限,压缩路径一次性把整段请求读进内存

**我方**:对请求区间长度零校验;supports_compression 对端的每个区间整段 read_range(file, cur, end) 进 vector 再压缩(upload_session.cpp:558-561),非压缩路径虽按 10240 分片读但总量同样不设限(596-611)

**aria2-next / eMule 标准**:aria2-next readDiskRange/verifiedRange 拒绝 end-begin > BLOCK_LENGTH=184320(Ed2kShareIndex.cc:38-40,69-71; ed2k_hash.h:28),与 eMule 单块 ≤180KB 的惯例一致

**后果**:恶意/异常对端发一条 REQUESTPARTS(0, file_size)且声明支持压缩,即触发对 GB 级共享文件的单次全量读盘+内存分配+zlib 压缩:内存尖峰乃至分配失败(随后经泄漏缺陷还搭上一个槽位),磁盘执行器被长时间独占

**证据** — 我方 `src/share/upload_session.cpp:558-561` · 对方 `src/Ed2kShareIndex.cc:38-40; src/ed2k_hash.h:28`

**修**:每区间 clamp 到 184320(超限拒绝或截断),压缩路径也按块分段读

**复核笔记**:重读 c2c_messages.cpp:279-287/793-801(decode_request_parts[_i64] 对区间零上限校验)与 upload_session.cpp:553-593:supports_compression(对端 HELLO 自报,攻击者可控)时 read_range(file,cur,end) 整段进 vector 再 zlib(558-561);read_range 只拒 end>file.size,故 (0,file_size) 合法 → GB 级单次读盘+内存+压缩;非压缩路径 596-611 按 10240 分片、无内存尖峰但总量不限,finding 表述准确区分了两者。aria2-next 核实:readDiskRange/verifiedRange 拒 end-begin>BLOCK_LENGTH=184320(Ed2kShareIndex.cc:36-40,69-71;ed2k_hash.h:28)。P2/flaw 成立。

## [P2 · flaw · confirmed] (upload-share) AICHREQUEST 应答把整个文件读进内存重算哈希树

**我方**:read_range(*file, 0, file->size) 全量载入后 recovery_for 现场重算(upload_session.cpp:442-445)

**aria2-next / eMule 标准**:aria2-next 递归到叶子节点按 ≤184320 字节逐段读盘计算(Ed2kSharedFile.cc:44-83 经 Ed2kShareIndex.cc:38-40 的 readRange 上限);eMule 则直接用 known2.met 里持久化的树

**后果**:对 4GiB 共享文件的一次 AICH 恢复请求 = 4GiB 内存分配 + 全文件 SHA1;低内存环境直接分配失败断会话(且按泄漏缺陷漏一个队列条目),重复请求构成零成本内存/CPU 放大

**证据** — 我方 `src/share/upload_session.cpp:442-445` · 对方 `src/Ed2kSharedFile.cc:44-83; src/Ed2kShareIndex.cc:38-40`

**修**:分段读盘计算,或复用 known2 持久化的 part 叶子哈希

**复核笔记**:重读 upload_session.cpp:433-450:AICHREQUEST 分支 read_range(*file,0,file->size) 全量载入(442)后 recovery_for 现场对整个缓冲递归 SHA1(444,实现在同文件 90-101);唯一门槛是 requested_master==file->aich_root(441),而 AICH root 可先经 AICHFILEHASHREQ 免费获取,不构成防护。aria2-next 核实:appendAichHashForRange 经 source.readRange 逐叶读盘,受 BLOCK_LENGTH=184320 上限(Ed2kSharedFile.cc:44-83 + Ed2kShareIndex.cc readDiskRange)。P2/flaw 成立。

## [P2 · missing · confirmed] (upload-share) credits 不持久化:序列化函数存在但生产代码从不落盘/加载

**我方**:write_client_credits/parse_client_credits 仅被单测调用;Session::Impl 的 credits 成员(session.cpp:339)无任何 load/save 路径

**aria2-next / eMule 标准**:aria2-next 启动时 loadOptionState(RequestGroupMan.cc:136)、会话保存时逐条序列化 credit(SessionSerializer.cc:175);eMule 持久化 clients.met

**后果**:每次重启 credits 归零:跨会话的互惠记账(eMule credit 体系的核心,窗口以月计)完全失效,老贡献者与新面孔无差别排队

**证据** — 我方 `src/session/session.cpp:339; src/share/client_credits.cpp:13-46(无生产调用方)` · 对方 `src/RequestGroupMan.cc:136; src/SessionSerializer.cc:175`

**修**:会话启停时经 write/parse_client_credits 读写 clients.met 等价文件

**复核笔记**:grep 全仓库(排除 build/)证实 write_client_credits/parse_client_credits 仅出现在定义(client_credits.cpp:13,27)、头文件与 tests/client_credits_test.cpp;session.cpp:339 的 credits 成员无任何 load/save 接线。aria2-next 核实:RequestGroupMan 构造函数调 ed2kUploadQueue_->credits().loadOptionState(option_)(≈136),SessionSerializer.cc writeEd2kPeerCredits 逐条序列化(≈168-182,含引用的 175)。P2/missing 成立。

## [P2 · flaw · confirmed] (upload-share) 排队序完全忽略等待时间,晚到的高分者永久插队

**我方**:仅在插入时按静态 credit score 降序找位(upload_queue.cpp:34-45),入队后永不重排、无等待时长参与;rank 只反映插入位次

**aria2-next / eMule 标准**:aria2-next 持续重排:score 相同再按 waitStartTime FIFO(Ed2kUploadQueue.cc:276-300);eMule 标准 rating = 等待秒数 × credit 修正 / 优先级,等待越久必然超越

**后果**:持续有 score>1000 的回头客(我们喂过数据的对端,见 credits 反向缺陷)到达时,基准分对端在队列尾部被无限顺延——eMule 的『等得久必被服务』保证被打破,部分对端事实饿死

**证据** — 我方 `src/share/upload_queue.cpp:34-45` · 对方 `src/Ed2kUploadQueue.cc:276-300`

**修**:按 eMule rating=wait_seconds×modifier 排序并周期重算

**复核笔记**:重读 upload_queue.cpp:34-45:仅插入时按 friend>score 找位,Entry 无时间戳(upload_queue.hpp:59-63),入队后除 remove 外永不重排;晋升只允许队首(16 行),故持续到达的 score>1000 者(结合 credits 反向缺陷=被我们喂过的 leech)把基准分者无限后推。aria2-next 核实:sortWaiting 每次 requestUpload 落队时重排,score 相同按 waitStartTime FIFO(Ed2kUploadQueue.cc:276-300)——finding 对其描述准确(注意 aria2-next 也是 score 优先而非 eMule 的等待秒数×修正,但 finding 未歪曲这点,eMule rating 惯例描述亦正确)。P2/flaw 成立。

## [P3 · wrong · adjusted] (c2c-handshake) 上传侧 EMULEINFOANSWER 用默认构造 MuleInfo, 把 extended_requests_version=2 通告出去, 违反引擎自己文档化的『必须保持 0』不变量

**我方**:upload_session.cpp handle() 的 EMULEINFO 分支构造 `MuleInfo mine;` 只覆盖 udp_port, 其余走头文件默认值: extended_requests_version=2(c2c_messages.hpp:56)。同一连接上我方 HELLOANSWER 的 misc_options1 却写死 extended_requests=0(c2c_messages.cpp:70), 两处自相矛盾; 下载侧 default_mule_info 明确置 0(download.cpp:160)并有长注释说明置非 0 的后果。

**aria2-next / eMule 标准**:aria2-next 通告 extendedRequestsVersion=2(ed2k_peer.cc:631)但配套实现了接收端跳过逻辑: 其 multipacket 响应器按该版本跳过 REQUESTFILENAME 子操作后附带的 part status(+v2 的 u16)再继续解析后续子操作(Ed2kSharedResponder.cc:167-179)。

**后果**:extended-requests 版本的语义是『接收方通告→发送方据此在文件请求里附加 part status』(aria2 createMultipacketFileRequestPayload:334-340 按 receiver 通告的版本附加)。凡走过 EMULEINFO 交换并采信 2 的下载方, 其 MULTIPACKET 会在 0x58 子操作后附 part status; 我方 multipacket 解析器(upload_session.cpp:267-299)把附加数据的首字节当未知 subop 直接 return, 后续 SETREQFILEID/SX2 子请求全部不答 → 该下载方拿不到 FILESTATUS, 上传流程停摆。

**证据** — 我方 `src/share/upload_session.cpp:245-252,267-299; include/ed2k/peer/c2c_messages.hpp:56; src/peer/c2c_messages.cpp:62-70` · 对方 `src/ed2k_peer.cc:334-340,631; src/Ed2kSharedResponder.cc:167-179`

**修**:MuleInfo 头文件默认 extended_requests_version 改为 0(或上传侧显式置 0), 与 HELLO misc1 及下载侧 default_mule_info 对齐; 若要通告 >0 必须先在 multipacket 解析器里实现跳过附加 part status。

**复核笔记**:机制全部属实: upload_session.cpp:245-252 EMULEINFO 分支 `MuleInfo mine;` 仅覆盖 udp_port, hpp:56 默认 extended_requests_version=2 经 c2c_messages.cpp:148 ET_EXTENDEDREQUEST 发出; 同连接 HELLOANSWER misc1 写死 0(c2c_messages.cpp:62-70 含『必须保持 0』长注释), download.cpp:160 下载侧显式置 0——自相矛盾坐实。multipacket 解析器 267-299 default 分支直接 return 也属实。aria2 对照属实(ed2k_peer.cc:631 通告 2; Ed2kSharedResponder.cc:167-179 有配套跳过; 334-340 按接收方通告版本附加)。但 severity 夸大: 消费我方 EMULEINFOANSWER 的只有『主动发 EMULEINFO 的对端』, 而按本清单第 1 条自己的前提(也是 A8 注释的结论), 现代 eMule 系收到带 tag 的 HELLO/HELLOANSWER 不发 EMULEINFO——受影响集合只剩『仍走 EMULEINFO 握手的老客户端 ∩ 用 MULTIPACKET+扩展请求的客户端』, 近乎空集; 且裸 SETREQFILEID/REQUESTFILENAME 附带 part status 时 decode_file_hash_request(c2c_messages.cpp:159-164)只读 16 字节、容忍尾部多余字节, 不受害。『上传流程停摆』的实际波及面极窄, 降为 P3; 不变量违背/两处通告矛盾本身是真问题, kind=wrong 保留。

## [P3 · missing · adjusted] (c2c-handshake) HELLO misc1 与 EMULEINFO 通告 SourceExchange1 版本 3, 但 SX1(OP_REQUESTSOURCES 0x81 / OP_ANSWERSOURCES 0x82)完全没有实现

**我方**:misc_options1 写死 source_exchange=3(c2c_messages.cpp:61), MuleInfo::source_exchange_version 默认 3(c2c_messages.hpp:54)并经 ET_SOURCEEXCHANGE 发出(c2c_messages.cpp:146); 但 c2c_opcodes.hpp 无 0x81/0x82, upload_session 只处理 REQUESTSOURCES2(0x83), 0x81 会落进最后的『非三类请求即静默返回』分支(upload_session.cpp:453-457); 下载侧也只发 SX2(download.cpp:164-179 注释承认刻意收窄)。

**aria2-next / eMule 标准**:aria2-next 双向实现 SX1: 请求侧对无 SX2 的对端回退 OP_REQUESTSOURCES(ed2k_peer.cc:282-295), 应答侧处理 OP_REQUESTSOURCES 并回 OP_ANSWERSOURCES(Ed2kCommand.cc:1643-1658), 解析 OP_ANSWERSOURCES 按对端通告的 SX1 版本选条目宽度(Ed2kCommand.cc:1632-1642, ed2k_peer.cc:465-509)。

**后果**:只支持 SX1 的老客户端看到我们通告 v3 后向我们发 0x81, 我们静默不答, 对端白等; 反向我们也从这类对端一个源都换不到。通告值与实现能力不符还意味着: 按 eMule 语义对端可能选择 SX1 通道给我们推送 0x82 应答场景下我们直接丢包。诚实做法是要么实现 SX1, 要么通告 0(纯靠 misc2 SX2 位)。

**证据** — 我方 `src/peer/c2c_messages.cpp:61,146; include/ed2k/peer/c2c_opcodes.hpp:39-43(无 0x81/0x82); src/share/upload_session.cpp:453-457; src/download/download.cpp:164-179` · 对方 `src/ed2k_peer.cc:282-295,465-509; src/Ed2kCommand.cc:1632-1658`

**修**:最小改动: SX1 版本通告降为 0/1(不承诺 v2+ 行为); 完整改动: 实现 0x81 应答(复用 sources_for_exchange, v3 条目布局已有 sx2_wire_id 处理)。

**复核笔记**:事实全部属实: c2c_messages.cpp:61 misc1 source_exchange=3, hpp:54 默认 3 经 :146 ET_SOURCEEXCHANGE 发出; c2c_opcodes.hpp 通读确认无 0x81/0x82(仅 42-43 的 SX2 0x83/0x84); upload_session.cpp handle() 全部分支核对后 0x81 确实落到 453-457 静默 return(multipacket 内 0x81 子操作也落 default return); download.cpp:164-179 注释自认只做 SX2。aria2 双向 SX1 属实: ed2k_peer.cc:282-295 回退 0x81, Ed2kCommand.cc:1643-1658 应答 0x81, 1632-1642+ed2k_peer.cc:465-509 按版本宽度解析 0x82。但 severity 夸大: 受害面仅限『只支持 SX1 的老客户端』——现代对端因我方 misc2 SX2 位会走 SX2 通道(aMule IsSourceRequestAllowed 优先 SX2), 失败模式是静默无应答(不断连、无惩罚), 属于源交换机会损失, 与第 6/8 条同量级, 降 P3; kind=missing 保留。

## [P3 · missing · adjusted] (c2c-handshake) 引擎运行 Kad 节点, 但 HELLO 的 CT_EMULE_UDPPORTS 高 16 位写死 0 且 misc2 kadVersion=0, 对外完全隐身

**我方**:encode_hello 注释称『本引擎不跑独立 Kad UDP 端口, 高 16 位写 0』(c2c_messages.cpp:119-120), misc_options2 无 kadVersion 位(c2c_messages.cpp:84-97); 但 Session 实际在 cfg.kad_udp_port 上绑定并运行 Kad(session.cpp:460-471, src/kad/ 整套实现存在)。

**aria2-next / eMule 标准**:aria2-next 在 CT_EMULE_UDPPORTS 高 16 位写 Kad 端口(ed2k_peer.cc:659-661), misc2 通告 kadVersion=8(ed2k_peer.cc:83,633); eMule 线格式即 (kad_udp_port<<16)|client_udp_port。

**后果**:对端(含 aria2-next: Ed2kCommand OP_HELLOANSWER 分支按 GetKadPort()&&KadVersion>=2 触发 bootstrap)无法从 TCP 握手得知我们是 Kad 节点: 不会向我们 bootstrap、不把我们并入 Kad 拓扑传播, Kad 侧入站联系人增长受抑制; 依赖 kadVersion 的 direct-callback 判定也恒视我们为不支持。

**证据** — 我方 `src/peer/c2c_messages.cpp:84-97,116-120; src/session/session.cpp:460-471` · 对方 `src/ed2k_peer.cc:83,633,659-661`

**修**:HelloInfo 增加 kad_udp_port 字段, encode 时写高 16 位; misc2 低 4 位通告实际支持的 Kad 版本。

**复核笔记**:核心成立: c2c_messages.cpp:116-120 注释+代码确认高 16 位恒 0, 84-97 misc_options2 无 kadVersion 位; session.cpp:455-474 确认 enable_kad 时在 cfg.kad_udp_port 绑定运行 KadNetwork(注意 enable_kad 默认 false, session.hpp:110——『引擎运行 Kad』是条件性的)。aria2 侧两处需修正: (1) ed2k_peer.cc:659-661 实际写的是 (udpPort<<16)|udpPort——同一个端口占两半, 只因 aria2 的 Kad 与 client UDP 共用 PREF_ED2K_UDP_LISTEN_PORT 单端口(Ed2kCommand.cc:121-128 与 Ed2kKadCommand.cc:114-120 同源), 『高 16 位写 Kad 端口』在效果上成立但表述掩盖了共端口事实; (2) impact 中『含 aria2-next: Ed2kCommand OP_HELLOANSWER 分支按 GetKadPort()&&KadVersion>=2 触发 bootstrap』不属实——grep 全 aria2 src, kadVersion 仅在 ed2k_peer.* 出现, Ed2kCommand 从不消费对端 kadVersion 也无 TCP 握手触发的 bootstrap; 该行为是 eMule 的(GetKadPort 是 eMule API 命名), 被错安到 aria2 头上。核心结论(对 eMule 系隐身)仍成立, P3/missing 保留。

## [P3 · flaw · confirmed] (c2c-handshake) 不解析对端 misc1 的 UDP 版本位, UDP REASKACK 无条件按 v4 格式应答, 老客户端会把 part-status 计数(0)读成排名

**我方**:decode_hello_answer 只解析 misc1 的 aich/compression/sx/comments/multipacket 位, 跳过 bit24-27 的 UDP 版本(c2c_messages.cpp:330-337); upload/session 侧也没有任何按对端 UDP 版本分流的逻辑, udp_reask_loop 恒发 encode_reask_ack_v4({}, rank)(session.cpp:1252), 即载荷恒为 [0x0000][rank]。

**aria2-next / eMule 标准**:aria2-next 解析并保存对端 udpVersion(ed2k_peer.cc:72; Ed2kCommand.cc:1226-1238 updatePeerUdpMetadata 在 HELLO 与 EMULEINFO 两处更新), 并同时提供裸 u16 与带位图两种 REASKACK 编码(ed2k_peer.cc:757-778)。aMule 标准: 应答格式按 ping 方通告的 UDP 版本选择(>3 才带 part status)。

**后果**:UDP 版本 ≤3 的老客户端(老 eMule/部分 mod)ping 我们时, 期待裸 u16 排名, 却收到 [00 00][rank]: 按其解析规则读出排名 0, 误以为自己已到队首/被接受, 随即发起的 TCP 连接拿不到槽, 反复空转; 我们的真实排名信息对这类对端等于丢失。

**证据** — 我方 `src/peer/c2c_messages.cpp:330-337; src/session/session.cpp:1242-1252` · 对方 `src/ed2k_peer.cc:72,757-778; src/Ed2kCommand.cc:1226-1238`

**修**:decode_hello_answer 补解析 udp 版本位并随 HelloInfo/队列记录存储; udp_reask_loop 按记录版本在 encode_reask_ack 与 encode_reask_ack_v4 间二选一。

**复核笔记**:c2c_messages.cpp:330-337 重读确认: misc1 只解出 aich/compression/sx/comments/multipacket 五项, bit24-27 的 UDP 版本确实被跳过, HelloInfo 也无对应字段; decode_mule_info 虽解 ET_UDPVER(:382)但上传队列记录不存它, session.cpp:1245-1252 udp_reask_loop 恒 encode_reask_ack_v4({}, rank)——载荷恒为 [0x0000][rank], 无任何按对端版本分流的逻辑, 均属实。aria2 对照属实: ed2k_peer.cc:72(misc1 udpVersion)+715-717(ET_UDPVER)双路解析, Ed2kCommand.cc:1226-1239 updatePeerUdpMetadata 在 HELLO(1802)/HELLOANSWER(1812)/EMULEINFO(1609)三处更新, ed2k_peer.cc:757-778 确有裸 u16 与带位图两种编码。UDP v≤3 老客户端把首个 u16(0)读成排名的机理成立(aMule ClientUDPSocket 按 sender 通告版本选格式); 『随即发起 TCP 拿不到槽反复空转』属合理推演而非代码实证, 但 P3 定级已保守, 不需下调。P3/flaw 成立。

## [P3 · flaw · confirmed] (c2c-handshake) 对端 UDP reask 端口只取自 EMULEINFO 应答, 忽略 HELLO 里已解出的 CT_EMULE_UDPPORTS

**我方**:fetch_hashset/peer setup 一律 r.source_udp_port = hr->mule_info.udp_port(download.cpp:406,651,1607); decode_hello_answer 明明已把 CT_EMULE_UDPPORTS 低 16 位解进 hello.udp_port(c2c_messages.cpp:327-329), 但从未作为回退使用。acceptor 路径 mule_info 因对端不发 EMULEINFO 恒退化为 MuleInfo{}(udp_port=0)。

**aria2-next / eMule 标准**:aria2-next 从 HELLO tag 与 EMULEINFO 两处更新 udpPort(ed2k_peer.cc:709-713 解析 CT_EMULE_UDPPORTS; Ed2kCommand.cc:1609,1802 两个入口都调 updatePeerUdpMetadata), 任一来源可用即可用于 UDP reask。

**后果**:凡不应答已废弃的 EMULEINFO 的对端(非 eMule 系客户端, 或 mule 子步超时/解码失败), 即使其 HELLO 已通告 reask 端口, 我们也判为 udp_port=0 → 排队保活退化为纯 TCP 被动, 队列名次维持能力下降(正是本仓库 F4 修复想解决的问题在另一半路径上复现)。LowID 回调源受 download.cpp:2070 的 low_id 清零保护, 影响主要在出站连接。

**证据** — 我方 `src/download/download.cpp:406,651,1607; src/peer/c2c_messages.cpp:327-329` · 对方 `src/ed2k_peer.cc:594-596,709-713; src/Ed2kCommand.cc:1609,1802`

**修**:source_udp_port = mule_info.udp_port ? mule_info.udp_port : hello.udp_port。

**复核笔记**:download.cpp:651(fetch_hashset)确认 r.source_udp_port = hr->mule_info.udp_port, grep 确认 406/1607 两处同型(setup 阶段与 worker 路径), 全部只取 mule_info.udp_port; c2c_messages.cpp:327-329 确认 decode_hello_answer 已把 CT_EMULE_UDPPORTS 低 16 位解进 hello.udp_port 但三处均未作回退使用。acceptor 路径退化链条属实: 对端不发 EMULEINFO 时 handshake_acceptor_with_mule_info 在 c2c_connection.cpp:457 返回 MuleInfo{}(udp_port=0)。aria2 对照属实: ed2k_peer.cc:709-713 从 HELLO tag 解 CT_EMULE_UDPPORTS/ET_UDPPORT, updatePeerUdpMetadata(1233-1234, info.udpPort!=0 才覆盖)在 HELLO 与 EMULEINFO 两个入口都调用, 任一来源可用。影响面描述(不答 EMULEINFO 的对端退化为纯 TCP 被动、主要伤出站连接)与代码一致, fix_hint 的一行回退即可成立。P3/flaw 成立。

## [P3 · flaw · confirmed] (c2c-handshake) CT_EMULECOMPAT_OPTIONS 写 0, 未通告 OS_INFO 支持位

**我方**:encode_hello 写 u32_tag(CT_EMULECOMPAT_OPTIONS, 0)(c2c_messages.cpp:124), 而 decode_mule_info 其实支持接收 ET_OS_INFO(c2c_messages.cpp:376-377)。

**aria2-next / eMule 标准**:aria2-next 写 1(ed2k_peer.cc:669); aMule 语义 bit0=支持接收 ET_OS_INFO。

**后果**:aMule 系对端不给我们发 OS_INFO tag; 纯信息性损失, 无传输影响。

**证据** — 我方 `src/peer/c2c_messages.cpp:124,376-377` · 对方 `src/ed2k_peer.cc:669`

**修**:值改 1。

**复核笔记**:c2c_messages.cpp:124 确认 encode_hello 写 u32_tag(CT_EMULECOMPAT_OPTIONS, 0); :376-377 确认 decode_mule_info 接收侧其实支持 ET_OS_INFO(存进 os_info), 即接收能力存在但未通告——两行证据逐字属实。aria2 对照属实: ed2k_peer.cc:669 写 1(createPeerHelloPayload 内)。aMule 语义 bit0=支持接收 OS_INFO tag 与 aMule SendHelloTypePacket 一致。impact 自述『纯信息性损失, 无传输影响』诚实无夸大, P3 定级恰当。

## [P3 · flaw · adjusted] (c2c-transfer) FILESTATUS 应答不校验回显的 file hash 与请求 hash 一致

**我方**:request_file 直接 `co_return decode_file_status(rp->payload)` (c2c_connection.cpp:479-481), decode_file_status 解出 fs.hash 却无人比对 (c2c_messages.cpp:396-408); 两个调用点 fetch_hashset_phase (download.cpp:222) 与 setup_source_phase (download.cpp:1599) 也都只用 fs->parts, 从不看 fs->hash。HASHSETANSWER 反而是校验的 (c2c_messages.cpp:419)。

**aria2-next / eMule 标准**:parseFileStatusPayload 先读 16 字节 hash, `if (hash != expectedFileHash) return false;` 且要求解析后 offset==payload.size(), 不符时 Ed2kCommand 抛 "ED2K file status hash mismatch." (ed2k_peer.cc:157-161, Ed2kCommand.cc:1853-1857)。

**后果**:对端(多文件复用同一连接的实现、或有意作恶者)把另一个文件的 part 位图回给我们时会被当成本文件的可服务位图: servable 位图与实际不符, 我们持续向它请求它根本没有的 part, 每批都得等满 100s 空闲超时才发现, 该源的有效吞吐归零却仍被算作健康源。

**证据** — 我方 `src/peer/c2c_connection.cpp:481` · 对方 `src/ed2k_peer.cc:158`

**修**:request_file 里比对 fs->hash == h, 不符返回 errc::hash_mismatch。

**复核笔记**:事实全部属实: c2c_connection.cpp:479-481 `pump_until(op::FILESTATUS)` 后直接 `co_return decode_file_status(rp->payload)`; c2c_messages.cpp:396-408 decode_file_status 解出 fs.hash 但无比对; 两个调用点 download.cpp:222(fetch_hashset_phase)与 :1599-1601(setup_source_phase 只 count fs->parts)都不看 fs->hash; 对照 decode_hashset_answer(c2c_messages.cpp:419-429)确实做了 `if(!(got == expected)) hash_mismatch`, request_aich_proof(c2c_connection.cpp:575-583)也校验回显 master。参考侧属实: ed2k_peer.cc:151-161 parseFileStatusPayload 先比 hash 再要求 offset==payload.size(), Ed2kCommand.cc:1853-1857 不符即抛。
下调理由: 我方一条 C2C 连接终生只服务一个 file hash(SETREQFILEID/HASHSETREQUEST/REQUESTPARTS 全用同一个 st.hash), 不存在多文件复用带来的串台; 而"有意作恶者"完全可以带正确 hash 回一个假位图, 该校验拦不住, 因此安全收益接近零。真正价值是与 HASHSETANSWER/AICH 两处保持一致性、拦住实现有 bug 的对端。属应修的一致性缺陷, 但不是 P2 级危害 -> P3。

## [P3 · missing · adjusted] (c2c-transfer) 不识别 OP_QUEUERANK(0x5C), 老式 eDonkey/兼容客户端的排队通知被当作沉默

**我方**:c2c_opcodes.hpp 只定义 QUEUERANKING=0x60 (:18), 没有 0x5C; pump_until_upload_result 只认 ACCEPTUPLOADREQ/QUEUERANKING/QUEUEFULL/FILEREQANSNOFIL, 其余一律 continue 丢弃 (c2c_connection.cpp:389-401)。

**aria2-next / eMule 标准**:OP_QUEUERANK=0x5c 与 OP_QUEUERANKING=0x60 都定义 (ed2k_constants.h:80-81), 收包时两者同一分支处理 (Ed2kCommand.cc:1923-1924), 且 parseQueueRankPayload 同时接受 2 字节和 4 字节两种排名载荷 (ed2k_peer.cc:255-270)。

**后果**:对端用 eDonkey 命名空间的 OP_QUEUERANK(4 字节排名)通知我们排队位置时, 我方完全看不见 -> start_upload 干等到 30s per-op 超时 -> 该源被判 timed_out 重连, 重连后又是同样结果, 永远进不了 queue_wait_phase, 等于放弃所有只发 0x5C 的客户端(老 eMule/第三方 mod/部分 eDonkey 兼容端)。

**证据** — 我方 `src/peer/c2c_connection.cpp:389` · 对方 `src/Ed2kCommand.cc:1923`

**修**:加 QUEUERANK=0x5C, 在 pump_until_upload_result 与 accumulate_blocks 里与 QUEUERANKING 同等对待(decode_queue_ranking 已经能吃 4 字节载荷的低 16 位)。

**复核笔记**:事实属实: `grep -rni 0x5c` 在 src/ include/ 零命中, c2c_opcodes.hpp 只有 QUEUERANKING=0x60(:18); pump_until_upload_result(c2c_connection.cpp:383-402)只认 ACCEPTUPLOADREQ/QUEUERANKING/QUEUEFULL(eMule)/FILEREQANSNOFIL, 其余 continue。参考侧属实: ed2k_constants.h:80-81 两个常量都有, Ed2kCommand.cc:1923-1924 两者 fallthrough 到同一分支, ed2k_peer.cc:255-270 parseQueueRankPayload 同时吃 2 字节与 4 字节。fix_hint 里"decode_queue_ranking 能吃 4 字节"也属实(c2c_messages.cpp:456-461 只读首个 u16, 注释明说接收侧宽松)。
下调理由: 0x5C 属原始 eDonkey 命名空间。现代 eMule/aMule 的 SendRankingInfo 在 ExtProtocolAvailable() 时只发 0xC5/0x60, 不发 0x5C; 实际会发 0x5C 的只剩极小众的旧 eDonkey/第三方实现。危害链(30s per-op 超时 -> 重连 -> 排名清零)描述正确但受众极窄, 且是优雅降级而非数据损坏 -> P2 下调为 P3。加常量 + 与 0x60 同分支是低成本改动, 建议仍做。

## [P3 · missing · adjusted] (c2c-transfer) 放弃一个正在传输的源时从不发 OP_CANCELTRANSFER

**我方**:encode_cancel_transfer() 有定义 (c2c_messages.cpp:306) 但全仓库零调用点(grep 只命中该定义)。pull_blocks_phase 在取消/整文件完成/空闲超时/坏块等所有退出路径上都只是让连接随协程销毁 (download.cpp:1730-1742, 1876-1894)。

**aria2-next / eMule 标准**:回收滞留区间后发 OP_CANCELTRANSFER 再关连接 (Ed2kCommand.cc:1107-1129), 传输停滞判定命中时同样先发 CANCELTRANSFER 再进 WRITE 状态 (Ed2kCommand.cc:1131-1148); aMule 的 SendCancelTransfer 是同一语义。

**后果**:我方因取消/文件已被别的源下完而放弃时, 对端仍在向已死的 socket 继续推送剩余两个区间(最多 ~360KiB)并把上传槽继续记在我们名下, 直到它自己的写失败/超时才回收; 我方随后重连同一源时, 对端仍认为旧会话在占槽, 更容易把我们判成"请求了不收"的 leecher。端游 endgame(多源抢尾块)阶段这类浪费会成倍出现。

**证据** — 我方 `src/peer/c2c_connection.cpp:151` · 对方 `src/Ed2kCommand.cc:1145`

**修**:在 pull_blocks_phase 的取消/完成/超时退出路径与 worker 主动换源处, 发一个 0xE3/0x56 空载荷包再关闭连接。

**复核笔记**:事实属实: c2c_messages.cpp:306 `encode_cancel_transfer(){ return {}; }` 存在, 全仓库调用点只有 include 声明(c2c_messages.hpp:98)与 tests/c2c_messages_test.cpp:560, 生产代码零调用; op::CANCELTRANSFER=0x56 也只在 c2c_opcodes.hpp:31 定义。pull_blocks_phase 各退出路径(download.cpp:1730-1742 监视胜出、:1743-1752 请求失败)确实只 requeue 后返回, 连接随协程销毁。参考侧属实: Ed2kCommand.cc:1107-1129 sendPendingCancelTransfer、:1131-1148 expireStalledTransfer 都先 queueCancelTransfer 再收尾。
需要修正 impact: 我方是直接 close socket, 对端后续 write 会立刻拿到 FIN/RST 并在自己的 OnError 里删除该 client、释放上传槽, 不会"仍把槽记在我们名下直到超时", 也不会真的把剩余 ~360KiB 全推完。CANCELTRANSFER 的真实价值是 eMule 语义下"不拆连接地收回一个滞留区间"以及避免被判成请求了不收的 leecher, 属协议礼节/回收效率, 不是资源浪费级问题 -> P2 下调 P3。

## [P3 · divergent-ok · confirmed] (c2c-transfer) I64 数据/请求包的协议标记与 12 字节 QUEUERANKING: 我方按 eMule 标准, aria2-next 是错的

**我方**:SENDINGPART_I64/COMPRESSEDPART_I64/REQUESTPARTS_I64 一律走 0xC5(eMule) 协议标记 (upload_session.cpp:539-540, 580, c2c_connection.cpp:527), 且逐包按实际偏移选宽 (upload_session.cpp:526-528, 600); OP_QUEUERANKING 走 0xC5 且载荷严格 12 字节 (c2c_messages.cpp:205-210), 接收侧宽松。

**aria2-next / eMule 标准**:aria2-next 把 OP_SENDINGPART_I64 发在 PROTO_EDONKEY 下 (Ed2kSharedResponder.cc:292-294), 而它自己的收包分派在 PROTO_EMULE 分支里没有 0xa2/0xa3 的 case (Ed2kCommand.cc:1603-1793 的 switch 落 default), 即无法接收真实 eMule 的 I64 块数据/块请求; OP_QUEUERANKING 也发在 PROTO_EDONKEY 下且只有 4 字节 (Ed2kSharedResponder.cc:262, ed2k_peer.cc:250-253) —— 在 eDonkey 命名空间 0x60 是 OP_ASKSHAREDFILESDIRANS, aMule 会 ReadString 失败并断连。use64BitOffsets_ 还按整个文件大小一次锁定 (Ed2kCommand.cc:257), 与 aMule 的逐包判定不符。

**后果**:无负面影响: 我方在 >4GiB 与排队应答这两处与 eMule/aMule 线格式一致, 能与真实 eMule 互通, 而参考实现在这两处会被真实 eMule 丢包/断连。此条仅用于说明差异已核对, 不需要改动。

**证据** — 我方 `src/share/upload_session.cpp:539` · 对方 `src/Ed2kSharedResponder.cc:292`

**修**:保持现状, 不要按 aria2-next 的写法改。

**复核笔记**:双向核对全部属实。我方: upload_session.cpp:526-528 large_offsets 逐包判定, :538-540 与 :600-603 按包选 0xC5/0xE3 与 SENDINGPART_I64/SENDINGPART, :568-580 压缩路径同款; c2c_connection.cpp:527 REQUESTPARTS_I64 走 eMule; c2c_messages.cpp:204-209 encode_queue_ranking = u16 rank + u32 0 + u32 0 + u16 0 = 12 字节, 且 upload_session.cpp:395-396 在 eMule 标记下发, 与 eMule SendRankingInfo 一致; 接收侧 decode_queue_ranking(c2c_messages.cpp:456-461)只读首个 u16、宽松。
aria2-next: Ed2kSharedResponder.cc:292-294 确实把 OP_SENDINGPART_I64 发在 PROTO_EDONKEY 下; handlePeerPacket(Ed2kCommand.cc:1603-1605)对 PROTO_EMULE 且非 COMPRESSEDPART 的包进入独立 switch, 该 switch 无 0xa2/0xa3 case, default: break 后 `return;`(:1793-1796), 不会 fallthrough 到下面的通用 switch -> 确实收不到真实 eMule 的 I64 块数据/块请求(注: 它自己发 REQUESTPARTS_I64 时用的是 PROTO_EMULE, 见 :1050-1052, 与收侧不自洽); Ed2kSharedResponder.cc:262-263 OP_QUEUERANKING 走 PROTO_EDONKEY + ed2k_peer.cc:250-253 createQueueRankPayload 只有 4 字节, 而 eDonkey 命名空间 0x60 是 OP_ASKSHAREDFILESDIRANS; use64BitOffsets_ 在构造函数按整文件 totalLength 一次锁定(Ed2kCommand.cc:257 与 :302 两个构造器, 引用的 :257 属实)。
结论: 不需要按参考实现改动, 保持现状正确。P3 维持。

## [P3 · flaw · confirmed] (framing-link) TCP 帧头不校验协议字节, 未知协议(如 0x00)帧被当正常包上交而非断连

**我方**:parse_header 只检查 size 范围(src/net/framing.cpp:14-23), assemble 对非 0xD4 协议一律原样通过(:24-38); Connection::recv 把未知协议 Packet 交给上层, 上层普遍只按 opcode 匹配(如 src/server/connection.cpp:123)。

**aria2-next / eMule 标准**:aria2-next 读到 protocol 不在 {0xE3,0xD4,0xC5} 即抛异常断开连接(src/Ed2kCommand.cc:1325-1331); eMule CEMSocket 同样断连。

**后果**:误连到非 eD2k 服务(HTTP 等)或对端流损坏时, 我方按对方字节流里碰巧合法的长度字段持续读最多 8MiB/帧的垃圾并空转匹配 opcode, 连接槽与流量被长期占用而不报错; 恶意对端可用未知协议帧无限喂食。

**证据** — 我方 `src/net/framing.cpp:14-23,24-38; src/server/connection.cpp:123` · 对方 `scratchpad/aria2-next/src/Ed2kCommand.cc:1325-1331`

**修**:parse_header 增加 protocol ∈ {0xE3,0xC5,0xD4} 白名单, 违例返回错误令调用方断连。

**复核笔记**:重读 src/net/framing.cpp:14-23: parse_header 只查 size∈(0,MAX_PACKET_SIZE](packet.hpp:16 = 8MiB), 无协议白名单; :24-38 assemble 仅对 proto::zlib 特殊处理, 其余协议原样通过, 属实。server/connection.cpp:123 pump_until 只按 opcode 匹配、未知包 continue 空转, 属实(peer 侧个别路径有协议检查如 inbound_listener.cpp:160, 但服务器 pump 与多数上层确实只看 opcode)。aria2-next Ed2kCommand.cc:1325-1331 对 protocol ∉ {0xE3,0xD4,0xE5...} 抛 DL_RETRY_EX 断开, 属实。误连非 eD2k 服务时按对方字节流碰巧的长度字段最多 8MiB/帧持续吞垃圾且不报错的推断由代码支持。P3/flaw 成立。

## [P3 · wrong · confirmed] (framing-link) UDP SERVER_DESC_RES 旧格式的 name/description 字段顺序读反

**我方**:旧格式分支先读 description 再读 name(src/server/udp_messages.cpp:113-115, 注释自称"desc 在前")。

**aria2-next / eMule 标准**:aria2-next 未实现 SERVER_DESC(其 UDP opcode 表无 0xA2/0xA3, src/ed2k_constants.h:47-53); 协议基准取 eMule/aMule ServerUDPSocket: 旧格式为 <name_len><name><desc_len><desc>, 读侧先 SetListName 后 SetDescription——name 在前。

**后果**:对只支持旧格式描述应答的服务器, 我方服务器列表里名称与描述互换显示; 不影响传输。

**证据** — 我方 `src/server/udp_messages.cpp:113-115` · 对方 `scratchpad/aria2-next/src/ed2k_constants.h:47-53`

**修**:旧格式分支交换两次 string16 的赋值目标(name 先)。

**复核笔记**:重读 src/server/udp_messages.cpp:113-116: 旧格式分支先 sd.description=r.string16() 再 sd.name=r.string16(), 注释自称"desc 在前", 属实; 本仓测试(udp_messages_test.cpp:180-184, udp_connection_test.cpp:406)只是固化了自家顺序, 不构成外部佐证。aria2-next 确未实现 SERVER_DESC(ed2k_constants.h UDP opcode 表 0x94..0x9e 无 0xA2/0xA3), 属实, 发现对此已如实声明并以 eMule/aMule 为基准。eMule UDPSocket/aMule ServerUDPSocket 的旧格式为 <name><desc>(aMule 源码注释即 "<name_len 2><name ...><desc_len 2><desc ...>", 读后 SetListName/SetDescription), 与 TCP SERVERIDENT 及 server.met 的 name(0x01) 先于 description(0x0B) 的一贯顺序一致——我方读反成立。仅影响显示, P3/wrong 恰当。

## [P3 · flaw · confirmed] (framing-link) 文件链接字段校验缺失: size 无上限且可为 0、数字段接受前缀解析、p= 坏项静默跳过导致 part hash 错位

**我方**:from_chars 不检查是否消费完整字段("123abc"→123, src/link/ed2k_link.cpp:26), size=0 与 2^64-1 均接受; p= 列表逐项 from_hex 失败即跳过该项继续(:32-33), 剩余 hash 相对 part 序号整体前移。

**aria2-next / eMule 标准**:aria2-next parseSize 强制 0 < size < 0x4000000000(256GiB, 与 eMule MAX_EMULE_FILE_SIZE 一致)(src/ed2k_link.cc:30,65-73); p= 任一项非 32 位 hex 即整链拒绝(:159-168, 83-89)。

**后果**:恶意/损坏链接携带天文 size 会驱动 part 数与位图分配(size/9.28MiB 个 part)造成内存放大; p= 中一个坏项使后续所有 part hash 对位错误, 若被采用会把好数据判坏进入重下循环。

**证据** — 我方 `src/link/ed2k_link.cpp:26,32-33` · 对方 `scratchpad/aria2-next/src/ed2k_link.cc:65-73,159-168`

**修**:size 校验 (0, 256GiB] 且 from_chars 指针须到段尾; p= 任一项非法则丢弃整个 p= 列表。

**复核笔记**:重读 ed2k_link.cpp:26: from_chars 只查 ec 不查消费指针("123abc"→123 通过), size=0 与 2^64-1 均接受, 属实; :32-33 p= 逐项 from_hex 失败 `if(x)` 静默跳过、后续 hash 相对 part 序号前移, 属实(当前 p= 全仓无消费者——见第 3 条——错位危害是"若被采用"的前瞻性表述, 发现已如此措辞)。aria2-next ed2k_link.cc:30(MAX=0x4000000000=256GiB)、:65-73 parseSize 强制 0<size<256GiB、:159-168+:83-89 p= 任一项非 32 hex 即抛异常拒绝整链, 属实。天文 size 驱动 part 数/位图分配的内存放大路径(part_file/block_allocator 按 size 分配)真实存在。P3/flaw 成立。

## [P3 · missing · confirmed] (framing-link) server.met 不支持 dynIP 服务器条目(ST_DYNIP 0x85), 域名型服务器沦为 0.0.0.0 死条目

**我方**:parse_server_met 的 tag 分支无 0x85/dynip 处理, ServerEntry 无 host 字段, 该 tag 落入 extra, 条目 IP 保持 0.0.0.0(src/metfile/server_met.cpp:38-48, include/ed2k/metfile/server_met.hpp:17-25)。

**aria2-next / eMule 标准**:aria2-next 读 SERVER_TAG_DYNIP(0x85)/"dynip", IP 为 0.0.0.0 时用域名替换 endpoint.host(src/ed2k_server.cc:34,150-153); eMule 同以 dynIP 优先解析。

**后果**:网上 server.met 中以动态域名发布的服务器(IP 字段常为占位)在我方永远连不上——只会去连 0.0.0.0。

**证据** — 我方 `src/metfile/server_met.cpp:38-48; include/ed2k/metfile/server_met.hpp:17-25` · 对方 `scratchpad/aria2-next/src/ed2k_server.cc:150-153`

**修**:ServerEntry 增加 dyn_host, 解析 0x85 tag, 连接前优先解析域名。

**复核笔记**:重读 src/metfile/server_met.cpp:38-48: tag 分支只有 Name/Description/MaxUsers/UdpFlags/UdpKey/UdpKeyIp/两个混淆端口, 无 0x85, 其余落 e.extra; include/ed2k/metfile/server_met.hpp:12-25: stag 无 DynIP 常量, ServerEntry 无 host/dyn_host 字段, IP 字段为占位时条目保持 0.0.0.0, 属实。aria2-next ed2k_server.cc:34(SERVER_TAG_DYNIP=0x85)与 :150-153(endpoint.host=="0.0.0.0" 时用 dynip 域名替换), 属实。连接路径只用 e.ip, 域名型条目永远连 0.0.0.0 的推断成立。P3/missing 成立。

## [P3 · flaw · confirmed] (framing-link) TCP GETSOURCES 对 >4GiB 文件不检查服务器 LARGEFILES 能力, 无条件发 64 位扩展载荷

**我方**:encode_get_sources 仅按 size 数值决定是否写 u32(0)+u64 扩展(src/server/messages.cpp:34-39), ServerConnection::get_sources 不看 LoginResult.flags 里的 LARGEFILES 位(src/server/connection.cpp:193-202)。

**aria2-next / eMule 标准**:aria2-next 在服务器未通告 SRV_TCPFLG_LARGEFILES 时直接放弃该请求并记日志(src/Ed2kCommand.cc:682-690); eMule 同样按服务器能力分流(TCP 侧), 我方仅 UDP 侧做了分流。

**后果**:对不支持大文件的老服务器, >4GiB 的 GETSOURCES 载荷里 size 字段为 0、尾部多 8 字节, 服务器按 size=0 查询或拒包, 该请求必然无源还可能被记为畸形客户端。

**证据** — 我方 `src/server/messages.cpp:34-39; src/server/connection.cpp:193-202` · 对方 `scratchpad/aria2-next/src/Ed2kCommand.cc:682-690`

**修**:get_sources 增加 flags 形参, 服务器无 LARGEFILES 时跳过该文件的取源(等价 aria2/eMule 行为)。

**复核笔记**:重读 src/server/messages.cpp:29-41: encode_get_sources 仅按 size>0xFFFFFFFF 决定写 u32(0)+u64, 无能力参数; src/server/connection.cpp:193-202: get_sources 不接收也不检查 LoginResult.flags(IDCHANGE flags 确实已在 :148 存入 LoginResult, 有料可查却未用), 属实。aria2-next Ed2kCommand.cc:678-690 queueGetSources: attrs->link.size>u32max 且 state->tcpFlags 无 SRV_TCPFLG_LARGEFILES(ed2k_constants.h:59 = 0x100) 时记日志并 return false 放弃请求, 属实。"仅 UDP 侧做了分流"与 udp_connection.cpp get_sources 带 udp_flags 形参按 EXT_GETSOURCES2 分流及提交 e6afdcf 一致。P3/flaw 成立。

## [P3 · flaw · adjusted] (hash-aich) >4GB 文件的 AICHANSWER 把 ident≤0xFFFF 的项放进 16 位段、其余放 32 位段(混段),而成熟实现按文件大小整包单段

**我方**:encode_aich_answer 逐项按 identifier 数值分段:≤0xFFFF 写 16 位段,否则写 32 位段(c2c_messages.cpp:735-751)——大文件的浅层路径 hash(ident 2、3 等)必然落入 16 位段,与深层叶的 32 位段并存

**aria2-next / eMule 标准**:aria2 按 use32BitIdent(文件大小 > uint32 max)整包决定:大文件写 count16=0 + 全部 32 位项,普通文件写全部 16 位项 + 尾 count32=0(Ed2kSharedFile.cc:206,224-231);eMule V2 packet 同此布局(IsLargeFile 整包切换)

**后果**:向 eMule 下载方服务 >4GB 文件的 ICH 恢复时,我方发出一种 eMule 生态从未出现过的混段包;按 eMule 大文件解析路径若不预期非零 16 位段则整包拒收,该 part 的 ICH 恢复失败,下载方退化为整 part 重下(对 ≤4GB 文件我方输出恰与 eMule 一致,不受影响)

**证据** — 我方 `src/peer/c2c_messages.cpp:735-751` · 对方 `aria2-next src/Ed2kSharedFile.cc:206,224-231`

**修**:以 file->size > 0xFFFFFFFF(或 eMule 的 OLD_MAX_EMULE_FILE_SIZE)整包决定 16/32 位段,另一段恒写 count=0

**复核笔记**:编码事实属实:c2c_messages.cpp:735-751 逐项按 identifier 数值分段,>4GB 文件浅层 ident 落 16 位段与深层 32 位段并存;aria2-next Ed2kSharedFile.cc:206,224-231 确按 use32BitIdent 整包单段。但 impact 被夸大:我亲自核了 aria2-next 自己的解析器 ed2k_aich.cc:263-294——16 位段与 32 位段是先后顺序读取,largeFile=true 时两段非零并存完全被接受(buildAichRecoverySet 亦按 ident 查表,不关心来源段),eMule/aMule 的 ReadRecoveryData 同样是顺序读两段、按 ident 入树,'整包拒收'在两个被引用的参考实现上都不会发生(finding 自己也只是'若不预期'的假设语气)。实际风险仅剩假想的严格第三方解析器,属非常规但可互通的 wire 输出。降为 P3,kind 维持 flaw。

## [P3 · flaw · confirmed] (hash-aich) decode_aich_answer 强制要求尾部 count32 字段在场,V1 形态(仅 16 位段、无尾零)的 recovery 包被整包拒收

**我方**:读完 16 位段后无条件 r.u16() 读 count32,缺失即 buffer_underflow 整包丢弃(c2c_messages.cpp:776-781)

**aria2-next / eMule 标准**:aria2 把 32 位段视为可选:`if (offset < payload.size())` 才读(ed2k_aich.cc:277);eMule 读取端同样按剩余字节判断是否有第二段

**后果**:与只发 V1 AICH 包的老客户端(大文件支持之前的 eMule/衍生版)互通时,其合法 recovery 数据被拒,ICH 失效退化为整 part 重下;现网此类客户端稀少故仅 P3

**证据** — 我方 `src/peer/c2c_messages.cpp:776-781` · 对方 `aria2-next src/ed2k_aich.cc:277-294`

**修**:count32 改为“载荷仍有 ≥2 字节才读”,否则视为 0

**复核笔记**:重读 c2c_messages.cpp:776-781:读完 16 位段后无条件 r.u16() 读 count32,载荷不足即 r.ok()==false → buffer_underflow 整包丢弃,属实。aria2-next ed2k_aich.cc:277 `if (offset < payload.size())` 才读第二段,可选语义属实。现代 eMule/aMule/aria2 发包都带尾零(aria2 编码端 :229-231 恒补 packUInt16(0)),仅史前 V1 客户端受影响,P3/flaw 定级恰当。

## [P3 · flaw · confirmed] (hash-aich) ed2k 链接 h= 的 base32 解码只认大写,小写 AICH root 被静默丢弃

**我方**:b32val 仅匹配大写字母表(core/hash.cpp:25-26),from_base32 遇小写即 invalid_base32;链接解析 `if(a) f.aich=*a` 失败无声跳过(ed2k_link.cpp:30)

**aria2-next / eMule 标准**:aria2 parseAichHash 先 util::toUpper 再解码,长度不符抛错而非静默(ed2k_link.cc:98-106)

**后果**:从把 URL 统一转小写的站点/工具拿到的 ed2k 链接:AICH root 悄悄丢失,下载失去 AICH 逐块校验(及未来 ICH)能力,用户无任何提示

**证据** — 我方 `src/core/hash.cpp:25-26,35-41; src/link/ed2k_link.cpp:30` · 对方 `aria2-next src/ed2k_link.cc:98-106`

**修**:from_base32 前统一 toupper(或 b32val 同时匹配小写)

**复核笔记**:重读 core/hash.cpp:25-26:B32 表仅大写,b32val 线性匹配,小写返回 -1;from_base32(:35-41) 遇 -1 即 invalid_base32。ed2k_link.cpp:30:`if(a) f.aich=*a` 失败静默跳过,链接照常解析成功、用户无感。aria2-next ed2k_link.cc:98-106:util::toUpper 后解码,长度不符抛 DL_ABORT_EX。P3/flaw 成立。

## [P3 · flaw · confirmed] (hash-aich) 对单 part 文件的 OP_HASHSETREQUEST 回 count=1(内容为 file_hash),成熟实现回 count=0 或不答

**我方**:HASHSETREQUEST 分支只在 part_hashes 为空时沉默,否则原样发 part_hashes——单 part 文件的 part_hashes={file_hash}(hash_file 产物),发 count=1(upload_session.cpp:478-481; ed2k_hasher.cpp:10-19)

**aria2-next / eMule 标准**:aria2 对 hashSetPartCount==0 的文件回空 hashset(count=0)(Ed2kSharedFile.cc:148-153);aMule GetHashCount()==0 时不发(我方 download.cpp:634-635 注释亦承认此语义)

**后果**:误发 hashset 请求的对端(eMule 期望 count==ED2KPartHashCount==0)收到 count=1 会判 hashset 无效丢弃并可能重复请求;仅影响本就异常的请求方,故 P3

**证据** — 我方 `src/share/upload_session.cpp:478-481; src/hash/ed2k_hasher.cpp:10-19` · 对方 `aria2-next src/Ed2kSharedFile.cc:148-153`

**修**:size<=PARTSIZE(hashSetPartCount==0)时回 count=0 或沉默

**复核笔记**:重读 upload_session.cpp:478-481:仅 part_hashes.empty() 时沉默,否则原样发;ed2k_hasher.cpp:10-19 确认 size<CHUNK_SIZE 的文件 part_hashes={MD4(全文件)}=1 项(size==PART_SIZE 的 Red 变体 2 项反而是协议正确的,不在本条范围)。aria2-next Ed2kSharedFile.cc:148-153 hashSetPartCount==0 → 空 hashset(count=0);我方 download.cpp:634-635 注释自认 aMule GetHashCount()==0 不发。仅影响本就异常的请求方,P3/flaw 定级恰当。

## [P3 · divergent-ok · confirmed] (hash-aich) AICH 用作全量逐块前置校验而非 eMule 的失败后恢复(ICH)——行为更强但每 part 多一次 RTT

**我方**:链接带 h= 且源协商通过时,每个 part 首块前拉一次 OP_AICHREQUEST(有 part 级缓存),每块写盘前 verify_block(download.cpp:1648-1655,1786-1823)

**aria2-next / eMule 标准**:eMule/aria2 仅在 part 级 MD4 失败后才请求 recovery data 用于保留好块(Ed2kPeerTransfer.cc:133-168);正常路径零 AICH 流量

**后果**:正常无损坏下载每 part 多 1 次往返 + ~1-2KB(53×22B)流量,换来坏块在 180KB 粒度即时发现(eMule 要等 9.28MB 组装完)。受信 root 来自链接、逐块先验后写,密码学上不弱于标准做法;代价已被 part 级 proof 缓存压到最低,属合理分歧

**证据** — 我方 `src/download/download.cpp:1648-1655,1786-1823` · 对方 `aria2-next src/Ed2kPeerTransfer.cc:133-168`

**修**:无需改;若要省往返可仅对曾出过坏块的源开启前置校验

**复核笔记**:重读 download.cpp:1648-1656(aich_proof_cache 按 part 缓存,一 part 一次 request_aich_proof)与 :1784-1828(每块写盘前 verify_block,失败 requeue/重试);aria2-next Ed2kPeerTransfer.cc:129-179 仅在 verifyPiece 失败后 applyAichRecovery,正常路径零 recovery 流量,属实。受信 root 来自链接 h=、先验后写,密码学上不弱于标准做法;53×22B≈1.2KB/part 的开销估算合理。divergent-ok/P3 定性准确。

## [P3 · flaw · confirmed] (kad) KADEMLIA2_REQ 首字节写的是"要几个联系人"而不是 eMule 定义的搜索类型

**我方**:encode_kad2_req 把调用方给的 count(全部调用点都传 KBucket::capacity=10)写进首字节;应答侧则把首字节当 count 用,并 min 到 10。

**aria2-next / eMule 标准**:eMule/aMule 的首字节是搜索类型常量:KADEMLIA_FIND_NODE=0x0b、KADEMLIA_FIND_VALUE=0x02、KADEMLIA_STORE=0x04,同时兼作"要几个联系人";aria2-next 明确按用途选常量(keyword/source lookup 用 KAD_FIND_VALUE,refresh 用 KAD_FIND_NODE)。

**后果**:我们发出的 0x0A 不是任何已定义的搜索类型。eMule/aMule 侧只校验 type!=0 后当计数用,所以实际可互通;但对会按枚举校验类型的第三方实现(以及未来 eMule 收紧校验时)我们的 KADEMLIA2_REQ 会被整体丢弃,查找腿直接归零。

**证据** — 我方 `src/kad/messages.cpp:326-332;src/kad/network.cpp:372,649,745` · 对方 `aria2-next/src/ed2k_constants.h:129-131;aria2-next/src/Ed2kKadCommand.cc:557-566;_refs/amule/src/kademlia/kademlia/Search.cpp:1104-1129,1324-1337`

**修**:按查找用途发 0x0b / 0x02 / 0x04,不要发任意计数值。

**复核笔记**:属实。encode_kad2_req(messages.cpp:326-332)写 count & 0x1F;四个调用点(network.cpp:502/649/745/831,原文列的 372 是 request_closest 自身的发送处)一律传 KBucket::capacity=10 → 首字节 0x0A;应答侧 decode_kad2_req 把它当 count(342)并 min 到 10(network.cpp:1050)。theirs 核实无误:aria2-next ed2k_constants.h:129-131 定义 KAD_FIND_VALUE=0x02/KAD_STORE=0x04/KAD_FIND_NODE=0x0b,queueTraversalActions(Ed2kKadCommand.cc:557-566)按 traversal kind 选常量。finding 自己已如实指出"实际可互通"——我另外核实了 aria2-next 自己的应答侧也只校验 (searchType & 0x1f) != 0(Ed2kKadCommand.cc:1039-1042),即它同样会接受 0x0A,与结论一致。P3/flaw 成立,不必上调。

## [P3 · divergent-ok · confirmed] (kad) 关键字 target 的字节序:我方与 eMule 一致,aria2-next 是错的

**我方**:keyword_id 取 MD4(小写关键字) 得到 KadID(内部保存规范大端字节),write_kad_id 上线时统一做 4×4 字节块内翻转,与 aMule 的 KadGetKeywordHash + SetValueBE + WriteUInt128(逐 32 位块小端写) 完全一致。

**aria2-next / eMule 标准**:aria2-next 的 createKadKeywordTarget 直接把 md4Digest 的原始字节当 targetId 写上线,漏掉了 ed2kHashToKadId 的块内翻转——而它在文件 ID 上是做了这个转换的(Ed2kKadCommand.cc:611),属于自身不一致的缺陷:它的关键字查询会落到一个与 eMule 完全不同的 Kad 地址,永远查不到 eMule 发布的关键字条目。

**后果**:我方按 eMule 标准发的关键字 target 能命中 eMule/aMule 的索引节点;若照抄 aria2-next 反而会把关键字搜索打到错误的 Kad 地址,结果恒为空。

**证据** — 我方 `src/kad/keywords.cpp:51-61;src/kad/messages.cpp:115-118;src/kad/kad_id.cpp:82-93` · 对方 `aria2-next/src/ed2k_search.cc:233-240;_refs/amule/src/kademlia/kademlia/Kademlia.cpp:500-516`

**修**:保持现状,不要向 aria2-next 对齐。

**复核笔记**:属实。我方 keyword_id(keywords.cpp:51-61)对小写关键字取 ed2k hash 的 file_hash(单块即 MD4),write_kad_id(messages.cpp:117-120,原引 115-118 略有漂移)统一走 kad_id_to_uint128_wire(kad_id.cpp:82-93)做 4×4 字节块内翻转,等价于按 32 位块小端上线,与 eMule WriteUInt128 语义一致。aria2-next 的缺陷已核实:createKadKeywordTarget(ed2k_search.cc:233-240)直接 `return md4Digest(keyword)`,而它在文件 ID 上明确调用了 ed2kHashToKadId(Ed2kKadCommand.cc:611,该函数 ed2k_kad.cc:257-269 正是 4×4 块内翻转),确属自身不一致。divergent-ok/P3 与 "保持现状" 的处置正确。

## [P3 · flaw · confirmed] (policy-sources) 握手/连接阶段的 timed_out 被并入 asked_for_file 档吃 600s 退避, 未发过文件请求也按防封禁节律等待

**我方**:asked_for_file 判据只看错误码(upload_queued/timed_out/connection_closed), 不区分失败发生在 SETREQFILEID/STARTUPLOADREQ 之前还是之后 (download.cpp:2587-2591); connect 后 HELLO 无应答这类根本没发过文件请求的超时也退避 max(5s,600s)=600s, 而此时账本预留已按『未发出』原样归还(相位未推进)

**aria2-next / eMule 标准**:aria2-next 对所有 DlRetryEx 一视同仁按 retryWait*min(failCount,6) 短退避递增 (Ed2kCommand.cc:600-622, Ed2kAttribute.cc:1010-1029), 不存在与文件请求节律绑定的 600s 硬档——防封禁节律只该约束真正发出过文件请求的重连

**后果**:真实网络上大量对端在握手阶段静默超时; 每个这类源要多等 590s+ 才复试, 源池小的任务起步和恢复速度被无谓拖慢(账本本可立即放行)

**证据** — 我方 `src/download/download.cpp:2587-2591` · 对方 `src/Ed2kCommand.cc:600-622`

**修**:退避分档改按『本次会话是否已 commit 文件请求相位』判定, 未 commit 的超时走短退避

**复核笔记**:重读 download.cpp:2587-2591: asked_for_file 判据纯看错误码(upload_queued/timed_out/connection_closed), 不看失败相位; setup_source_phase 的 handshake 超时经 pump_until(c2c_connection.cpp:369)返回 timed_out, 会被同样归入 600s 档, 而 commit_file_request 在 2118(STARTUPLOADREQ 前)才发生, 2493 的 reservation 对 setup 失败按未发出归还——『账本已放行但退避仍按 600s』属实。aria2-next Ed2kCommand.cc:600-622 对所有 DlRetryEx 统一 markEd2kPeerFailure(retryWait*min(failCount,6), Ed2kAttribute.cc:1010-1029), 无 600s 硬档, 引用属实。一处细节: SETREQFILEID 已发出但应答超时的场景对端确实收到过文件请求, fix_hint 按『commit 相位』分档时需把 commit 点前移到 SETREQFILEID 发出处, 否则有误伤防封禁的边角——不影响发现本身成立。P3/flaw 成立。

## [P3 · divergent-ok · confirmed] (policy-sources) 收到 QUEUERANKING 后保持 TCP 被动等 ACCEPTUPLOADREQ(对照收到即断连)

**我方**:queue_wait_phase 抱着原连接等 ACCEPTUPLOADREQ/新排名, 存活上限 30min, 对端断开才转 UDP 保活+周期重拨 (download.cpp:1929-2046, 2080-2110); 排队期间已交还并发名额

**aria2-next / eMule 标准**:aria2-next 收到 OP_QUEUERANK(ING) 即 state=DONE 关闭连接, 排队位置完全交给 1300s 周期的无连接 UDP reask (Ed2kCommand.cc:1923-1936, ed2k_policy.h:34, Ed2kKadCommand.cc:647-661)

**后果**:无害且略优: 对端若在 40s 空闲窗口内发槽可在原连接上零延迟接受(engine-to-engine 场景实测依赖此路径); 对端断开后行为与对照收敛一致。唯一代价是每个排队源多挂一个空闲 socket 至对端断开

**证据** — 我方 `src/download/download.cpp:1929-2046` · 对方 `src/Ed2kCommand.cc:1923-1936`

**复核笔记**:重读 download.cpp:1929-2046 queue_wait_phase(kQueueWaitMax=30min@805, 任何 inbound 刷新)与 2080-2110 queued_wait(进入排队即 slot->release 交还名额, note_queued_source 登记常驻 UDP 保活, 断开后由 queued_reask_supervisor 2796-2829 以 600s 周期维持+worker 周期重拨)。aria2-next Ed2kCommand.cc:1923-1936 收到 QUEUERANK(ING) 即 state_=DONE 断连, 排队全交 1300s UDP reask(ed2k_policy.h:34, Ed2kKadCommand.cc:647-661), 引用属实。『对端不断开时原连接零延迟收槽』确为净优势; 唯一保留意见: 『对端断开后与对照收敛一致』仅就 UDP 保活腿成立, 回连收槽那半边的缺口已由第 1 条(P0)单独覆盖, 不构成本条降级理由。divergent-ok/P3 成立。

## [P3 · missing · confirmed] (server-tcp) OP_CALLBACK_FAIL(0x36) 完全未定义/未处理, LowID 回调失败只能烧满超时

**我方**:opcodes.hpp:7-25 无 0x36; pump_until 将其当未知 opcode 静默跳过(connection.cpp:132-133); download.cpp LowID 路径 callback_request 后无条件 accept_peer 等满 timeout(download.cpp:1494-1527, 生产 30s)。

**aria2-next / eMule 标准**:aria2-next 处理 OP_CALLBACK_FAIL: 读 clientId、markEd2kCallbackFailed、从 pending 队列剔除(Ed2kCommand.cc:1518-1532)。

**后果**:被请求回调的 LowID 源已离线时, 服务器立刻发 0x36 告知, 我方却每个这类源都白等 30s 的 accept——源多为陈旧 LowID 的任务上, worker 轮转被成倍拖慢。

**证据** — 我方 `include/ed2k/server/opcodes.hpp:7-25; src/download/download.cpp:1494-1527` · 对方 `Ed2kCommand.cc:1518-1532`

**修**:定义 0x36, pump/事件层解析 clientId 并通知等待该 id 的 accept_peer waiter 快速失败。

**复核笔记**:opcodes.hpp:7-25 确无 0x36; pump_until 对未知 opcode 静默跳过(connection.cpp:132-133); download.cpp:1493-1527 属实: callback_request 只投递不等应答(1503-1504 注释自证), 随后 accept_peer 裸等 timeout(注释明言生产 30s)。aria2 侧属实: ed2k_constants.h:41 OP_CALLBACK_FAIL=0x36, Ed2kCommand.cc:1518-1532 读 clientId+markEd2kCallbackFailed+剔除 pending。P3/missing 成立。

## [P3 · flaw · confirmed] (server-tcp) 搜索数值约束把 u64 直接截断成 u32, 不支持 0x08 64 位数值项

**我方**:SizeAtLeast/SizeAtMost 写 0x03 + static_cast<uint32_t>(s.bytes)(search_query.cpp:15-18), 5GiB 被截成 1GiB。

**aria2-next / eMule 标准**:aria2-next: 值 >u32max 且服务器支持 64 位时发 0x08+u64, 否则 clamp 到 u32max 而非取模截断(ed2k_search.cc:62-78); eMule ED2Kv2 同样用 0x08。

**后果**:用户搜索 "大小≥5GiB" 实际发出 "≥1GiB"(噪声结果), "大小≤5GiB" 实际发出 "≤1GiB"(漏掉 1-5GiB 的全部合法结果)。

**证据** — 我方 `src/server/search_query.cpp:15-18` · 对方 `ed2k_search.cc:62-78`

**修**:值超 u32 时发 0x08+u64(需通告 NEWTAGS/LARGEFILES), 或至少 clamp 到 0xFFFFFFFF。

**复核笔记**:search_query.cpp:15-18 属实: SizeAtLeast/SizeAtMost 均 w.u8(0x03)+static_cast<uint32_t>(s.bytes), 模 2^32 截断(5GiB=0x140000000→0x40000000=1GiB), 无 clamp 无 0x08。aria2 侧属实: ed2k_search.cc:66-74 值 >u32max 且 supports64Bit 时发 0x08+packUInt64, 否则 std::min clamp 到 u32max。影响描述(≥5GiB 变 ≥1GiB, ≤5GiB 变 ≤1GiB)数学正确。P3/flaw 成立。

## [P3 · missing · confirmed] (server-tcp) OP_SEARCHRESULT 尾部 more-results 字节被丢弃

**我方**:decode_search_result 读 count 个条目后直接返回, 不读也不暴露尾部 1 字节 moreResultsAvailable(messages.cpp:119-148)。

**aria2-next / eMule 标准**:aria2-next 解析尾字节为 result.moreResults 并透传给上层/RPC(ed2k_search.cc:205-208)。

**后果**:上层(UI/CLI)无法得知还有下一页, 只能盲发 QUERYMORERESULTS——对无更多结果的服务器可能换来 OP_REJECT, 又踩中上文 REJECT 误判问题。

**证据** — 我方 `src/server/messages.cpp:119-148` · 对方 `ed2k_search.cc:205-208`

**修**:解析尾字节, 在返回类型上加 more_results 字段。

**复核笔记**:messages.cpp:119-148 属实: 读 count 个条目后直接 return out, 尾部字节不读不暴露, 返回类型 vector<SearchResultItem> 也无处承载该标志。aria2 侧属实: ed2k_search.cc:205-208 解析尾字节为 result.moreResults 并经 Ed2kCommand.cc:1550-1551 透传 addEd2kSearchResults。与 REJECT 误判的联动(盲发 QUERYMORERESULTS 换来 REJECT)也与 finding 7 一致。P3/missing 成立。

## [P3 · missing · confirmed] (server-tcp) 登录不发 CT_EMULE_VERSION(0xFB) tag

**我方**:encode_login 只发 CT_NAME/CT_VERSION/CT_SERVER_FLAGS 三个 tag(messages.cpp:20-25)。

**aria2-next / eMule 标准**:aria2-next 发 4 个 tag, 含 0xfb = (1<<24)|(1<<17)|(1<<7)(ed2k_server.cc:216-221); eMule/aMule 标准登录同发 0xFB。

**后果**:服务器无法识别 eMule 兼容版本; 部分服务器按客户端版本做统计/兼容分流, 我方被归为最低档老客户端, 与 finding 2 叠加放大降级。

**证据** — 我方 `src/server/messages.cpp:20-25` · 对方 `ed2k_server.cc:216-221`

**修**:追加 u32 tag 0xFB, 值按 eMule 版式 (compat<<24)|(maj<<17)|(min<<10)|(upd<<7)。

**复核笔记**:messages.cpp:20-25 属实: 只 push CT_NAME/CT_VERSION/CT_SERVER_FLAGS 三个 tag。aria2 侧属实: ed2k_server.cc:216-221 发 4 个 tag, 第 4 个为 createUInt32Tag(0xfb, (1<<24)|(1<<17)|(1<<7))。影响描述(版本识别/兼容分流)措辞谨慎无夸大。P3/missing 成立。

## [P3 · missing · confirmed] (server-tcp) 无 OP_GETSOURCES_OBFU(0x23)/OP_FOUNDSOURCES_OBFU(0x44) 支持

**我方**:opcodes.hpp 无 0x23/0x44; get_sources 恒发 0x19, 应答按 0x42 纯 ip/port 解析。

**aria2-next / eMule 标准**:aria2-next 在服务器通告 SRV_TCPFLG_TCPOBFUSCATION 时发 OP_GETSOURCES_OBFU(Ed2kCommand.cc:691-696), 解析 0x44 中每源的 cryptOptions+userHash(ed2k_server.cc:400-415)。

**后果**:拿不到源的加密选项与 userhash: 对"要求混淆"的对端, 我方首次明文直连被对方拒绝后才能退避, 而不是像 aria2 一样第一跳就按 cryptOptions 走混淆——稀有源上多浪费一轮连接甚至永远连不上 require-crypt 源。

**证据** — 我方 `include/ed2k/server/opcodes.hpp:7-25; src/server/connection.cpp:193-202` · 对方 `ed2k_constants.h:36,46; Ed2kCommand.cc:691-696; ed2k_server.cc:400-415`

**修**:存下 IDCHANGE tcpFlags; 支持混淆的服务器发 0x23, 解析 0x44 的 cryptOptions/userHash 并注入 peer 连接策略。

**复核笔记**:opcodes.hpp:7-25 确无 0x23/0x44, get_sources 恒发 op::GETSOURCES=0x19(connection.cpp:196)且按 0x42 纯 id/port 解析(messages.cpp:149-160)。aria2 侧属实: ed2k_constants.h:36/46 定义两 opcode; Ed2kCommand.cc:691-696 按 tcpFlags&TCPOBFUSCATION 选发 0x23; ed2k_server.cc:400-408 解析每源 cryptOptions+条件 userHash。P3/missing 成立。

## [P3 · flaw · confirmed] (server-tcp) 登录窗口内的 OP_SERVERMESSAGE 被静默丢弃(订阅发生在 connect_and_login 之后)

**我方**:dispatch_push 在 sinks 为空时直接 return(connection.cpp:96); Session 在 connect_and_login 返回后才 on_event 订阅(session.cpp:1473), 登录期 pump_until 跳过的 SERVERMESSAGE 无人接收。

**aria2-next / eMule 标准**:aria2-next 任意阶段收到 OP_SERVERMESSAGE 都记录并存入 serverState.lastMessage(Ed2kCommand.cc:1561-1569)。

**后果**:服务器拒绝登录前发的原因文本("server full"/"banned"/版本要求)全部丢失, 用户只看到 timed_out/connection_closed, 无从排障。

**证据** — 我方 `src/server/connection.cpp:96, 137-150; src/session/session.cpp:1473` · 对方 `Ed2kCommand.cc:1561-1569`

**修**:connect_and_login 期间缓存推送消息到 LoginResult, 或允许在 connect 前订阅。

**复核笔记**:connection.cpp:96 属实: dispatch_push 在 sinks 为空时直接 return; connect_and_login(137-150) 的 pump_until(IDCHANGE) 会 dispatch 推送(127-128)但此时无订阅者; Session 订阅在 login_with_rotation 返回之后(session.cpp:1478, 发现引用 1473 差 5 行不影响结论), CLI 路径同样先登录后用。aria2 侧属实: Ed2kCommand.cc:1561-1569 任意阶段记录并 updateEd2kServerMessage。P3/flaw 成立。

## [P3 · missing · confirmed] (server-tcp) IDCHANGE 扩展字段(服务器回报的我方公网 IP/混淆端口)未解析, 而会话另一头用 0.0.0.0 占位自身 IP

**我方**:decode_id_change 只读 id+flags, 其余字节丢弃(messages.cpp:61-67); session 建 Kad 查询节点时 opts.ip 用 0.0.0.0 占位并注释"本地公网 IP 未知"(session.cpp:817)。

**aria2-next / eMule 标准**:aria2-next 解析 auxPort、payload>=20 时的 reportedIp(>0xffffff 才采纳)与 tcpObfuscationPort, 并用 reportedIp 补全自身地址(ed2k_server.cc:449-465)。

**后果**:我方 LowID 时本可从 IDCHANGE 的 reportedIp 学到自己的公网 IP 用于 Kad/SX 自报, 现在恒报 0.0.0.0, 对端收到的我方联系信息不可用, 降低他人把我们计入源的概率。

**证据** — 我方 `src/server/messages.cpp:61-67; src/session/session.cpp:817` · 对方 `ed2k_server.cc:449-465`

**修**:IdChange 增加 aux_port/reported_ip/obf_port 可选字段, session 把 reported_ip 回填为本机公网 IP。

**复核笔记**:messages.cpp:61-67 属实: decode_id_change 只读 id+可选 flags, 其余字节丢弃; session.cpp:817 属实: Kad 查询节点 opts.ip 用 0.0.0.0 占位且注释自认"本地公网 IP 未知"。aria2 侧属实: ed2k_server.cc:437-469 parseServerIdChangePayload 依 payload 长度解析 auxPort(>=12)、reportedIp(>=20 且 >0xffffff 才采纳)、tcpObfuscationPort, 并在 highId 时用 clientId 兜底补全自身地址。P3/missing 成立。

## [P3 · flaw · unverified] (server-udp) UDP 取源冷却记账分裂(Session 表 vs 每次 dl.run 的新表)且不持久,任务启动/恢复时同一服务器在 <1300s 内被重复询问

**我方**:Session::Impl::udp_source_polls 按(hash×服务器)记账(session.cpp:384-445,779),但 dl.run 的 supervisor 用协程帧内的全新 udp_last_poll 表,"表未命中=立即到期"(download.cpp:2859-2864,2920-2924),首轮(180s 后)即把刚被 Session 问过的 20 台全部重问;进程重启后两张表都归零

**aria2-next / eMule 标准**:aria2-next 单一 lastUdpSourceRequestTime 挂在每下载×每服务器的 ServerState 上(Ed2kAttribute.cc:1242-1251),并随控制文件持久化(ed2k_server.cc:630,686),重启后节律延续

**后果**:每次任务开始/pause-resume/进程重启,每台服务器都会在远小于 1300s 的间隔内收到两次同文件 GLOBGETSOURCES;单任务是 2 倍突发,多任务反复重启场景逐步逼近其注释里自述要防的 eserver 洪泛阈值

**证据** — 我方 `src/session/session.cpp:384-445,779; src/download/download.cpp:2859-2864,2920-2924` · 对方 `aria2-next src/Ed2kAttribute.cc:1242-1251; src/ed2k_server.cc:630,686`

**修**:把(hash×服务器)冷却表统一放在 Session::Impl 一份,经 provider 传给 supervisor(或 provider 直接只返回 due 集合),并考虑随 .part.met/会话状态持久化

## [P3 · flaw · unverified] (server-udp) pump_until 把任何解析失败的数据报当成致命错误终止整个在途请求,而非跳过继续等

**我方**:来自目标端点的数据报若 parse_udp_datagram 失败(<2 字节、或 0xD4/0xE5 载荷 zlib inflate 失败)直接 co_return error,丢弃本轮请求(udp_connection.cpp:138-139;udp_framing.cpp:23-25)

**aria2-next / eMule 标准**:aria2-next receivePackets 对头部不合法/长度不符的数据报 continue 跳过,继续等真正的应答(Ed2kKadCommand.cc:788-797)

**后果**:服务器在真应答之前发来任何畸形包/无法解压的 0xD4 包(或第三方向该 4 元组伪造一个 1 字节包),整个 get_sources/server_status 立即失败,该服务器该轮 0 源,要等 1300s 后的下一轮才重试

**证据** — 我方 `src/server/udp_connection.cpp:138-139; src/net/udp_framing.cpp:23-25` · 对方 `aria2-next src/Ed2kKadCommand.cc:788-797`

**修**:pump_until 内 parse/inflate 失败改为 continue(保留端点过滤),只把 socket 级错误与超时当作终止条件

## [P3 · flaw · confirmed] (server-udp) 应答等待窗硬上限 2s 且 socket 用完即弃,迟到应答永久丢失;失败服务器无退避

**我方**:单台超时 min(per_server_timeout,2s)(session.cpp:156-158;download.cpp:853),每轮每台新建 ephemeral UdpServerConnection、co_await 返回即 close(session.cpp:195-197);对恒不应答的服务器没有 failCount/nextRetryTime,每轮照发照等

**aria2-next / eMule 标准**:aria2-next 常驻单 socket fire-and-forget,应答无论多迟到都被 receivePackets 处理并入(Ed2kKadCommand.cc:749-823,890-913);失败服务器有 retryDue 退避门(ed2k_policy.cc:108-111,294)

**后果**:RTT/服务器处理 >2s(跨洲链路、服务器高载、首包丢失)的 GLOBFOUNDSOURCES 全部被扔掉,该轮 0 源、1300s 后才有下一次机会,aria2/eMule 同场景能收到;恒死服务器让每轮 barrier 都烧满 2s 且永不被降频

**证据** — 我方 `src/session/session.cpp:156-158,195-197; src/download/download.cpp:853,2291-2297` · 对方 `aria2-next src/Ed2kKadCommand.cc:749-823,890-913; src/ed2k_policy.cc:108-111,291-302`

**修**:至少给恒超时的服务器记失败数并指数退避;中期把 UDP 取源改成常驻 socket 的 fire-and-forget(其代码注释已自认这是更正确形态)

**复核笔记**:重读 session.cpp:156-158(min(per_server_timeout,2s),注释含实测标定)、194-197(每台每轮新建 UdpServerConnection,co_await 返回即 close,socket 随之丢弃)、download.cpp:853(supervisor 腿同 2s)、2291-2297(barrier 等齐全部令牌,恒死服务器每轮烧满 2s)。我方无任何 failCount/nextRetryTime 类记账(udp_source_polls 只是统一冷却,对死活服务器同节律)。aria2 侧核实:常驻 socket fire-and-forget,GLOBFOUNDSOURCES 无论何时到达都在 receivePackets→handleEd2kUdpPacket:890-913 并入;retryDue(ed2k_policy.cc:108-111)在 serverUdpSourceRequestDue:294 参与判 due,退避由 updateEd2kServerFailure(Ed2kAttribute.cc:1277-1292,failCount 线性乘数)驱动。小注:aria2 的退避由 TCP 失败喂数,纯 UDP 不应答的服务器它也照发——但 fire-and-forget 无 2s barrier 代价,对比结论仍成立。P3/flaw 恰当。

## [P3 · flaw · unverified] (server-udp) global_search 无视 udp_flags 恒发 OP_GLOBSEARCHREQ2(0x92),不按能力位在 REQ3/REQ2/REQ 间分流

**我方**:UdpServerConnection::global_search 硬编码 opcode=GLOBSEARCHREQ2(udp_connection.cpp:168),接口不收 udp_flags

**aria2-next / eMule 标准**:aria2-next 未实现 UDP 全局搜索(ed2k_constants.h:47-53 无任何 GLOBSEARCH 常量);eMule 按 flags 分流:LARGEFILES→REQ3(0x90,带 64 位 size),EXT_GETFILES/NEWTAGS→REQ2(0x92),否则老版 REQ(0x98)

**后果**:不支持扩展搜索格式的老服务器对 0x92 静默不答,该台全局搜索恒 0 结果;>4GiB 文件的搜索结果需 REQ3 才能正确表达 size。当前仅 CLI/库级功能、引擎下载主流程未用,故降为 P3

**证据** — 我方 `src/server/udp_connection.cpp:166-173; include/ed2k/server/udp_connection.hpp:60-61` · 对方 `aria2-next src/ed2k_constants.h:47-53(无 GLOBSEARCH*,参考侧缺位;分流标准来自 eMule)`

**修**:global_search 增加 udp_flags 形参,按 eMule 规则选 0x90/0x92/0x98

## [P3 · divergent-ok · unverified] (server-udp) LARGEFILES 有而 EXT_GETSOURCES2 无的服务器,对 >4GiB 文件照发老版 0x9A 裸 hash —— 与 aria2 分歧但与 eMule 一致

**我方**:get_sources 大文件门只查 LARGEFILES,EXT2 缺失时退回 GLOBGETSOURCES(0x9A,裸 hash16,索引本就按 hash 查)(udp_connection.cpp:179-200);flags==0(未知)时小文件发 0x9A、大文件发 0x94(udp_connection.cpp:190-191)

**aria2-next / eMule 标准**:aria2-next supportsUdpFileSize 要求大文件必须 EXT_GETSOURCES2+LARGEFILES 双满足、小文件也要 EXT_GETSOURCES|EXT_GETSOURCES2 非零且仅问已 TCP 握手的服务器(ed2k_policy.cc:119-127,294-296)——比 eMule 严;eMule DownloadQueue::SendNextUDPPacket 大文件只查 SupportsLargeFilesUDP,不支持 GETSOURCES2 时载荷仍是裸 hash,未知 flags 的服务器照发 0x9A

**后果**:无害且更优:这类服务器我方能拿到大文件源、未知服务器也能取源,aria2 直接放弃这些腿;唯一副作用(flags==0 大文件盲发 0x94)已并入发现 1

**证据** — 我方 `src/server/udp_connection.cpp:179-200` · 对方 `aria2-next src/ed2k_policy.cc:119-127,291-302`

## [P3 · flaw · adjusted] (upload-share) HASHSETREQUEST 对 part_hashes 为空的文件静默不答

**我方**:file->part_hashes.empty() 时直接成功返回、不发任何包(upload_session.cpp:478-479)

**aria2-next / eMule 标准**:aria2-next 对 hashSetPartCount==0 回 count=0 的 HASHSETANSWER(Ed2kSharedFile.cc:145-153);eMule 亦总是作答

**后果**:对单 part(<9.28MB)文件仍发 HASHSETREQUEST 的客户端会干等 OP_HASHSETANSWER 直到超时,可能放弃我们这个源

**证据** — 我方 `src/share/upload_session.cpp:478-479` · 对方 `src/Ed2kSharedFile.cc:145-153`

**修**:空集也回 hash+u16(0)

**复核笔记**:代码属实:upload_session.cpp:478-479 对 part_hashes.empty() 直接成功返回不发包;aria2-next 对 hashSetPartCount==0 回 count=0 应答(Ed2kSharedFile.cc:145-153)。但影响面比表述窄:我方哈希器 hash_bytes 用 do-while 至少产出 1 个 part hash(ed2k_hasher.cpp:10-19),即本引擎自己扫描的单 part(<9.28MB)文件 part_hashes.size()==1,会正常回 count=1 的 HASHSETANSWER,并不触发静默分支;空 part_hashes 只能来自导入的 known.met(parse_known_met 接受 pc=0 且兼容 0x0E/0x0F magic,known_part_met.cpp:221-234——真实 eMule 对单 part 文件恰好写 0 个 part hash)经 scan_dir 缓存复用进入 DB(known_file.cpp:170-174)。『对单 part 文件仍发 HASHSETREQUEST 的客户端会干等』仅对 eMule 迁移场景成立,自扫描文件不受影响。kind/severity 维持 flaw/P3,impact 需按上述收窄。

## [P3 · flaw · confirmed] (upload-share) ASKSHAREDFILESANSWER 条目零 tag(无文件名/大小)且无条件公开全部分享列表

**我方**:encode_shared_files_answer 每条目写 hash+id+port+u32(0) 空 tag 集(c2c_messages.cpp:511-521),条目构造也只有三元组(upload_session.cpp:308-319);无隐私开关

**aria2-next / eMule 标准**:aria2-next 未实现 ASKSHAREDFILES(Ed2kCommand.cc 分派表与 ed2k_constants.h 均无该 opcode);eMule 按搜索结果格式带 FT_FILENAME/FT_FILESIZE tag,且受『谁可查看共享』设置约束

**后果**:aMule 浏览我们共享时 CSearchFile 因缺文件名 tag 抛异常/得到不可用的无名条目,功能等于坏的;同时任何人可无门槛枚举我们的全部分享 hash

**证据** — 我方 `src/peer/c2c_messages.cpp:511-521; src/share/upload_session.cpp:308-319` · 对方 `src/Ed2kCommand.cc:1600-1996(分派表无 OP_ASKSHAREDFILES); src/ed2k_constants.h:69-107(无该 opcode)`

**修**:条目附 name/size tag;加查看权限开关(默认拒绝并回 eMule 的 denied 应答)

**复核笔记**:重读 c2c_messages.cpp:511-521(每条目 hash+client_id+port+u32(0) 空 tag 集)与 upload_session.cpp:308-319(遍历全部 files_ 无条件应答,条目仅三元组,无隐私开关)。aria2-next 核实:grep ed2k_constants.h 与 Ed2kCommand.cc 均无 ASKSHAREDFILES,确未实现;其 createOfferFilesPayload(服务器方向)倒是带 name/size tag,反衬条目格式惯例。aMule 浏览端 CSearchFile 对缺 FT_FILENAME 抛 CInvalidPacket 的说法与 aMule 源码行为相符,finding 也已用『抛异常/无名条目』双保险表述。P3/flaw 成立。

## [P3 · flaw · adjusted] (upload-share) OP_FILEDESC 方向弄反:把远端下载方发来的评分/评论写进我们自己共享文件的元数据

**我方**:收到 FILEDESC 即 files_.set_file_desc(*current_file_, rating, comment) 覆盖 KnownFileDB 条目(upload_session.cpp:340-345);且尽管 HELLO 通告 comments=1(c2c_messages.cpp:71),我们从不向下载方发送自己的评论

**aria2-next / eMule 标准**:eMule 中 FILEDESC 由上传方在 AddClientToQueue 时 SendCommentInfo 发给下载方,接收方按『该来源客户端的评论』分开存储,绝不写入本地共享文件;aria2-next 未实现该 opcode(ed2k_constants.h 无 OP_FILEDESC)

**后果**:任意对端连上来发一条 FILEDESC 即可篡改我们共享文件的 rating/comment 字段(被会话统计/上层 UI 消费),等于开放写接口;同时通告了 comments 能力却不履行发送义务

**证据** — 我方 `src/share/upload_session.cpp:340-345; src/peer/c2c_messages.cpp:71` · 对方 `src/ed2k_constants.h:69-107(无 OP_FILEDESC)`

**修**:收到的 FILEDESC 按 per-peer 评论存储(或忽略);排队/接受时向对端发送我方评论

**复核笔记**:核心属实:upload_session.cpp:340-345 收到 FILEDESC 即 files_.set_file_desc 覆盖 KnownFileDB 条目(known_file.cpp:209-215),行为被 tests/upload_session_test.cpp:1339 固化;HELLO 恒通告 comments=1(c2c_messages.cpp:71)而上传流程从不发送我方评论;aria2-next grep 证实无 OP_FILEDESC。两处需修正:(1) impact 说被『会话统计/上层 UI 消费』——grep 全仓库无任何生产代码读取 KnownFile.rating/comment,该写接口目前无消费者,『篡改』暂无下游后果;(2)『我们从不发送』严格说存在 CLI 手动 comment 命令走 send_file_desc(apps/cli/main.cpp:932),但那是独立工具路径而非上传/排队流程,主张在 upload-share 语境内仍成立。方向倒置与开放写接口的结论保留,impact 措辞应弱化。P3/flaw 维持。

## [P3 · flaw · confirmed] (upload-share) MULTIPACKET_EXT 的 u64 声明大小解析后被丢弃,不与本地文件大小比对

**我方**:advertised_size 读出即 (void) 丢弃(upload_session.cpp:258-259)

**aria2-next / eMule 标准**:aria2-next 大小不匹配即回 NoFile(Ed2kSharedResponder.cc:151-158);eMule 同样校验后答 FILEREQANSNOFIL

**后果**:极端场景(同 hash 不同声明大小的对端,通常是损坏元数据)会得到正常应答并继续请求错位块,而标准行为是立刻告知无此文件让其止损

**证据** — 我方 `src/share/upload_session.cpp:258-259` · 对方 `src/Ed2kSharedResponder.cc:151-158`

**修**:size 不等于 file->size 时 send_not_found

**复核笔记**:重读 upload_session.cpp:258-259:advertised_size 读出即 (void) 丢弃,后续不与 file->size 比对。aria2-next 核实:queueMultipacketAnswers 对 extendedMultipacket 读 u64,file && requestedSize != file->size() 时 queueNoFile 并终止(Ed2kSharedResponder.cc:≈150-158)。P3/flaw 成立。

## [P3 · divergent-ok · confirmed] (upload-share) TCP OP_QUEUERANKING 我方用 0xC5 协议 + 12 字节载荷,aria2-next 用 eDonkey 协议 + 4 字节 u32

**我方**:protocol=eMule(upload_session.cpp:395-397),载荷 u16 rank + 10 字节补零(c2c_messages.cpp:205-210),与 aMule ProcessExtPacket 的 size!=12 强校验及 OP_EMULEPROT 分派完全对齐

**aria2-next / eMule 标准**:Ed2kSharedResponder.cc:262-264 用 PROTO_EDONKEY 发 createQueueRankPayload 的 4 字节 u32(ed2k_peer.cc:250-253)——aMule 在 eDonkey 命名空间把 0x60 当 OP_ASKSHAREDFILESDIRANS 解析,会异常断开;参考实现此处自己不合标准

**后果**:无(我方为正确方);记录以免被参考实现带偏

**证据** — 我方 `src/peer/c2c_messages.cpp:205-210; src/share/upload_session.cpp:395-397` · 对方 `src/Ed2kSharedResponder.cc:262-264; src/ed2k_peer.cc:250-253`

**复核笔记**:重读 upload_session.cpp:395-397(protocol=eMule)与 c2c_messages.cpp:205-210(u16 rank + u32(0)+u32(0)+u16(0) = 12 字节,注释引 aMule SendRankingInfo/ProcessExtPacket size!=12 强校验)。aria2-next 核实:Ed2kSharedResponder requestUploadSlot/queuePartAnswers 用 PROTO_EDONKEY 发 createQueueRankPayload,后者 packUInt32(rank) 4 字节(ed2k_peer.cc:250-253)。eDonkey TCP 命名空间 0x60 确为 OP_ASKSHAREDFILESDIRANS(aMule 协议表),参考实现此处自身不合标准、我方对齐 aMule。divergent-ok/P3 成立。

## [P3 · divergent-ok · confirmed] (upload-share) SENDINGPART_I64 协议标记:我方按 aMule 用 eMule 协议且逐包按实际偏移选宽窄,aria2-next 恒用 eDonkey 协议整请求锁定

**我方**:逐包 large_offsets 判定,large 时 protocol=eMule + SENDINGPART_I64(upload_session.cpp:526-542,600-605),同 aMule CreateStandardPackets 的 bLargeBlocks 语义

**aria2-next / eMule 标准**:Ed2kSharedResponder.cc:292-294 对 I64 也用 PROTO_EDONKEY,且由请求 opcode 决定整批宽窄;aMule 的 I64 opcode 只在 OP_EMULEPROT 分派表中

**后果**:无(我方为正确方)

**证据** — 我方 `src/share/upload_session.cpp:526-542` · 对方 `src/Ed2kSharedResponder.cc:286-299`

**复核笔记**:重读 upload_session.cpp:526-542(large_offsets 逐包判定,large→proto::eMule+SENDINGPART_I64)与 600-605(非压缩路径同)。aria2-next 核实:queuePartAnswers 对 I64 也 queuePacket(PROTO_EDONKEY,...),宽窄由请求 opcode(use64BitOffsets)整批决定(Ed2kSharedResponder.cc:≈286-299)。aMule 的 OP_SENDINGPART_I64 只在 OP_EMULEPROT 分派表——我方语义正确。divergent-ok/P3 成立。

## [P3 · divergent-ok · confirmed] (upload-share) MULTIPACKET 以多个独立标准应答包回复而非 OP_MULTIPACKETANSWER 聚合包

**我方**:每个 subop 单独发 REQFILENAMEANSWER/FILESTATUS/AICHFILEHASHANS/ANSWERSOURCES2 完整包(upload_session.cpp:267-303)

**aria2-next / eMule 标准**:aria2-next 拼一个 OP_MULTIPACKETANSWER(Ed2kSharedResponder.cc:163-219),同 eMule 惯例

**后果**:eMule/aMule 对这些独立 opcode 均有同语义的独立处理器,行为等价,仅多几个包头开销;合法分歧

**证据** — 我方 `src/share/upload_session.cpp:267-303` · 对方 `src/Ed2kSharedResponder.cc:163-219`

**复核笔记**:重读 upload_session.cpp:267-303:每个 subop 各发一个完整独立包(REQFILENAMEANSWER/FILESTATUS/AICHFILEHASHANS/ANSWERSOURCES2,各带正确协议标记)。aria2-next 核实:queueMultipacketAnswers 把子应答拼进单个 answer 串,末尾一次 queuePacket(PROTO_EMULE, OP_MULTIPACKETANSWER, answer)(Ed2kSharedResponder.cc:≈163-219)。eMule/aMule 对上述独立 opcode 均有同语义处理器,行为等价判断合理。divergent-ok/P3 成立。

## [P3 · divergent-ok · confirmed] (upload-share) 数据包粒度:我方按 10240 字节分片发送(eMule 惯例),aria2-next 每个请求区间一整包

**我方**:sending_part_chunk_size=10240 逐片(upload_session.cpp:16,534-549,596-611),同 eMule 10KB 包节奏,利于限速与公平交织

**aria2-next / eMule 标准**:Ed2kSharedResponder.cc:286-299 每 range 单包(其块被 184320 上限约束,故最大 180KB 一包)

**后果**:无不良影响;我方粒度更贴近 eMule

**证据** — 我方 `src/share/upload_session.cpp:16,534-549` · 对方 `src/Ed2kSharedResponder.cc:286-299`

**复核笔记**:重读 upload_session.cpp:16(sending_part_chunk_size=10240)、534-549(send_uncompressed 逐 10240 分片)、571-586/596-611(压缩/非压缩路径同粒度)。aria2-next 核实:queuePartAnswers 每 range 一次 createSharedFilePartPayload+queuePacket(Ed2kSharedResponder.cc:≈286-299),其 range 受 BLOCK_LENGTH=184320 约束故单包 ≤180KB。eMule 10KB 分片惯例描述正确。divergent-ok/P3 成立。

---

# 已核对且双方一致的要点(覆盖面证明)

## c2c-handshake

- OP_HELLO 载荷前导 0x10 hashsize 字节、HELLOANSWER 无前导, 编解码两侧均正确区分 (c2c_messages.cpp:132-137,308-313 ≙ ed2k_peer.cc:650-652,682-688)
- HELLO 体布局 hash16+client_id u32+port u16+tagcount u32+tags+尾部 server_ip(点分序 4B)+server_port(LE 2B), 未连服务器时 0/0 (encode_hello ≙ createPeerHelloPayload:670-675; IP 线上字节序两侧一致)
- HELLO tag 集合与 ID 完全一致: CT_NAME(0x01)/CT_VERSION(0x11,值 0x3C)/CT_EMULE_UDPPORTS(0xF9)/CT_EMULE_VERSION(0xFB)/CT_EMULE_MISCOPTIONS1(0xFA)/CT_EMULE_MISCOPTIONS2(0xFE)/CT_EMULECOMPAT(0xEF)
- tag 线格式: 0x80|type + 1 字节 id, uint32 用 type 0x03, 短字符串 type 0x11-0x20 两侧都能读 (codec/tag.cpp ≙ ed2k_packet.cc:136-227)
- misc_options1 位布局一致: aich<<29|unicode<<28|udp<<24|compression<<20|secident<<16|sx<<12|extreq<<8|comments<<4|multipacket<<1 (c2c_messages.cpp:73-81 ≙ ed2k_peer.cc:57-79)
- misc_options2 位布局一致且按 eMule 标准: sx2<<10|require<<9|request<<8|support<<7|extmp<<5|largefiles<<4 (c2c_messages.cpp:91-96; aria2 无 crypt 位但 kad/largefiles/extmp/sx2 位号相同)
- CT_EMULE_UDPPORTS 解码取低 16 位为对端 C2C UDP 端口 (c2c_messages.cpp:327-329 ≙ ed2k_peer.cc:709-711)
- EMULEINFO 帧 = u8 version + u8 protocol(0x01) + tagcount u32 + ET_COMPRESSION/UDPPORT/UDPVER/SOURCEEXCHANGE/COMMENTS/EXTENDEDREQUEST/COMPATIBLECLIENT/FEATURES/MOD_VERSION, tag ID 全部一致 (encode_mule_info ≙ createEmuleInfoPayload)
- 收到 EMULEINFO 即回 EMULEINFOANSWER 的互答方向正确 (upload_session.cpp:245-252 ≙ Ed2kCommand.cc:1607-1613)
- 入站首帧必须是 eDonkey(0xE3) 协议下的 OP_HELLO, opcode 与 protocol 一起校验, 杜绝 0xC5/0x01(EMULEINFO) 误判 (inbound_listener.cpp:158-164 ≙ eMule 入站语义)
- HELLO hashsize != 16 拒绝 (decode_hello:310-311 ≙ parsePeerHelloPayload 前缀检查)
- LowID 下载方在 HELLO 里如实携带服务器分配的 client_id 与所连服务器 ip/port (download.cpp:127-129 ≙ Ed2kCommand.cc:754-761 用 localEd2kClientId/localEd2kServerEndpoint)
- HELLO misc1 extended_requests 通告 0 且 SETREQFILEID 发裸 16 字节 hash, 下载路径自洽 (c2c_messages.cpp:70,156 + download.cpp:160)
- 0xD4 压缩帧解压后归一化为 eMule(0xC5) 命名空间再分派, 与 eMule OP_PACKEDPROT 语义一致 (net/framing.cpp:29-32)
- part-status 位图 LSB-first(bit i = 1<<(i%8)), 与 aMule WritePartStatus 一致; aria2-next 的 UDP REASKACK 位图反而用 MSB-first(ed2k_peer.cc:773), 我方更符合标准
- 接收 SETREQFILEID/REQUESTFILENAME 对尾随附加字节(对端 extended-requests 附带的 part status)宽松忽略, 不会因老客户端附加数据而断连 (decode_file_hash_request:159-164)
- SX2 应答按包内 version 字节选条目宽度(v1=12/v2-3=28/v4=29)且长度精确校验, 与 aria2 entrySize 逻辑一致 (decode_answer_sources2:613-644 ≙ ed2k_peer.cc:511-551)
- 握手后消息顺序: HELLO→HELLOANSWER→(可选 mule 交换)→文件请求, 双方向(出站 initiator/入站 acceptor)角色不对称处理正确 (c2c_connection.cpp:405-464 ≙ Ed2kCommand.cc:1797-1815)

## c2c-transfer

- OP_REQUESTPARTS 线格式: hash16 + 3×start + 3×end, 未用槽位补 0, end 为 exclusive; 双方一致, 我方上传侧对 start>=end 的槽位直接跳过 (upload_session.cpp:556) 与 aria2 parsePartRequestPayload 的 (0,0) 跳过等价 (Ed2kSharedFile.cc:267-278)
- REQUESTPARTS_I64(0xA3)/SENDINGPART_I64(0xA2)/COMPRESSEDPART_I64(0xA1) 三个 opcode 值与 6×u64 / u64+u64 / u64+u32 的载荷布局双方一致
- 块与 part 常量: EMBLOCKSIZE=184320 与 PARTSIZE=9728000 双方一致 (aich_hasher.hpp:9-10 vs ed2k_hash.h:27-28), 块不跨 part 边界的分配模型一致 (block_allocator.cpp:60-64 vs Ed2kCommand.cc:971-1012)
- 单次 REQUESTPARTS 最多 3 个区间的流水线宽度一致 (download.cpp:37 kPipelineDepth=3 vs Ed2kCommand.cc:954)
- OP_FILESTATUS 位图语义一致: u16 part 数 + ceil(n/8) 字节, bit i = 第 i 个 part(字节内 LSB 优先), 计数 0 = 完整文件(我方 normalize_file_status_parts download.cpp:187-193 与 aria2 parseFileStatusPayload 的 expectedPartCount 分支 ed2k_peer.cc:172-174 等价); 上传侧对完整分享文件同样发空位图 (upload_session.cpp:279/476)
- OP_HASHSETREQUEST/ANSWER 线序一致: hash16 + u16 count + count×hash16, 并且都校验应答里回显的 file hash (c2c_messages.cpp:419 vs ed2k_peer.cc:207); 我方额外校验 MD4(part hash 拼接)==file_hash (download.cpp:204-209), 比 aria2 的 rootHash 校验 (Ed2kCommand.cc:1871) 等价强度
- 文件 size<=PART_SIZE 时不请求 hashset(对端不会应答), 双方一致 (download.cpp:226 vs Ed2kCommand.cc:1826-1828); 我方 PartFile 对"文件恰为 PART_SIZE 整数倍时 aMule 追加空尾 part MD4"的多 1 个 hash 有显式处理 (part_file.hpp:89-92)
- OP_COMPRESSEDPART 与 OP_SENDINGPART 的头部语义差异被正确区分: 压缩包是 hash+起始偏移+**压缩后总长**(多个子帧共享同一起始偏移), 非压缩包是 hash+start+end (c2c_messages.cpp:288-303, 476-486 vs ed2k_compression.cc:120-146)
- 压缩上传的回退条件一致: 压缩后 >= 原始长度就退回非压缩 SENDINGPART (upload_session.cpp:565 vs aMule CreatePackedPackets 语义)
- OP_SENDINGPART 子帧粒度 10240 字节, 与 aMule CreateStandardPackets 一致 (upload_session.cpp:16)
- 块流空闲超时 100s 与 aMule DOWNLOADTIMEOUT 一致, 且判据是"自上次收到数据以来"而非整批总时长 (c2c_connection.hpp:74 + c2c_connection.cpp:158/169 vs Ed2kCommand.cc:1136 TRANSFER_TIMEOUT=100)
- 数据帧宽度按每帧接受(不按文件大小锁定): >4GiB 文件里落在前 4GiB 的块用窄 opcode 回来也能被正确消费 (c2c_connection.cpp:148-150)
- OP_ACCEPTUPLOADREQ 触发立即发块请求、OP_FILEREQANSNOFIL 判定该源无此文件, 双方一致 (c2c_connection.cpp:375/400 vs Ed2kCommand.cc:1897-1917)
- 块传输中途收到 QUEUERANKING = 上传槽被回收, 回到排队等待而非判死该源 (c2c_connection.cpp:147 + download.cpp:2164-2171), 与 aMule 的 DS_ONQUEUE 语义一致
- 上传侧 OP_STARTUPLOADREQ 的三态应答(接受/排名/满)与文件不存在时回 OP_FILEREQANSNOFIL 的处理一致 (upload_session.cpp:362-406 vs Ed2kSharedResponder.cc:246-265)

## server-tcp

- 帧格式: 0xE3 proto + u32 size(含 opcode) + opcode + payload, 上限 8MiB 两边一致 (net/framing.cpp:6-23 vs Ed2kCommand.cc:1321-1334)
- 0xD4 压缩包在服务器链路正确 zlib 解包后按原 opcode 分发 (net/framing.cpp:29-35 vs Ed2kCommand.cc:1365-1379)
- 全部 C2S/S2C opcode 数值一致: LOGIN 0x01/REJECT 0x05/GETSERVERLIST 0x14/OFFER 0x15/SEARCH 0x16/GETSOURCES 0x19/CALLBACKREQ 0x1C/QUERYMORE 0x21/SERVERLIST 0x32/SEARCHRESULT 0x33/STATUS 0x34/CALLBACKREQUESTED 0x35/MESSAGE 0x38/IDCHANGE 0x40/IDENT 0x41/FOUNDSOURCES 0x42 (opcodes.hpp vs ed2k_constants.h)
- LOGINREQUEST 布局 hash16+u32(0)+u16 port+tagcount+tags, CT_VERSION=0x3C 一致 (messages.cpp:15-27 vs ed2k_server.cc:206-222)
- LowID 阈值一致: high_id = id >= 0x1000000 (messages.hpp:31/36 vs ed2k_server.cc:360,411,463)
- OP_GETSOURCES >4GiB 哨兵布局一致: hash + u32(0) + u64 size(=low,high 两个 u32) (messages.cpp:29-41 vs ed2k_server.cc:224-242)
- OP_FOUNDSOURCES 载荷解析一致: hash16 + u8 count + (u32 id + u16 port)* (messages.cpp:149-160 vs ed2k_server.cc:269-280)
- OP_IDCHANGE 前 8 字节 id+tcpFlags 解析一致, 短包只有 id 也兼容 (messages.cpp:61-67 vs ed2k_server.cc:437-448)
- OP_SERVERSTATUS u32 users+u32 files、OP_SERVERMESSAGE u16len+text、OP_SERVERIDENT hash+ip+port+taglist(0x01 name/0x0B desc)、OP_SERVERLIST u8 count+(ip4+port2)* 均一致 (messages.cpp:68-110 vs ed2k_server.cc:471-599)
- OP_CALLBACKREQUEST 出站载荷 = u32 client_id, 入站 OP_CALLBACKREQUESTED = ip4+port2(尾部 crypt 扩展字节两边都不致错) (messages.cpp:42-44,111-118 vs ed2k_server.cc:417-435)
- wire IP 字节序一致: 4 字节按 a.b.c.d 原序(LE u32 低字节=第一段), client_id 即该 LE 值 (core/hash.hpp:42-43, byte_io.hpp:33 vs ed2k_endpoint.cc:27-62)
- 搜索树前缀编码一致: 0x00 0x00/0x01/0x02 = AND/OR/ANDNOT, 0x01+str16 关键词, 0x02+str+u16(1)+tagid 类型/扩展名, 0x03+u32+op+u16(1)+tagid 数值; 操作符 0=EQ/1=GT/2=LT; 文件类型串 Audio/Video/Image/Pro/Doc/Arc/Iso (search_query.cpp:9-28, opcodes.hpp:53-76 vs ed2k_search.cc:30-78, 242-329)
- SEARCHRESULT 条目解析一致: hash+client_id+port+taglist, FT_FILENAME/FT_SOURCES(0x15)/FT_COMPLETE_SOURCES(0x30) 提取一致 (messages.cpp:119-148 vs ed2k_search.cc:153-209)
- QUERYMORERESULTS(0x21) 与 GETSERVERLIST(0x14) 均为空载荷 (connection.cpp:185, messages.cpp:45 vs ed2k_constants.h:30,35)
- tag 编解码兼容 newtags 短字符串(Str1..Str22)与 u8/u16/u32/u64 整型收缩 (codec/tag.cpp:23-48)
- 保活: 双方均不发 TCP 应用层 keepalive, 符合 eMule 惯例(服务器不要求)

## server-udp

- GLOBGETSOURCES2 载荷 = hash16 + u32 size;>4GiB 时 u32(0) 哨兵 + LE u64 真值,与 aria2 的 u32(0)+u32lo+u32hi 逐字节等价(src/server/messages.cpp:29-41 + udp_messages.cpp:17-19 ≡ ed2k_server.cc:224-252)
- 老版 GLOBGETSOURCES(0x9A) 载荷 = 裸 hash16(udp_messages.cpp:20-22 ≡ ed2k_server.cc:247-249)
- GLOBFOUNDSOURCES 解析支持一 datagram 内多段 0xE3+0x9B 拼接,分隔符校验/截断处理同口径(udp_messages.cpp:54-73 ≡ ed2k_server.cc:301-337)
- GLOBSERVSTATRES 渐进长度门 12/16/24/28/32/40、challenge 回显校验、udp_obf_port 在前 tcp_obf_port 在后、末尾 udp_key(udp_messages.cpp:74-90 ≡ ed2k_server.cc:485-518 + Ed2kKadCommand.cc:936-939)
- 服务器 UDP 端口 = TCP+4,port==0/port>65531 守卫(session.cpp:121-126 ≡ Ed2kKadCommand.cc:132-138,345,368)
- 每服务器全局 UDP 取源最小间隔 1300s,无"已有源即跳过"门,记账粒度 = 文件×服务器(download.hpp:180 + download.cpp:2911-2926 ≡ ed2k_policy.h:33 + Ed2kKadCommand.cc:359-385)
- server.met 能力位 tag id 与 eMule 一致:UdpFlags 0x92 / UdpKey 0x95 / UdpKeyIp 0x96 / TcpObfPort 0x97 / UdpObfPort 0x98,读写对称(server_met.cpp:42-46,70-74 ≡ ed2k_server.cc:38-42,170-186)
- server.met magic 接受 0x0E/0xE0(server_met.cpp:30 ≈ ed2k_server.cc:131)
- 一包一文件:双方都不做 eMule 的 EXT_GETSOURCES 多文件打包,仅发送单 hash 条目(get_sources ≡ createGlobGetSourcesPayload)
- 应答归属:按 hash 匹配 + 发送端点过滤,异 hash 段丢弃、无匹配段返回空源集(udp_connection.cpp:123-125,203-206 ≡ ed2k_server.cc:313-323)
- INVALID_LOWID(0x9E) = u32 id,收到即上报/标记回调失败(udp_messages.cpp:123-128 ≡ Ed2kKadCommand.cc:914-919)
- 0xD4 压缩 UDP 应答均先 inflate 再按 opcode 处理(udp_framing.cpp:23-28 ≡ Ed2kKadCommand.cc:804-814)
- 服务器 UDP 走明文不套混淆(引擎运行期双方一致);我方额外实现了 eMule 版服务器 UDP 混淆 wire(MD5(key+0x6B/0xA5+rand16)、sync magic 0x13EF24D5,udp_obfuscation.cpp:13-15,80-89),aria2 完全没有——我方超集
- 双方引擎都不发 OP_GLOBCALLBACKREQ(0x9C);aria2 收到也忽略(Ed2kKadCommand.cc:921-923)
- 并行/逐 tick 发问 + 单台失败不影响其余的容错口径一致(session.cpp:160-219 ≈ Ed2kKadCommand.cc:720-747 fire-and-forget)

## kad

- KadID 线上表示:我方 kad_id_to_uint128_wire 的 4×4 块内字节翻转 == aMule CUInt128::WriteUInt128(逐 Get32BitChunk 小端写);crypt key 用同一份 wire 字节 == aMule StoreCryptValue(已逐条核对 Get32BitChunk(v)=u32_data[3-v] 的下标语义,确认无块序反转)
- Contact 线格式 25 字节(16 id + 4 ip + 2 udp + 2 tcp + 1 version)以及 IP 的"反主机序"写法与 aMule/aria2-next 逐字节一致(write_contact / read_contact vs readKadContact/packKadContact)
- KADEMLIA_FIREWALLED_RES 的 IP 用正常网络序(a.b.c.d)写,与 encode/decode 自洽,且与 aMule ProcessFirewalledRequest 的 WriteUInt32(ip) 语义一致
- FIREWALLED2_REQ 的版本门槛 version>6 与 aMule FirewalledCheck 的 kadVersion>6 完全相同;payload 布局 u16 tcpPort + u128 userHash + u8 connectOptions 一致
- FINDBUDDY_RES 的校验方式(buddy_id 按位取反后与自身 KadID 比对)与 aMule ProcessFindBuddyResponse 的 check ^= CUInt128(true) 等价;payload 里写的是 eD2k user hash 而非 KadID,与 aMule GetClientHash 一致
- SEARCHTOLERANCE 常量 16777216 与判据(xor 距离的最高 32 位)与 aMule StorePacket / Process2PublishSourceRequest 相同
- UDP 混淆信封结构一致:marker(1) + randomKeyPart(2,明文小端) + RC4[magic 0x395F2EC1(4,小端) + padLen(1) + padding + receiverVerifyKey(4,小端) + senderVerifyKey(4,小端) + payload];padLen 恒 0
- 接收侧解混淆的 currentTry 选择((b0&0x03)==3 ? 1 : b0&0x03,循环最多 3 次)与 aMule DecryptReceivedClient 一致;clear 协议字节短路判定基本一致(仅少了 0xE5/保留协议,只影响 CPU)
- verify key = MD5(LE(ip) || LE(kadUdpKey)) 的低/高 32 位四段异或后 %0xFFFFFFFE+1,算法与 aMule GetUDPVerifyKey 一致;发包用目的 IP、收包用来源 IP 的绑定方向也一致(IP 字节序取的是主机序而非 aMule 的反主机序,但收发两侧同一约定,线上不可见、不影响互通)
- KADEMLIA2_HELLO 的 payload 布局(u128 id + u16 tcpPort + u8 version + u8 tagCount + tags)、version<2 拒绝、TAG_SOURCEUPORT(0xFC) 覆盖对端 UDP 端口、并按覆盖后的端口回 HELLO_RES,均与 aMule AddContact2 + Process2HelloRequest 一致
- KADEMLIA2_BOOTSTRAP_RES 布局(u128 + u16 tcpPort + u8 version + u16 count + count×25)与长度校验、以及 BOOTSTRAP_REQ 应答最多 20 个联系人,与 aMule Process2BootstrapRequest 一致
- KADEMLIA2_REQ 的 receiver_id 自检(不等于自身 KadID 就静默丢弃)与 aMule ProcessKademlia2Request 的 GetKadID()==check 判定一致;type&0x1F==0 视为协议错误也一致
- KADEMLIA2_SEARCH_SOURCE_REQ 的 payload(u128 target + u16 startPos&0x7FFF + u64 fileSize)、SEARCH_RES 的 payload(u128 senderId + u128 target + u16 count + entries)与 aMule/aria2-next 逐字段一致
- 源条目标签号 0xFF/0xFE/0xFD/0xFC 的含义与取值口径(TAG_SOURCEIP 整数的高字节为 a)与 aMule Search::ProcessResultFile、aria2-next extractKadSourceEndpoint 一致;type 2 被排除、3/5 归 buddy callback、6 归 direct callback 的分类也一致
- 关键字分词规则(小写、丢弃 <3 字符的词、取最长词做 target、其余词本地做包含过滤)与 aria2-next pickKadKeyword / aMule GetWords 的实际效果等价;发出的 SEARCH_KEY_REQ 恒用 startPos=0 不带表达式树,与 aria2-next 相同
- KadIndexed 对 SEARCH_SOURCE_REQ 按请求 file_size 过滤(索引 size 为 0 或相等才返回)与 aMule SendValidSourceResult 的 `!fileSize || !m_uSize || m_uSize == fileSize` 判据一致
- 0xE5(KADEMLIA_PACKED)入站解压后归一化为 0xE4 再分发,与 aMule ClientUDPSocket 的 OP_KADEMLIAPACKEDPROT 处理一致

## upload-share

- TCP OP_QUEUERANKING = 0xC5 协议 + 12 字节(u16 rank + 补零)——与 aMule ProcessExtPacket 强校验一致 (c2c_messages.cpp:205-210)
- UDP OP_REASKACK 按通告的 UDP v4 附带 part 状态 + u16 rank,HELLO/EMULEINFO 通告版本自洽为 4 (c2c_messages.cpp:50-58,245-250; session.cpp:1252)
- 未知文件一律 OP_FILEREQANSNOFIL 携带原 hash (upload_session.cpp:227-233 ≙ Ed2kSharedResponder.cc:63-68)
- 完整共享文件的 OP_FILESTATUS = u16(0) 无位图,同 aMule 完整文件分支 (c2c_messages.cpp:172-186; upload_session.cpp:278,476)
- OP_HASHSETANSWER = hash + u16 count + MD4 列表 (c2c_messages.cpp:187-193 ≙ ed2k_peer.cc:184-198)
- REQUESTPARTS/_I64 均为 hash + 3 start + 3 end,(0,0) 空段跳过 (upload_session.cpp:553-556 ≙ Ed2kSharedFile.cc:244-280)
- COMPRESSEDPART 分片头 hash+offset+压缩总长,分片共享同一 packed_size,协议标记 0xC5 (upload_session.cpp:571-585)
- OP_EMULEINFO → OP_EMULEINFOANSWER 应答并通告真实 UDP reask 端口,UDP 未绑定成功时如实通告 0 (upload_session.cpp:245-253; session.cpp:1202-1208 ≙ Ed2kCommand.cc:1607-1612)
- 槽位释放后向仍连接的排队对端主动补发 OP_ACCEPTUPLOADREQ(同 eMule AddUpNextClient)(upload_session.cpp:642-658)
- 源交换应答剔除请求者自身、版本按 min(请求版, 4) 钳制,LowID 对端不登记不可连地址 (upload_session.cpp:184-206,286-297,321-338)
- 排队队列达上限时不入队(A7),不给对端永远等不到的排名 (upload_queue.cpp:30-32)
- 上传字节按对端 UserHash 计入 credits(含压缩路径按原始字节计)(upload_session.cpp:546,587,609 ≙ Ed2kUploadQueue.cc:247-255)
- STARTUPLOADREQ 载荷 16 字节 hash 强校验 (upload_session.cpp:362-364 ≙ Ed2kCommand.cc:1887-1890)
- 入站首帧要求 eDonkey HELLO(协议字节联合校验防 0xC5/0x01 EMULEINFO 误判),回 HELLOANSWER;混淆入站经统一分诊亦可达上传路径 (inbound_listener.cpp:157-168; upload_session.cpp:208-224)
- IP 过滤在入站分诊与上传会话两层生效 (inbound_listener.cpp:116-124; upload_session.cpp:618-624)
- extended_requests 通告 0 与裸 16 字节 SETREQFILEID 载荷自洽,规避 aMule ProcessExtendedInfo 抛异常;也因此 MULTIPACKET 子请求不会携带 part 状态,子操作循环解析安全 (c2c_messages.cpp:62-70; upload_session.cpp:267-300)
- REASKFILEPING 解码宽容接受 v3/v4 尾部扩展字节(只取前 16 字节 hash)(c2c_messages.cpp:462-465)
- 同一 UserHash 重复 STARTUPLOADREQ:持槽者直接再次 accepted,排队者返回当前 rank 不重复插入 (upload_queue.cpp:11-24 ≙ Ed2kUploadQueue.cc:179-213)

## hash-aich

- 常量一致: PARTSIZE=9728000 / EMBLOCK(AICH块)=184320 / MD4 16B / SHA1 20B (ed2k_hasher.hpp:10, aich_hasher.hpp:9-10 ↔ ed2k_hash.h:27-31)
- opcode 一致: HASHSETREQUEST/ANSWER 0x51/0x52 (eDonkey), AICHREQUEST/ANSWER/FILEHASHANS/FILEHASHREQ 0x9B-0x9E (eMule) (c2c_opcodes.hpp:12-37 ↔ ed2k_constants.h:73-98)
- MD4 分 part 规则: 每 9728000 一个 MD4, 多 part root=MD4(拼接 part hashes), 单 part root=该 part hash, 空文件=MD4("") (ed2k_hasher.cpp:6-26 ↔ ed2k_hash.cc:216-242)
- 共享/入库哈希用 Red 变体: 恰整倍数追加空尾 part MD4(""), 与 aria2 hashSetPartCount 的 fullParts+1 语义一致 (ed2k_hasher.cpp:16-17, known_file.cpp:81 ↔ ed2k_hash.cc:221-222)
- OP_HASHSETANSWER 线序 [hash16][count u16][hash16×N] 且下载侧校验前导 hash==请求 hash (c2c_messages.cpp:187-193,412-421 ↔ ed2k_peer.cc:184-217)
- 下载侧 hashset 密码学校验: 采纳前重算 MD4(拼接)==file_hash, 伪造 hashset 拒收弃源 (download.cpp:204-209,230,644 ↔ Ed2kCommand.cc:1865-1875 rootHash 重算)
- AICH 树构造完全一致: nBlocks=ceil, nLeft=((isLeft?nBlocks+1:nBlocks)/2)*base, 子树 base 按 <=PARTSIZE 切换 EMBLOCK/PARTSIZE, 根 isLeft=true, 根 base=(size<=PARTSIZE?EMBLOCK:PARTSIZE) (aich_hasher.cpp:17-46 ↔ ed2k_hash.cc:154-171,257-265)
- AICH ident 方案一致: 根=1, 左子=(id<<1)|1, 右子=id<<1; 收包侧拒绝 ident==1 覆盖 master (aich_checker.cpp:33,85-87; upload_session.cpp:59-60 ↔ ed2k_aich.cc:269; Ed2kSharedFile.cc:62)
- OP_AICHFILEHASHREQ=hash16, ANS=hash16+root20; OP_AICHREQUEST=hash16+u16 part+root20 (38B); OP_AICHANSWER 头=hash16+u16+root20+V2数据 (c2c_messages.cpp:711-761 ↔ ed2k_aich.cc:165-223)
- AICH proof 校验强度等价: 叶 SHA1 比对 + 由 proof 重建全树根并与受信 master 比对 (aich_checker.cpp:89-99 ↔ ed2k_aich.cc:303-352)
- V2 recovery 双段(16/32-bit ident)解析两侧都支持, echoed master 与请求比对后才采纳 (c2c_messages.cpp:769-780, c2c_connection.cpp:577-583 ↔ ed2k_aich.cc:262-294, Ed2kCommand.cc:1742-1743)
- MD4 压缩函数/padding 为标准 RFC1320 实现, 空输入摘要=31D6CFE0... (crypto/md4.cpp:10-57 ↔ ed2k_hash.cc:78-209)
- AICH root base32 编码: RFC 字母表 20B→32 字符无 padding (core/hash.cpp:25-34 ↔ ed2k_link.cc:321 base32::encode)
- HELLO misc_options1 通告 AICH 版本位(bit29=1), 满足 eMule 只应答通告了 AICH 支持者的前提 (c2c_messages.cpp:51,73)
- 块粒度=EMBLOCK 184320, 满 part 53 块, 块不跨 part 边界; part 数按 ceil(size/PARTSIZE), 空尾 part hash 不占数据 part 槽 (download.cpp:280-284; part_file.cpp:88-100,125)
- known.met 式持久化含 part_hashes 与 AICH root(base32 tag 0x11), (name,size,mtime) 作缓存复用键 (known_file.cpp:33-43,147-183; session.cpp:551,1714)
- 上传侧 AICHREQUEST 校验请求 master 与自身 root 一致才生成 recovery(比对本身与 aria2 一致, 失败后的动作见 finding) (upload_session.cpp:441 ↔ Ed2kSharedResponder.cc:231-232)

## policy-sources

- 并发上限 20 = 对照 DEFAULT_PEER_CONNECTIONS; 排队/退避/LowID回调等待均不占额度, 仅 CONNECTING/DOWNLOADING 计数(download.cpp:940-947 vs ed2k_policy.cc:84-89,187-192); 被 ACCEPT 后无条件立即占位发 REQUESTPARTS
- 反封禁: TCP STARTUPLOADREQ 与两条 UDP REASKFILEPING 路径共用一份 per-(ip,port) 相位账本, 间隔 600s > MIN_REQUESTTIME 590s; 影子计分 +3/-1/阈值10 对齐 aMule CheckForAggressive; 键含 port 不含 user_hash/file_hash(比 eMule per-file 更保守)
- 排队保活与 TCP 连接解耦的常驻 UDP reask 循环, 对齐对照 queueDuePeerReasks(Ed2kKadCommand.cc:647-661); 周期 600s(对照 1300s=eMule FILEREASKTIME, 更频但仍在 590s 下限之上, 合法)
- 死源冷却 45min/LowID 60min 对齐 aMule CDeadSourceList per-file 档; 冷却期内 known_sources 去重挡住服务器/Kad/SX2 重复应答(等价 IsDeadSource), 到期由 supervisor 直接 spawn 复活
- OUTOFPARTREQS 按 NO_NEEDED_PARTS 语义处理: 断开、短冷却(max(3min,600s))复活、不判死源——对齐 ed2k_policy.h:44 生命周期
- 全局 UDP 取源: per-server 1300s 节律(kUdpGlobalSourceReaskInterval = 对照 SERVER_UDP_SOURCE_REASK_INTERVAL), 无『已有源就跳过』门, GETSOURCES2/LARGEFILES 能力分流(udp_connection.cpp:174-206 vs ed2k_policy.cc:119-127), UDP 端口 = TCP+4
- REASKFILEPING 裸 16 字节 hash + 通告 udp_version=4/extended_requests=0 的自洽组合; REASKACK 自适应解析 v4 前置 part 状态(peer_reask.cpp:38-43 vs parseUdpReaskAckPayload)
- QUEUEFULL(TCP 帧与 UDP reask 两侧)统一按 upload_queued 放弃+短冷却重试, UDP 侧顺带注销保活登记——语义对齐 markEd2kPeerQueueFull
- LowID 源处理: 自己 HighID 走服务器 CALLBACKREQUEST + 入站按 client_id 精确路由; 自己 LowID 时不建 listener、LowID 候选一律跳过; 双 LowID 不秒失败而是进等待重查循环——与对照 canConnect(lowId 不拨号)+callback 门(server highId 才发)一致
- Kad 源 type 0/1/4=直连、3/5/6=callback-only 的分类与对照 addEd2kKadSourcePeer 完全一致(callback 通道未实现但如实计数不白连)
- SX2 节流: per-peer 40min/160min(稀有阈值 50)+应答条数 500 上限+自身回环过滤, 比对照 per-connection 一次更保守; 应答侧 SX1/SX2 版本分流存在
- 块分配: 3 槽 REQUESTPARTS 流水线、块不跨 part 边界、>4GiB 走 I64 编码、部分服务精确按 (start,end) 匹配 requeue——与对照 queuePeerPartRequest 同构
- setup 竞速窗口 = max_peer_connections(20), 对齐对照『从 t=0 按 activeSourceCap 并发填满』的等价物; 竞速失败者不丢弃, 全部转 worker
- pause/resume: 反封禁账本 Session 级存活, resume 有影子分护栏的 grace 提前放行——比对照(无 pause 概念)多出的合理扩展

## framing-link

- TCP 帧布局 [proto][u32 size 含 opcode][opcode][payload]、size==0 拒绝、8MiB 包上限一致 (src/net/framing.cpp:6-22, include/ed2k/net/packet.hpp:16 vs ed2k_packet.cc:91-123, Ed2kCommand.cc:1332)
- 0xD4 压缩帧: opcode 不压缩、仅 payload zlib、解压后协议归一化, 解压有绝对大小上限防炸弹 (framing.cpp:29-35, inflate.cpp:20 vs Ed2kCommand.cc:1365-1379, ed2k_compression.cc:178-206)
- UDP 帧 [proto][opcode][payload] 无长度字段; 0xD4→0xC5、0xE5→0xE4 压缩变体归一化一致 (udp_framing.cpp:17-31 vs ed2k_packet.cc:125-134 + KAD_PACKED_PROTOCOL)
- 短字符串 tag 0x11..0x26 按 eMule 实际接收行为处理(aria2 仅 0x11..0x20, eMule 因历史缺陷接受到 0x26, 我方更贴近 eMule)(tag.cpp:27-31 vs ed2k_packet.cc:187-190)
- tag 类型 0x01/0x02/0x03/0x04/0x07(u32 长度)/0x08/0x09/0x0A(u8 长度)/0x0B 消费字节数正确; taglist 数量上限防护 (tag.cpp:32-45,52-57 vs ed2k_packet.cc:153-192,229-245)
- 0x80 newtags 数字名与老式字符串名两种 wire 形式都能读 (tag.cpp:25-26 vs ed2k_packet.cc:142-151)
- server.met magic 接受 0x0E/0xE0(读)写 0xE0, IP 存储序(文件字节 a.b.c.d)与条目布局一致 (server_met.cpp:27-57 vs ed2k_server.cc:127-141)
- part.met 版本字节 E0/E1/E2 与 gap tag "\x09N/\x0AN" 字符串名解析兼容 aMule (known_part_met.cpp:262-267,143-152)
- nodes.dat 读侧支持 v0/v1/v2/v3(bootstrap edition), 25/34 字节条目与 IP 主机序 LE 解释一致 (nodes_dat.cpp:83-126,23 vs ed2k_kad.cc:876-944, ipv4FromKadContactValue)
- IDCHANGE/SERVERSTATUS/SERVERMESSAGE/SERVERLIST/SERVERIDENT/CALLBACKREQUESTED/FOUNDSOURCES/SEARCHRESULT 载荷布局与字节序一致; SourceEndpoint::id 保持线上 LE 序并统一经 IPv4::from_wire 消费 (server/messages.cpp:61-160, hash.hpp:41-50 vs ed2k_server.cc:254-299, ed2k_endpoint.cc:27-68)
- GETSOURCES 大文件形式 hash+u32(0)+u64(size) 与 aria2 的 u32(0)+lo+hi 逐字节等价; UDP GLOBGETSOURCES2 复用同一编码 (server/messages.cpp:29-41, udp_messages.cpp:17-19 vs ed2k_server.cc:224-252)
- UDP GLOBSEARCHRES/GLOBFOUNDSOURCES 多结果以 0xE3+opcode 分隔符续读, GLOBSERVSTATRES 按长度渐进解析含混淆端口与 udp_key (udp_messages.cpp:27-89 与 aMule 布局一致)
- 服务器 UDP 混淆: MD5(basekey+0x6B/0xA5+rand16) RC4、同步魔数 0x13EF24D5、明文协议字节白名单 {E3,C5,D4,E4,E5,A3,B2} 与 eMule 完全一致 (udp_obfuscation.cpp:13-23,80-165)
- ed2k://|server|ip|port|/ 与 |serverlist|URL|/ 链接双方等价支持 (ed2k_link.cpp:37-47 vs ed2k_link.cc:207-237)
- MD4 hex 与 AICH base32(RFC 字母表)编解码正确, base32 输出 32 字符 (core/hash.cpp:8-42 vs ed2k_link.cc:83-106)
- OP_HELLO 首字节 0x10 hashsize 校验与 HELLOANSWER 尾部 server_ip/port 可选字段处理一致 (c2c_messages.cpp:308-350)
