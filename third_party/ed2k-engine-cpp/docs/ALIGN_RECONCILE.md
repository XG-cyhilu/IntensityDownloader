# 核账台账 — 122 条审计发现在当前代码上的真实状态

核账时间: 2026-07-28, 分支 fix/align-aria2-next @ 3979a15, 866/866 测试通过。

判定纪律: 不信提交信息、不信测试通过, 只信亲自 Read 到的当前代码; 新增函数要 grep 确认有**生产**
调用方(tests/ 里的不算); 只在部分路径生效的判 partial; 拿不准判 partial 不判 fixed。

| 级别 | fixed | partial | open | 合计 |
|---|---|---|---|---|
| P0 | 5 | 0 | 0 | 5 |
| P1 | 20 | 6 | 3 | 29 |
| P2 | 23 | 3 | 17 | 43 |
| P3 | 25 | 4 | 16 | 45 |
| **合计** | **73** | **13** | **36** | **122** |

## P1 未闭合 (9 条)

### [partial] 登录 CT_SERVER_FLAGS 恒为 0: 真实路径从不通告 zlib/newtags/unicode/largefiles

- 维度: server-tcp+server-udp
- 现状: 发送侧已修且覆盖全部生产路径: include/ed2k/server/messages.hpp:25-26 LoginParams::server_flags 默认 = ZLIB|AUXPORT|NEWTAGS|UTF8|LARGEFILES(0x011D), src/server/messages.cpp:30 照发; src/session/session.cpp:864-870 login_params() 与 src/app/server_session.cpp:202、apps/cli/main.cpp:174-177 都只覆写 nickname/port/user_hash, 因此都吃到该默认值。
- 还差: 接收侧原封未动: src/server/connection.cpp:242 与 :264 把 IDCHANGE 的 flags 写进 LoginResult.flags, 但全库 grep 无任何生产读者(app::LoginSession 只被读 result.client_id/high_id), 服务器实际通告的 tcpFlags 仍不参与任何门控 —— src/server/messages.cpp:44-49 encode_get_sources 对 >4GiB 依旧无条件发 u32(0)+u64, 不看服务器是否真支持 LARGEFILES; 原发现『不看 IDCHANGE 返回的 tcpFlags』与其 修 的后半条(据 flags 门控大文件 GETSOURCES 与 64 位 tag)未做。

### [open] KADEMLIA2_PING/PONG 完全缺失,外部 UDP 端口从不学习,NAT 后防火墙判定恒为 firewalled

- 维度: kad
- 现状: include/ed2k/kad/messages.hpp:59-60 kad2_ping=0x60/kad2_pong=0x61 仍然只有常量定义;src/kad/network.cpp:1211-1557 的 serve_once switch 里没有这两个 case,收到会落到 1555-1556 的 default → protocol_error。全仓 grep(排除 build/ 与 tests/)对这两个 opcode 零引用。src/kad/network.cpp:1505 的可达判定仍是 `result->incoming_port == self_.udp_port`,self_.udp_port 仍来自 socket_.local_endpoint().port()(network.cpp:332),没有任何 extern 端口学习。
- 还差: 整条未动: 需要 serve_once 增 kad2_ping→回 kad2_pong(payload 带对端源端口)、kad2_pong→学习 extern 端口、firewall_udp 判定改成接受 extern||intern。附带影响: udp_firewall_state_ 现在有了唯一生产读者(hello_options 的 udp_firewalled 位, network.cpp:384),但因为我方从不发起 UDP 防火墙检查、也没有 PING/PONG,该状态恒为 unknown,对外恒报 udp_firewalled=false。

### [open] type 6(direct callback)源被整体丢弃,没有 OP_DIRECTCALLBACKREQ 通道

- 维度: kad
- 现状: src/download/download.cpp:363-379 kad_source_kind 仍把 type 3/5/6 一律归 KadSourceKind::callback_only(372 行), endpoint_from_kad_source(110-116)只接受 connectable;消费侧仍然只去重计数(download.cpp:851-854、3483-3485,session.cpp:1237-1239)。全仓 grep 'DIRECTCALLBACK' / opcode 0x95 在 src/ include/ apps/ 零命中,没有任何 direct callback 发送路径,也没有按 user_hash 等待回连的分诊入口。
- 还差: 整条未动: 需要对 type 6 且带 TAG_SOURCEUPORT 的条目向 ip:udp_port 发 eMule UDP OP_DIRECTCALLBACKREQ(0xC5 协议字节 + opcode 0x95),并在 InboundListener 上按 user_hash 等回连。注: 该路以我方 TCP 可达(HighID)为前提。

### [partial] 上传限速链路完全未接线:UploadBandwidthThrottler 生产代码从不构造,prefs.upload_limit_bps/scheduler 限速无消费者

- 维度: upload-share+hash-aich
- 现状: src/session/session.cpp:431 Impl 现在真构造 share::UploadBandwidthThrottler{rt.executor(), cfg.upload_limit_bps},:1589 传进每个 UploadSession;upload_session.cpp:723/779/803 三条发包路径都 co_await throttler_->acquire(n);upload_throttler.cpp:16-35 是可用的令牌预约实现。但 cfg.upload_limit_bps 默认 0 且全仓库无人填:apps/cli/main.cpp:1296-1314 组装 SessionConfig 时一个字都没提限速(main.cpp:249 只把值读进 infra::Preferences 就扔了),src/infra/scheduler.cpp:46 产出的 limits.upload_limit_bps 仍然零消费者(UploadBandwidthThrottler 也没有运行期改速率的 setter)。
- 还差: 『throttler 从不构造』这半条修好了,『prefs.upload_limit_bps / scheduler 无消费者』这半条原样还在:引擎把接线甩给宿主(session.hpp:107 明写『宿主应把 Preferences::upload_limit_bps 填到这里』),而本仓库自带的 CLI 宿主没接,scheduler 的时段限速在整个仓库里依然没有任何消费者、也没有可用的动态改速接口。

### [open] 排队身份与 TCP 连接同生命周期,断线即除名;UDP reask 对『不在队列』一律答 QUEUEFULL,误导 eMule 对端永久空等

- 维度: upload-share+hash-aich
- 现状: src/share/upload_session.cpp:37-39 QueueEntryGuard 的析构对**一切**退出路径(含对端正常断连)无条件 queue->remove(),即 P0-4 的修复反而把『排队条目随 TCP 死』钉得更死;session.cpp:1719-1721 udp_reask_loop 的 find_queued 未命中分支仍然只有 `ans.opcode = peer::op::QUEUEFULL`。upload_queue.cpp:131 的 last_seen 刷新与 :90-99 purge/kMaxQueueAge 虽已接线(session.cpp:1494),但对『断线即被 remove』的条目永远轮不到它们生效。
- 还差: 两条原始主张一条没动:(1) 队列条目仍与 TCP 连接同寿,eMule/aMule 拿到 QUEUERANKING 后按惯例断开 TCP 的对端会立刻被除名,后续 UDP REASKFILEPING 必然 find_queued 落空;(2) 落空后仍答 QUEUEFULL 而不是不作答/FILENOTFOUND,对端据此判定『仍被记住但队满』继续被动空等,不会 TCP 重入队。要真修需要让 queued_ 条目在会话结束后按 last_seen 存活(守卫只 release() 活跃槽、不 remove 排队条目),并给排队者一条主动回连或至少不作答的通路。

### [partial] 服务器推送的 OP_CALLBACKREQUESTED 解码后无任何消费者, 我方 LowID 时对端永远无法回连我们

- 维度: policy-sources+framing-link
- 现状: 消费者已存在: src/session/session.cpp:1982-1989 收到 CallbackRequestedEvent 即 co_spawn Impl::run_callback_dial; :1622-1679 拨号 + handshake_with_mule_info + 移交; :2055 connect_server 收尾挂 server_idle_read_loop, 补上了空闲期读推送的通道(原发现的第二半)。
- 还差: 拨通后的连接只交给上传路径(session.cpp:1678 co_spawn run_upload -> UploadSession::run_after_handshake, upload_session.cpp:832)。该消息循环只识别 EMULEINFO/MULTIPACKET/ASKSHAREDFILES/REQUESTSOURCES2/FILEDESC/REQUESTPREVIEW/STARTUPLOADREQ/REQUESTPARTS/AICH*(upload_session.cpp:323-566), 没有任何 inbound OP_ACCEPTUPLOADREQ 分支。原发现明写的后果场景(我方 LowID、排队轮到我们、上传方经服务器 callback 叫我们回连领槽)仍然落空; 修复提示里的『按入站 accepted 语义接入活跃下载』这一半未做。

### [partial] 源表 500 上限按『累计见过』计而非『当前存活』计, 长时下载吸满 500 后永久停止补源

- 维度: policy-sources+framing-link
- 现状: 主路径已修: src/download/download.cpp:1099-1103 新增 SharedState::live_source_count(known - dead_sources - retry_pool.size()); :2645 merge_new_sources 改用 st.live_source_count(known_sources.size()) >= kSourceExchangeMaxSources; :2970 terminal 分支 ++st.dead_sources 维护该计数; Kad 腿 :3451 也用了存活口径。
- 还差: SX2 腿仍是累计口径: download.cpp:1201-1203 sx2_take_slot 直接比 known_source_count >= kSourceExchangeMaxSources, 而调用点 :2687 传的正是 known_sources.size()(只增不删)。累计见过 500 个端点之后, 即使存活源只剩十几个, exchange_sources_phase 也永久不再发 SX2 请求 —— 复核笔记里点名的『同一口径再挡一层』没跟着改。

### [partial] 对登录服务器的 TCP GETSOURCES 每文件 180s 一次, 是对照 800s 节律的 4.4 倍频, 无新鲜度抑制

- 维度: policy-sources+framing-link
- 现状: 下载引擎侧已修: src/download/download.cpp:3316-3317 新增 tcp_next_ask / tcp_last_answer 独立记账, :3339-3350 两道门(due = now>=tcp_next_ask, fresh = 距上次拿到源 < kServerTcpSourceFreshness), 发出即 tcp_next_ask = now + kServerTcpSourceReaskInterval; 常量见 include/ed2k/download/download.hpp:205(800s) 与 :209(300s)。
- 还差: Session 的 run 前等待循环没跟着改: src/session/session.cpp:1164-1173 每轮 cfg.source_reask_interval(默认 180s)之后**无条件**调 src_conn->get_sources, 无 800s 节律、无 300s 新鲜度门(同一循环里 UDP 腿 :1191-1193 倒是走了 take_due_udp_source_targets 节流, 反衬 TCP 腿是遗漏)。源枯竭的任务会长期停在这个循环里, 正是 flood 风险最高的状态 —— 与本次核账要防的 CROSS-FILE 漏改同型。

### [partial] Kad 源查询每 180s 全量重跑一次, 无 1h 递增退避、无 50 源封顶, 对 DHT 是 20 倍频洪泛

- 维度: policy-sources+framing-link
- 现状: 下载引擎侧已修: src/download/download.cpp:3320-3321 新增 kad_next_query / kad_queries, :3450-3457 两道门(live_source_count < kMaxKadSourcesPerFile, 且 now >= kad_next_query; 发起后 kad_next_query = now + kKadSourceReaskInterval * min(kad_queries, kKadSourceReaskMaxSteps)), 且只在真发起查询时推进; 常量见 include/ed2k/download/download.hpp:215(1h)/:216(7)/:220(50)。
- 还差: Session 的 run 前等待循环未修: src/session/session.cpp:1215-1220 每轮(180s)只要 query_node && self->kad 且 peers 非空就完整重跑一次 find_sources, 既无源数封顶也无 1h 递增退避记账。任务在这个循环里可以停留数小时, 对 DHT 仍是 20 倍频。

## P2 未闭合 (20 条)

### [open] 入站 HELLOANSWER 身份与能力字段缺失: client_id 恒 0、server ip/port 恒 0、crypt 位恒 0(即使会话开启混淆)

- 维度: c2c-handshake+c2c-transfer
- 现状: src/session/session.cpp:893-904 hello_info() 至今只填 user_hash/nickname/port/udp_port,client_id、server_ip/server_port、supports/requests/requires_obfuscation 全部保持 HelloInfo 默认(include/ed2k/peer/c2c_messages.hpp:19,26-30)。该 HelloInfo 是入站上传会话(session.cpp:1587)与 S3 回调拨号(session.cpp:1634)的唯一自报身份来源,经 src/peer/c2c_messages.cpp:76-89 misc_options2 推出的 crypt 三位因此恒为 0。全仓库 grep `client_id = ` / `requires_obfuscation =` 只命中 download.cpp:128-139(下载侧 default_hello)与 apps/cli/main.cpp:148-150,session 侧零命中。
- 还差: hello_info() 未接入服务器登录态(client_id / server 端点)与 cfg.obfuscation;对端仍把我们记为『未连服务器、不支持混淆』,obfuscation=required 会话里对端明文回连会被 inbound_listener 拒绝。

### [open] 下载连接上完全不服务对端的反向请求, 同一 TCP 上对端的 REQUESTFILENAME/SETREQFILEID/STARTUPLOADREQ/REQUESTPARTS 被静默吞掉

- 维度: c2c-handshake+c2c-transfer
- 现状: src/peer/c2c_connection.cpp:175 accumulate_blocks 对非 SENDINGPART/COMPRESSEDPART 四个数据 opcode 仍 `if (!is_sending && !is_compressed) continue;`;:445 pump_until 与 :482 pump_until_upload_result 的默认分支同样 `continue` 丢弃。grep src/download/download.cpp 无 UploadSession/responder,分享应答逻辑仍只挂在 InboundListener 投递的入站连接(session.cpp:1587)。
- 还差: 仅新增了 EMULEINFO 的即时应答(c2c_connection.cpp:436-440/459-463,属 C1 修复的副产物),原发现点名的 REQUESTFILENAME/SETREQFILEID/HASHSETREQUEST/STARTUPLOADREQ/REQUESTPARTS 五个反向请求在下载连接上依旧零应答,eD2k 连接的双向复用能力仍缺失。

### [open] 批次内被拒绝的区间会把对端整个 part 标为不可服务, 单 worker 时进而以 terminal 的 io_error 永久丢弃该源

- 维度: c2c-handshake+c2c-transfer
- 现状: src/download/download.cpp:1959 仍是 `if(!stream_idled_out) servable[part_of(pb)] = false;`——只区分『流沉默』与『少回区间』,对端主动 OUTOFPARTREQS 仍落进标记分支(src/peer/c2c_connection.cpp:159 收到即 break 返回已凑齐区间,不带任何可供上层区分的信号,耗时远小于 idle timeout 故 stream_idled_out 恒 false)。收尾路径 download.cpp:1859 `if(st.active_workers <= 1) co_return tl::unexpected(make_error_code(errc::io_error));` 未动,而 :103-108 is_transient 仍不含 io_error(注释明写 io_error 保持 terminal)。
- 还差: fix_hint 两件事都没做:accumulate_blocks 未把 OUTOFPARTREQS 与『少回区间』区分成两种返回语义;batch 空 + 单 worker 仍以 terminal 的 io_error 永久除名。注:兄弟 worker 尚存时的分支已改成 no_needed_parts(:1870),但那是另一条发现(待下块队列暂空即退休)的修复,不覆盖本条。

### [open] 块请求没有跨批次流水线: 必须等 3 个区间全部收齐才发下一个 REQUESTPARTS, 期间对端无活可干

- 维度: c2c-handshake+c2c-transfer
- 现状: src/peer/c2c_connection.cpp:147 循环条件仍是 `while (!all_done())`,all_done(:121-124)要求三个活跃区间全部 done 才退出;request_blocks/request_blocks_i64(:609-626)仍是『发一次 REQUESTPARTS → accumulate 整批 → 返回』的一问一批模型。上层 src/download/download.cpp:1845 next_blocks_for_parts(kPipelineDepth) 取一批,:1906 await 整批完成,之后才做 AICH proof 往返(:1976)与落盘,再回到 :1839 循环发下一个 REQUESTPARTS。
- 还差: 未拆出『提交区间/消费一帧』两个原语,在途请求数在每个批次边界上仍归零,RTT + AICH proof + 写盘的空窗照旧。

### [open] 支持 multipacket 的对端仍走 3 次独立往返做文件请求, 未使用 OP_MULTIPACKET/OP_MULTIPACKET_EXT

- 维度: c2c-handshake+c2c-transfer
- 现状: src/download/download.cpp 文件请求仍是四次串行往返:fetch_hashset 的 :698 request_file(SETREQFILEID→FILESTATUS)与 :712 request_hashset,setup_source_phase 的 :1706/:1723 同型,start_upload_phase 的 :254 request_filename + :255 start_upload。下载侧唯一用 MULTIPACKET 的地方仍只有源交换(src/peer/c2c_connection.cpp:646-658 request_sources2)。解码侧 src/peer/c2c_messages.cpp:333/341 解出的 supports_multipacket/supports_ext_multipacket,grep 全 src/ 生产代码零消费点。
- 还差: 未按对端通告的 multipacket 能力合并文件请求,也未实现 MULTIPACKETANSWER 的解析;每个源仍多付 2~3 个 RTT,>4GiB 文件缺 MULTIPACKET_EXT 的大小校验。

### [open] 引擎运行期从不发 OP_GLOBSERVSTATREQ,服务器 UDP 能力(udp_flags/udp_key/混淆端口)只能来自 server.met 静态记录,永不发现也永不刷新

- 维度: server-tcp+server-udp
- 现状: 原语仍在但生产零调用: src/server/udp_connection.cpp:208-215 server_status() 与 src/server/udp_messages.cpp:74-87 decode_server_stat(已能解出 udp_obf_port/tcp_obf_port/udp_key)健在, 但全库 grep `server_status` 的调用方只有 tests/live_server_test.cpp:119,146 与 tests/udp_connection_test.cpp:228,290,320,345,364 —— src/ 与 apps/ 下一个都没有。能力来源照旧只有 met 静态透传: src/session/session.cpp:174-180 server_udp_target 直接 `e.udp_flags` 原样传给 UdpSourceServer, 没有任何路径把 GLOBSERVSTATRES 回填进 ServerEntry 或落盘。
- 还差: 未动: 缺一条按 eMule 节律(~4 分钟/台)发 GLOBSERVSTATREQ 并把结果回填 ServerEntry.udp_flags/udp_key/obf_port + 随 server.met 落盘的常驻腿。

### [open] UDP GLOBFOUNDSOURCES 学到的 LowID 源不记录来源服务器,一律并入并经"当前登录服务器"发 TCP CALLBACKREQUEST

- 维度: server-tcp+server-udp
- 现状: include/ed2k/server/messages.hpp:46-47 SourceEndpoint 仍只有 {id, port}, 没有来源服务器字段; src/session/session.cpp:1087 与 :1202 把各服务器的 UDP 应答无差别 merge_source 进同一张 gs->sources; src/download/download.cpp:670-672(fetch_hashset)与 :1632-1634(worker setup)对任意 low_id() 源一律 `server_conn->get().callback_request(source.endpoint.id, timeout)`, 用的就是当前登录的那条连接。全库 grep GLOBCALLBACK/0x9C 在服务器 UDP 命名空间零命中(0x9C 只命中 peer 侧 AICHANSWER)。
- 还差: 未动: 既没有给 SourceEndpoint 附来源服务器端点以便丢弃/标记异服 LowID, 也没有实现 OP_GLOBCALLBACKREQ(0x9C)。

### [partial] 对登录服务器的 TCP GETSOURCES 周期 180s,是参考实现 800s 的 4.4 倍频率,且无"应答新鲜则跳过"门

- 维度: server-tcp+server-udp
- 现状: dl.run 的 supervisor 腿已修: src/download/download.cpp:3316-3317 新增 tcp_next_ask / tcp_last_answer, :3338-3350 两道门 —— `due = now >= tcp_next_ask` 且 `!fresh`(fresh = 距上次真拿到源 < kServerTcpSourceFreshness), 发出即 `tcp_next_ask = now + kServerTcpSourceReaskInterval`; 常量在 include/ed2k/download/download.hpp:205(800s)与 :209(300s)。
- 还差: Session 侧那条腿一字未动: src/session/session.cpp:1164-1173『等可用源』循环仍是每 cfg.source_reask_interval(include/ed2k/session/session.hpp:85, 默认 3 分钟)无条件 `co_await src_conn->get_sources(link.hash, link.size, ...)`, 既没有 800s 节律也没有 300s 新鲜度门。而源枯竭/全 LowID 的任务恰恰长期停在这个循环里(它把任务挡在 dl.run 之前), 正是原发现描述的 4.4 倍频形状; N 个这样的任务仍是 N 倍。

### [open] 全局 UDP 取源恒取服务器表前 20 台且无轮转,表长超过 20 时尾部服务器永远不被询问

- 维度: server-tcp+server-udp
- 现状: src/session/session.cpp:198-207 udp_source_targets 仍是 `for(const auto& e : servers){ if(out.size() >= limit) break; ... }` —— 严格按表序取满 limit 即停, 没有游标、没有按上次询问时间排序、没有洗牌; kMaxUdpGlobalSourceServers=20 在 :166; 三处调用(:1075 首次取源、:1193 等待循环、:1381 交给 dl.run supervisor 的 provider)一律传这个 20。take_due_udp_source_targets(:523-545)只是在这前 20 台的子集上做冷却过滤, 第 21 台起从来进不了候选集。
- 还差: 未动: 需要按轮转游标或『上次询问时间最旧优先』滑过全表, 保留 20 台/轮的在途上限。

### [open] KADEMLIA2_SEARCH_RES 条目里的 TAG_ENCRYPTION(0xF3) 不解析,Kad 源的混淆要求整体丢失

- 维度: kad
- 现状: include/ed2k/kad/messages.hpp:22-33 的 tag 命名空间仍然只有 filename/file_size/file_type/description/sources/file_rating/source_udp_port(0xFC)/source_port(0xFD)/source_ip(0xFE)/source_type(0xFF) —— 没有 0xF3/0xF8/0xFA/0xFB;KadSearchEntry(messages.hpp:104-107)也没有 crypt_options 访问器。src/download/download.cpp:110-116 endpoint_from_kad_source 依旧只取 ip+tcp_port 造 server::SourceEndpoint。全仓 grep 0xF3/crypt_options 在 kad 侧零命中(命中的 crypt_options 全是 peer/c2c_messages 的 SX2 条目字段)。
- 还差: tag 命名空间补 0xF3/0xF8/0xFA/0xFB、KadSearchEntry 暴露 crypt_options、把该值带到拨号层三步都没做。另注: 即使补上,拨号侧的 ObfuscationPolicy 全局默认仍是 disabled(download.hpp:271/382),要求混淆的源照样连不上。

### [partial] 索引侧无任何容量上限,publish 不做距离与自身防火墙检查,load 恒回 0

- 维度: kad
- 现状: 容量与 load 已修: include/ed2k/kad/indexed.hpp:19-24 KadIndexedLimits(50000/1000/150/60000),src/kad/indexed.cpp:114-156 add 按 per_key_limit 与 max_total_entries 拒收并回 load=100(先判上限再碰 map[key],避免空桶绕过),occupancy_load 11-17;serve_once 三个 publish 分支把真实 load 回填(network.cpp:1388/1428/1444)。距离门也已加: is_within_search_tolerance(self_.id, target) 在 1382/1403/1440 三处;缺 TAG_SOURCETYPE 的条目丢弃在 1410。KadNetwork 构造时把 options.index_limits 传进 KadIndexed(network.cpp:339)。
- 还差: aMule Process2PublishSourceRequest 开头的 `if (IsFirewalledUDP(true)) return;` 那道自身防火墙门仍然没有 —— grep udp_firewall_state_ 只有 network.cpp:384(hello_options)一个生产读者,三个 publish 分支都不查。实际影响有限: 因为 PING/PONG 与 UDP 防火墙检查都还没实现(见本维度那条 open),该状态恒为 unknown,现在补门也是空判定。

### [partial] KADEMLIA_FIREWALLED(2)_REQ 只回 IP,从不做请求方要求的 TCP 回连

- 维度: kad
- 现状: src/kad/network.cpp:1470-1483 两个 firewalled_req 分支现在 decode 完直接 break,不再回 encode_kademlia_firewalled_res —— 撤掉了"我已经连上你了"这句假承诺(1460-1469 注释给了 aMule 对照与恢复条件)。
- 还差: 只做了"停止误导"这一半, 服务侧仍然缺: 没有向 sender_ip:request->tcp_port 发起 TCP 连接的能力(KadNetwork 这层只有 UDP socket),对端把检查请求发给我们依旧一无所获,我方仍是该协议的纯消费者。另外 check_tcp_firewall(network.cpp:1111-1134)至今没有生产调用方(grep src/ apps/ 只有它自己的定义),我方也从不主动做 TCP 防火墙检查。

### [open] 引擎运行期从不 publish 源/关键字,Kad 侧是纯只读参与者

- 维度: kad
- 现状: src/kad/network.cpp:751/794/837 三个 publish_* 的调用方 grep 结果仍只有 apps/cli/main.cpp:1073(publish_source)与 1082(publish_keyword)—— CLI 的一次性 publish 子命令;publish_notes 生产侧零调用。src/session/session.cpp:1520-1568 kad_run 仍是"分片 bootstrap → for(;;) serve_once(2000ms)",没有任何周期任务;grep 'publish' 在 session.cpp 里命中的全是服务器侧 publish_files/publishable_files,与 Kad 无关。docs/ALIGN_PROGRESS.md:79 也把"Kad 运行期从不 publish"列在剩余未做里。
- 还差: 需要在 kad_run 里加 ~30 分钟周期任务, 对 db 里的分享文件与在下载文件各做 closest_to + publish_source(并同步写本地索引)。原语齐备(publish_source/publish_keyword 已可用、索引侧上限与 load 也已就位),缺的纯粹是接线。

### [open] UDP reask 缺 OP_FILENOTFOUND:未共享的文件也答 QUEUEFULL

- 维度: upload-share+hash-aich
- 现状: src/session/session.cpp:1696-1721 udp_reask_loop 仍然只做 upload_queue.find_queued(sender_ip,*hash),从不查 self->db(KnownFileDB/partial),未命中分支照旧 `ans.opcode = peer::op::QUEUEFULL`;include/ed2k/peer/c2c_opcodes.hpp 全表仍无 UDP FILENOTFOUND(0x92 只定义为 TCP MULTIPACKET,见 :45)。
- 还差: 一行没改:既没有在 reask 处理里先查共享表,也没有定义/发送 OP_FILENOTFOUND(0x92)。停止分享的文件其僵尸源依旧收 QUEUEFULL、不会把我们剔除。

### [open] AICHREQUEST 应答把整个文件读进内存重算哈希树

- 维度: upload-share+hash-aich
- 现状: src/share/upload_session.cpp:594 仍是 `auto full = co_await read_range(*file, 0, file->size);`,:596 recovery_for(*full, part_index) 对整个缓冲现场递归 SHA1(实现见同文件 :109-120/:82-107);read_range(:680)按 end-start 一次性 resize。新增的前置门槛只有 :583 部分文件、:584 master 比对、:592 size<=AICH_BLOCK_SIZE 三条,都拦不住一个 4GiB 完整共享文件的合法请求。
- 还差: 分段读盘/复用持久化叶哈希都没做,4GiB 共享文件的一次合法 AICHREQUEST 仍是 4GiB 内存分配 + 全文件 SHA1;因 AICH root 可先用 AICHFILEHASHREQ 免费拿到,master 比对不构成防护,重复请求仍是零成本放大。

### [open] credits 不持久化:序列化函数存在但生产代码从不落盘/加载

- 维度: upload-share+hash-aich
- 现状: src/share/client_credits.cpp:19-52 write_client_credits/parse_client_credits 依旧只有定义;全仓库(排除 tests/)grep 二者只命中定义与 include/ed2k/share/client_credits.hpp:19-21 的声明,调用方只有 tests/client_credits_test.cpp:20-21。session.cpp:415 的 `share::ClientCredits credits;` 成员没有任何 load/save 路径(Session 构造 :1747-1758 与 shutdown 都不碰它),data_dir 下也无 clients.met 等价文件。
- 还差: 启停两侧都没接:重启后 credits 归零,跨会话互惠记账仍然失效。

### [open] known2 式 AICH hashset 持久化缺失:write/parse_known2_met 是死代码且格式与 aMule 不兼容,每次 OP_AICHREQUEST 都整文件重读重算 SHA1

- 维度: upload-share+hash-aich
- 现状: src/share/known_file.cpp:113-145 write_known2_met/parse_known2_met 原样保留(magic 0x0E + [MD4][root][u16 叶数][20B×N] 的私有布局),全仓库 grep 只命中定义、include/ed2k/share/known_file.hpp:48-49 声明与 tests/share_known_file_test.cpp:55-56;infra/preferences.cpp:144 的 known2_met_path 依旧无任何读写方。上传侧 upload_session.cpp:594 每次 AICHREQUEST 仍整文件 read_range(0,size) 后 recovery_for 全树重算。
- 还差: 入库时不持久化叶哈希树、AICHREQUEST 不查缓存、格式与 aMule known2.met 仍不兼容——三条一条没动。

### [open] part 级 MD4 失败后无 ICH:直接 reset 整 part 重下,不用 AICH recovery 保留已验证的 180KB 块,也无从对端建立受信 root 的机制

- 维度: upload-share+hash-aich
- 现状: src/download/part_file.cpp:410-422(sync 路径)与 :502-524(async 路径)在 MD4 不符时依旧 reset_part(p) 清空整 part 位图并返回 block_corrupt,路径上没有任何 AICH recovery 调用;src/download/download.cpp:1778 negotiate_aich_phase 仍要求 st.aich 有值(即链接必须带 h=),全仓库无从 AICHFILEHASHANS 采纳 root 的逻辑、也无 eMule 式多源一致采纳 root 的机制。
- 还差: ICH 语义完全缺席:无 h= 链接或对端不支持 AICH 时,一个 180KB 坏块仍然赔上整个 9.28MB part;失败后拉 recovery packet 按块比对、以及受信 root 的建立通路都没有实现。

### [open] 源交换只发 SX2, SX1(v>1) 老客户端一律不问, 白丢一条补源腿

- 维度: policy-sources+framing-link
- 现状: src/download/download.cpp:180-181 peer_supports_source_exchange 仍然只 return hello.supports_source_exchange2; :2688 exchange_sources_phase 仍只调 conn.request_sources2。全仓 src/ 与 include/ 无 OP_REQUESTSOURCES(0x81)/OP_ANSWERSOURCES(0x82) 的发送侧实现(grep request_sources 只命中 request_sources2, c2c_connection.hpp:161 也只声明这一个)。
- 还差: 对 sourceExchange1Version>1 且无 SX2 的对端仍不发任何源交换请求, 这条补源腿整体缺失。

### [open] 链接解析出的 h= AICH root 与 p= part hashes 被会话层无条件丢弃

- 维度: policy-sources+framing-link
- 现状: 两条装配路径原封不动: src/session/session.cpp:1298 仍是 .aich(std::nullopt); src/app/server_session.cpp:256/261 仍带『M2: aich=nullopt』注释与 .aich(std::nullopt)。全仓 grep `.aich(` 只有这两处, 都是 nullopt。link.part_hashes 在 src/ 里除 ed2k_link.cpp 自身的写入(:138)与 to_string(:164-167)外无任何消费者, BlockAllocator 的 part_hashes 一律来自对端 hashset(download.cpp:238/717/3939)。
- 还差: Builder 没有传 link.aich, 也没有用 p= 预置 BlockAllocator 的 part_hashes; 带 h= 的链接下载时 AICH 恢复仍被禁用(download.cpp:1617 那道 st.aich 门永远为空)。

## P3 未闭合 (20 条)

### [open] 引擎运行 Kad 节点, 但 HELLO 的 CT_EMULE_UDPPORTS 高 16 位写死 0 且 misc2 kadVersion=0, 对外完全隐身

- 维度: c2c-handshake+c2c-transfer
- 现状: src/peer/c2c_messages.cpp:111-112 注释与代码原样未动:『本引擎不跑独立 Kad UDP 端口, 高 16 位写 0』+ `u32_tag(CT_EMULE_UDPPORTS, static_cast<std::uint32_t>(h.udp_port))`;:76-89 misc_options2 只有 source_exchange2/ext_multipacket/large_files/crypt 三位,无 kadVersion 位。include/ed2k/peer/c2c_messages.hpp:17-39 HelloInfo 仍无 kad_udp_port 字段。
- 还差: HelloInfo 未加 kad_udp_port、encode_hello 未写高 16 位、misc2 未通告 Kad 版本;eMule 系对端仍无法从 TCP 握手得知我们是 Kad 节点。

### [open] 不解析对端 misc1 的 UDP 版本位, UDP REASKACK 无条件按 v4 格式应答, 老客户端会把 part-status 计数(0)读成排名

- 维度: c2c-handshake+c2c-transfer
- 现状: src/peer/c2c_messages.cpp:327-334 decode_hello_answer 的 CT_EMULE_MISCOPTIONS1 分支仍只解 aich(bit29)/compression(bit20)/source_exchange(bit12)/comments(bit4)/multipacket(bit1),bit24-27 的 UDP 版本仍被跳过;include/ed2k/peer/c2c_messages.hpp:17-39 HelloInfo 无 udp_version 字段。src/session/session.cpp:1706-1718 udp_reask_loop 命中排队记录时无条件 `peer::encode_reask_ack_v4(...)`,无任何按对端版本在 encode_reask_ack / encode_reask_ack_v4 间分流的逻辑。
- 还差: 对端 UDP 版本既不解析也不存储,REASKACK 仍单一 v4 格式;UDP v<=3 的老客户端会把前置的 part 计数 0 读成排名。

### [partial] 对端 UDP reask 端口只取自 EMULEINFO 应答, 忽略 HELLO 里已解出的 CT_EMULE_UDPPORTS

- 维度: c2c-handshake+c2c-transfer
- 现状: acceptor 路径已顺带修好:src/peer/c2c_connection.cpp:29-36 mule_info_from_hello 把 `info.udp_port = h.udp_port` 从 HELLO tag 带出,:549 acceptor 握手返回它。但出站(initiator)路径未动::505-507 handshake_with_mule_info 在 exchange_mule_info 失败时仍 `co_return C2CHandshakeResult{*hello, MuleInfo{}}`(udp_port=0),而四个消费点 src/download/download.cpp:413、723、1754、3038 全部只写 `hr->mule_info.udp_port`,没有 `? :  hr->hello.udp_port` 的回退。
- 还差: fix_hint 的一行回退(mule_info.udp_port ? : hello.udp_port)没做。原发现自陈『影响主要在出站连接』,而出站正是没修的那半:不应答 EMULEINFO 的非 eMule 系对端(或 mule 子步 5s 超时/解码失败)即使 HELLO 已通告 reask 端口,我方仍判 udp_port=0,排队保活退化为纯 TCP 被动。

### [open] CT_EMULECOMPAT_OPTIONS 写 0, 未通告 OS_INFO 支持位

- 维度: c2c-handshake+c2c-transfer
- 现状: src/peer/c2c_messages.cpp:116 `tags.push_back(u32_tag(CT_EMULECOMPAT_OPTIONS, 0));` 原样未动;接收侧 :373-374 decode_mule_info 仍支持 ET_OS_INFO(存进 info.os_info),即接收能力存在但仍未通告。
- 还差: 值仍是 0,未改成 1(bit0 = 支持接收 OS_INFO tag)。纯信息性损失,与原发现自述的影响一致。

### [partial] OP_CALLBACK_FAIL(0x36) 完全未定义/未处理, LowID 回调失败只能烧满超时

- 维度: server-tcp+server-udp
- 现状: 协议侧与 Session 侧已闭环: src/server/connection.cpp:26 定义 kOpCallbackFail=0x36, :187-194 解出 client_id 并 dispatch CallbackFailedEvent(include/ed2k/server/connection.hpp:43 新事件类型), :217-219 把它并入 is_push 使 pump_until 会派发而非跳过; 真实生产消费方在 src/download/download.cpp:633-654 await_lowid_callback —— 按 client_id 订阅同一连接, accept_peer 与 CALLBACK_FAIL 用 awaitable_operators::|| 竞速, 接线于 :677(fetch_hashset LowID 分支)与 :1658(worker setup)。
- 还差: 仅在 Session 路径真正生效: 竞速腿要有人从 socket 把 0x36 泵出来, 而常驻读者只有 Session 侧的 server_idle_read_loop(session.cpp:2055)与 owned_login_idle_read_loop(session.cpp:1004-1006)。src/app/server_session.cpp 的 download_link(:257-304 只 .server(lg->conn) + listener)全程没有任何常驻读者/receive_events, grep server_session.cpp 与 apps/cli/main.cpp 对 receive_events/on_event 零命中 —— CLI/库级一次性下载路径上, LowID 源仍只能等满 accept 超时。另有组织性残留: 常量仍在 connection.cpp 匿名 namespace, opcodes.hpp:8-24 依旧没有 0x36。

### [open] OP_SEARCHRESULT 尾部 more-results 字节被丢弃

- 维度: server-tcp+server-udp
- 现状: src/server/messages.cpp:138-176 decode_search_result 读完 count 个条目后直接 `return out`, 尾部那 1 字节既不读也不暴露; 返回类型仍是 tl::expected<std::vector<SearchResultItem>,...>(include/ed2k/server/messages.hpp:64), 结构上没有承载该标志的字段。全库 grep more_results/moreResults 零命中。
- 还差: 未动: 需要给返回类型加 more_results 字段并在 :174 前解析尾字节, 上层(CLI/Session search)才不必盲发 QUERYMORERESULTS。

### [open] 无 OP_GETSOURCES_OBFU(0x23)/OP_FOUNDSOURCES_OBFU(0x44) 支持

- 维度: server-tcp+server-udp
- 现状: include/ed2k/server/opcodes.hpp:8-24 的 op:: 命名空间里依旧没有 0x23/0x44(全库 grep 该两值只命中 c2c_messages.cpp:22 ET_SOURCEEXCHANGE 与 kad messages.hpp:48, 均无关); src/server/connection.cpp:299 get_sources 恒发 op::GETSOURCES(0x19), :314 恒等 op::FOUNDSOURCES(0x42), 解码器 messages.cpp:177-188 每源只读 u32 id + u16 port, 无 cryptOptions/userHash。
- 还差: 完全未动。前置依赖(存下 IDCHANGE tcpFlags 供判断服务器是否支持 TCPOBFUSCATION)也不存在 —— 见本维度 P1 CT_SERVER_FLAGS 那条的 gap。

### [partial] 登录窗口内的 OP_SERVERMESSAGE 被静默丢弃(订阅发生在 connect_and_login 之后)

- 维度: server-tcp+server-udp
- 现状: 成功路径已修: src/server/connection.cpp:111-120 MessageCapture(RAII, 覆盖 connect_and_login 的多个提前返回点), :166-172 dispatch_push 把 SERVERMESSAGE 落缓存的动作放在 `if(observers->sinks.empty()) return` 之前(:173), 上限 kMaxLoginMessages=8(:28); :243/:265 带出 LoginResult::messages(connection.hpp:29-30); 生产消费方 src/session/session.cpp:1947-1949 逐条 diag.info。
- 还差: 登录被拒那条路径仍然丢 —— 而『server full / banned / 版本要求』正是原发现的核心后果。src/app/server_session.cpp:107-123 login_race_attempt 失败分支只保存 st->last_error 并 conn.close()/析构, 从不读 conn.login_messages(); ServerConnection::login_messages()(connection.cpp:270-272)全库无生产调用方(仅头文件声明 connection.hpp:107)。session.cpp:1933-1937 的失败分支也只打印 error_code。

### [open] IDCHANGE 扩展字段(服务器回报的我方公网 IP/混淆端口)未解析, 而会话另一头用 0.0.0.0 占位自身 IP

- 维度: server-tcp+server-udp
- 现状: src/server/messages.cpp:80-86 decode_id_change 仍只 `ic.id = r.u32()` + `if(r.remaining()>=4) ic.flags = r.u32()`, 其余字节丢弃; include/ed2k/server/messages.hpp:42 IdChange 结构仍只有 id/flags(无 aux_port/reported_ip/obf_port, 全库 grep 这三个名字零命中)。占位侧照旧: src/session/session.cpp:557、:1119、:2205 三处 Kad opts.ip 都是 IPv4::from_dotted("0.0.0.0") 并原样保留『本地公网 IP 未知』注释。
- 还差: 未动: 需要按 payload 长度解析 auxPort/reportedIp(>0xffffff 才采纳)/tcpObfuscationPort 并回填自身公网 IP。

### [open] UDP 取源冷却记账分裂(Session 表 vs 每次 dl.run 的新表)且不持久,任务启动/恢复时同一服务器在 <1300s 内被重复询问

- 维度: server-tcp+server-udp
- 现状: 两张表仍并存: Session 侧 src/session/session.cpp:482-545(UdpSourcePollRecord + mark_udp_source_polls/take_due_udp_source_targets, 挂在 Impl 上, 键 = hash×服务器); dl.run 侧 src/download/download.cpp:3312 仍是 source_reask_supervisor **协程帧内**新建的 `udp_last_poll` 向量, :3390-3397 沿用『表未命中 = 立即到期』。二者之间没有任何桥接: session.cpp:1378-1382 的 udp_source_servers_provider 只回 udp_source_targets(...) 的原始目标表, 不做 due 过滤, 于是 session.cpp:1075-1076 刚 mark 过的那 20 台, 在 supervisor 第一轮(180s 后)仍被判为立即到期而全部重问。两张表都无落盘(prune 只做内存收敛, session.cpp:492-499)。
- 还差: 未动: 需要把冷却表统一到 Session::Impl 一份(provider 直接只返回 due 集合), 并考虑随 .part.met/会话状态持久化。

### [open] pump_until 把任何解析失败的数据报当成致命错误终止整个在途请求,而非跳过继续等

- 维度: server-tcp+server-udp
- 现状: src/server/udp_connection.cpp:134 `if(!decoded) co_return tl::unexpected(decoded.error());`(混淆解码失败)与 :139 `if(!parsed) co_return tl::unexpected(parsed.error());`(parse_udp_datagram 失败)都仍是直接终止整轮请求; 该循环里只有『非目标端点』(:125)和『未知 opcode』(:163)才 continue。
- 还差: 未动: 这两处应改为 continue(保留端点过滤), 只把 socket 级错误与超时当终止条件 —— 否则一个畸形/伪造数据报即可让该台服务器该轮 0 源。

### [open] 应答等待窗硬上限 2s 且 socket 用完即弃,迟到应答永久丢失;失败服务器无退避

- 维度: server-tcp+server-udp
- 现状: 三条都在: (1) 2s 硬上限 —— src/session/session.cpp:224-226 udp_source_poll_timeout 仍 `std::min(per_server_timeout, 2s)`, download 侧同值常量 src/download/download.cpp:927 kUdpGlobalSourcePollTimeout{2s}; (2) socket 用完即弃 —— session.cpp:262-265 与 download.cpp:2586-2589 都是每台每轮 `server::UdpServerConnection conn(ex, target.ip, target.port); ... conn.close();`, 子协程结束即丢弃, 迟到应答无处可去(download.cpp:2608-2609 父协程还会在取消/完成时直接丢弃 out); (3) 无退避 —— 全库无 failCount/nextRetryTime 类记账, udp_source_polls(session.cpp:482-545)与 udp_last_poll(download.cpp:3312)对死活服务器一视同仁同节律。
- 还差: 未动: 至少要给恒超时的服务器记失败数并指数退避; 中期改常驻 socket 的 fire-and-forget(代码注释 session.cpp:221-223 自己也承认那才是正确形态)。

### [open] global_search 无视 udp_flags 恒发 OP_GLOBSEARCHREQ2(0x92),不按能力位在 REQ3/REQ2/REQ 间分流

- 维度: server-tcp+server-udp
- 现状: src/server/udp_connection.cpp:166-173 global_search 签名仍是 (expr, timeout), 不收 udp_flags, opcode 硬编码 `udpop::GLOBSEARCHREQ2`(:168)。对照同文件 get_sources(:174-200)本批已按 udp_flags 在 0x94/0x9A 间分流, 说明分流机制存在但没被套到搜索上。
- 还差: 未动: global_search 需增加 udp_flags 形参并按 eMule 规则在 0x90(LARGEFILES)/0x92(EXT_GETFILES|NEWTAGS)/0x98 间选择。

### [open] KADEMLIA2_REQ 首字节写的是"要几个联系人"而不是 eMule 定义的搜索类型

- 维度: kad
- 现状: src/kad/messages.cpp:367-373 encode_kad2_req 仍是 `writer.u8(count & 0x1F)`;两个生产调用点仍传 KBucket::capacity=10 → 首字节 0x0A(src/kad/network.cpp:575 request_closest、963 run_search 扩张处;request_closest 唯一的内部调用方 network.cpp:738 也传 KBucket::capacity)。应答侧 decode_kad2_req(messages.cpp:383)照旧当 count 用,serve_once 再 min 到 KBucket::capacity(network.cpp:1302)。
- 还差: 未按用途改发 KADEMLIA_FIND_NODE=0x0b / FIND_VALUE=0x02 / STORE=0x04。原 finding 已注明与 eMule/aMule 及 aria2-next 实际可互通(对端只校验 type&0x1f != 0),风险只在按枚举严格校验的第三方实现。

### [open] ASKSHAREDFILESANSWER 条目零 tag(无文件名/大小)且无条件公开全部分享列表

- 维度: upload-share+hash-aich
- 现状: src/peer/c2c_messages.cpp:512-521 encode_shared_files_answer 每条目仍是 hash16 + u32(client_id) + u16(port) + u32(0) 空 tag 集;src/share/upload_session.cpp:400-416 依旧无条件遍历 files_ 全表应答,且 :409-411 现在把 partial_files() 也一并列进去,条目仍只有三元组;全仓库 grep 无任何『谁可浏览共享』开关或 denied 应答。
- 还差: 两条主张都没动,且公开面反而扩大到进行中的下载文件:仍无 FT_FILENAME/FT_FILESIZE tag(aMule 浏览端拿不到可用条目),仍无隐私开关,任何人可无门槛枚举我方全部分享 + 在下 hash。

### [open] >4GB 文件的 AICHANSWER 把 ident≤0xFFFF 的项放进 16 位段、其余放 32 位段(混段),而成熟实现按文件大小整包单段

- 维度: upload-share+hash-aich
- 现状: src/peer/c2c_messages.cpp:736-752 encode_aich_answer 仍是逐项按 `p.identifier <= 0xFFFFu` 分别计数并写进两段(:738-739 计数、:742-746 写 16 位段、:747-752 写 32 位段),没有任何按 file size 整包切换 use32BitIdent 的逻辑。
- 还差: 编码端一行没改,>4GiB 文件仍会发出浅层 ident 落 16 位段、深层落 32 位段的混段包(复核已判定实际互通风险很低,故仍是 P3)。

### [open] 服务器 UDP pump 循环对畸形数据报直接中止整个未决请求, 而非丢弃继续等

- 维度: policy-sources+framing-link
- 现状: src/server/udp_connection.cpp:134 混淆解码失败仍 co_return tl::unexpected(decoded.error()); :138-139 parse_udp_datagram 失败仍 co_return tl::unexpected(parsed.error()) —— 两处都没改成 continue。:142 起仍不校验协议字节即按 opcode 匹配, 而 src/net/udp_framing.cpp:17-31 parse_udp_datagram 也只在 <2 字节或 inflate 失败时报错、不验协议集合(与已修好的 TCP 侧 net/framing.cpp:30-31 白名单形成对照)。
- 还差: 应改为 parse/decode 失败与未知协议字节一律 continue、只在预算耗尽时 timed_out; 现状下服务器发出的截断/坏压缩数据报(或猜中四元组的伪造包)仍能当场作废整轮 GLOBGETSOURCES/GLOBSEARCH。

### [open] UDP SERVER_DESC_RES 旧格式的 name/description 字段顺序读反

- 维度: policy-sources+framing-link
- 现状: src/server/udp_messages.cpp:113-114 旧格式分支原样未动: 仍是 sd.description = r.string16() 在前、sd.name = r.string16() 在后, 连『旧格式：desc 在前 / name 在后』的自证注释都还在。eMule/aMule ServerUDPSocket 的旧格式是 <name_len><name><desc_len><desc>。
- 还差: 需要交换这两行的赋值目标(name 先), 并同步更新固化了错误顺序的 tests/udp_messages_test.cpp:180-184 与 udp_connection_test.cpp:406。

### [partial] 文件链接字段校验缺失: size 无上限且可为 0、数字段接受前缀解析、p= 坏项静默跳过导致 part hash 错位

- 维度: policy-sources+framing-link
- 现状: p= 那一半已修: src/link/ed2k_link.cpp:130-139 改为先收集到临时 phs, 任一项 PartHash::from_hex 失败即 ok=false 整段作废(part_hashes 保持空), 注释明写『位置即语义』的理由。
- 还差: size 那一半没动: :110-111 仍是 std::from_chars(...).ec!=std::errc{} 单条判定 —— 不检查 pr.ptr 是否到达段尾("123abc" 仍解析成 123 并通过), 也没有 0 < size <= 256GiB 的范围门, size=0 与 2^64-1 照收。server 链接的 port(:149)同样只查 ec。天文 size 驱动 part 数/位图分配的内存放大路径仍在。

### [open] TCP GETSOURCES 对 >4GiB 文件不检查服务器 LARGEFILES 能力, 无条件发 64 位扩展载荷

- 维度: policy-sources+framing-link
- 现状: src/server/messages.cpp:38-44 encode_get_sources 仍只按 size>0xFFFFFFFF 决定写 u32(0)+u64, 没有能力形参; src/server/connection.cpp:296-299 ServerConnection::get_sources 签名未变(include/ed2k/server/connection.hpp:95 同), 函数体内也不查 LoginResult.flags。全仓 grep LARGEFILES 的能力分流只出现在 UDP 侧(src/server/udp_connection.cpp:190 `if(udp_flags != 0 && !(udp_flags & udpflag::LARGEFILES)) co_return FoundSources{h, {}}`)。
- 还差: TCP 腿仍缺分流: 两个生产调用点(session.cpp:1016/1173、download.cpp:3346)都直接发, 对无 LARGEFILES 的老服务器仍会送出 size=0 + 尾部 8 字节的畸形请求。

## 已闭合条目

### P0 (5 条)

- OP_OFFERFILES 条目缺少 client_id(4B)+port(2B) 字段, 整包 wire format 错误
- 上传槽/队列条目在绝大多数会话终止路径上永久泄漏:清理只挂在 recv 的 connection_closed 分支,handle()/发送路径的断连与超时不清理,且 tick() 无人调用
- 文件大小恰为 PARTSIZE(9728000)时下载侧跳过 hashset 请求并把 file_hash 当作 part0 的 MD4,该 part 永远校验不过,下载死循环
- 文件 ≤ 184320 字节且 AICH 激活时 verify_block 结构性永假(根即叶,ident==1 被排除),导致小文件下载全源耗尽失败;上传侧对同类文件还会发出带 ident=1 的非法 recovery 包
- 入站连接从不路由给下载状态机, 对端回连发槽的 ACCEPTUPLOADREQ 被上传 sink 吞掉, 排队到头即丢槽

### P1 (20 条)

- LowID 回调 acceptor 握手内阻塞等待对端 EMULEINFO, 而现代 eMule 系客户端在收到带全套 eMule tag 的 HELLOANSWER 后根本不会发 EMULEINFO
- 上传侧 OP_REQUESTPARTS 不校验请求方是否持有上传槽, 排队中的对端可直接抽数据
- 上传会话非正常结束(超时/handle 出错)不释放上传队列条目, 槽位永久泄漏
- OP_COMPRESSEDPART 分段缓冲既不校验 start 属于已请求区间, 也不限制并发挂起分段数, 可被远程放大成 GB 级分配
- get_sources 不校验 OP_FOUNDSOURCES 的 hash, 超时残留应答会造成永久性一位错位串扰
- 入站 OP_CALLBACKREQUESTED 无任何消费者, 我方 LowID 时永远不回连请求方
- 每个 peer 只吃第一封 KADEMLIA2_SEARCH_RES 就 break,丢掉后续 5/6 的源
- 路由表无"已验证/仅听说"之分、无死节点淘汰与替换位,且把未验证联系人直接外发
- 从不回 KADEMLIA2_HELLO_RES_ACK,TAG_KADMISCOPTIONS 解析后被丢弃(含 UDP-firewalled 位)
- Contact 无 udpKey 字段,发往路由表联系人的包 receiverVerifyKey 恒为 0
- 迭代查找是严格串行(alpha=1)且没有任何收敛条件
- OP_REQUESTPARTS 不校验上传槽位,任何对端可完全绕过上传队列直接取数据
- credits 评分方向与 eMule 完全相反(奖励我们喂过数据的对端、惩罚给过我们数据的对端),且 add_downloaded 在生产代码从未被调用
- 进行中下载(.part)完全不参与分享:对端请求我们正在下载的文件一律 FILEREQANSNOFIL
- 16 字节失败形态的 OP_AICHANSWER 不被识别,按解码错误计入损坏重试,3 次后把健康源整个丢弃
- AICH 协商不看对端 HELLO 通告的 AICH 版本(supports_aich 解析后从未使用),对不支持 AICH 的源在上传槽被接受后干等 30s
- MD4/AICH 全文件哈希把整个文件一次读入内存,共享扫描与下载完成路径对大文件必然分配 file_size 字节 RAM
- 待下块队列暂空(块都在别的 worker 在途)时 worker 以成功态永久退休, 尾期一个坏源可拖死整个任务
- read_tag 不做 eMule 约定的"长度为 1 的字符串 tag 名 → 数字 name_id"归一化, 全部仅按 name_id 匹配的解码器对老式 tag 失配
- LOGINREQUEST 的 CT_SERVER_FLAGS 恒为 0, 未向服务器通告 ZLIB/NEWTAGS/UNICODE/LARGEFILES 能力

### P2 (23 条)

- EMULEINFO 的 ET_FEATURES 默认 0x03 向所有源通告 SecureIdent v3, 但引擎没有任何安全识别实现
- TCP 上用 0x93 当 QUEUEFULL——该字节在 eMule TCP 命名空间是 OP_MULTIPACKETANSWER, 收发两侧都错
- decode_search_result 不解析 FT_FILESIZE_HI(0x3A), >4GiB 结果文件大小按模 4GiB 截断
- 重连/换服后不重新发布分享列表, OFFERFILES 只在 set_shared_dirs 里发一次
- pump_until 把任意 OP_REJECT 一律映射为 login_rejected 并中止当前前台请求
- Kad UDP 密钥是写死的编译期常量 0x4b414432,既不随机也不持久化
- bootstrap 把整份 nodes.dat 一次性广播出去,且 seeds 未做任何有效性过滤
- 应答 SEARCH_RES 时不按 50 条分包,单包最多塞 300 条;Kad 包也从不 zlib 打包
- 索引 publish 时采信发布者自报的 TAG_SOURCEIP,使我方成为源注入反射器
- 无条件接受 buddy 角色,但 KADEMLIA_CALLBACK_REQ 是彻底的黑洞
- 写出的 nodes.dat 是私有格式(自造 magic),eMule/aMule 无法读取
- KADEMLIA2_SEARCH_KEY_REQ 的受限搜索(0x8000)被判为错误而静默不应答;start_position 解析后被忽略
- OP_REQFILENAMEANSWER 文件名长度字段写成 u32,eMule 线格式是 u16
- TCP 队满应答复用 0xC5/0x93,与 eMule TCP 命名空间的 OP_MULTIPACKETANSWER 冲突;eMule 标准 TCP 无 QUEUEFULL 报文
- REQUESTPARTS 无单块长度上限,压缩路径一次性把整段请求读进内存
- 排队序完全忽略等待时间,晚到的高分者永久插队
- 上传侧 AICHREQUEST 服务失败(master 不符/part 越界等)以错误终止整个会话断开对端,而非回 16 字节失败 AICHANSWER
- FILEREQANSNOFIL 判 terminal 永久除名, 缺 aMule 45min 到期复活语义
- 只识别 eMule OP_QUEUERANKING(0x60), 不识别 eDonkey OP_QUEUERANK(0x5C), 老客户端的排队通知被当静默超时
- ed2k 链接不支持标准 |sources,host:port,...| 字段, 直连源被静默丢弃
- 链接解析/生成不做 percent 编解码, 浏览器复制的 %7C 链接整体拒绝, 名字里的 %20 原样保留
- nodes.dat 写出私有 "KAD2" magic 格式, eMule/aMule/aria2-next 均无法读取; 读侧丢弃 udpkey/verified
- tag 解析不支持 TAGTYPE_BOOL(0x05)/BOOLARRAY(0x06), 单个此类 tag 导致整包丢弃

### P3 (25 条)

- 上传侧 EMULEINFOANSWER 用默认构造 MuleInfo, 把 extended_requests_version=2 通告出去, 违反引擎自己文档化的『必须保持 0』不变量
- HELLO misc1 与 EMULEINFO 通告 SourceExchange1 版本 3, 但 SX1(OP_REQUESTSOURCES 0x81 / OP_ANSWERSOURCES 0x82)完全没有实现
- FILESTATUS 应答不校验回显的 file hash 与请求 hash 一致
- 不识别 OP_QUEUERANK(0x5C), 老式 eDonkey/兼容客户端的排队通知被当作沉默
- 放弃一个正在传输的源时从不发 OP_CANCELTRANSFER
- I64 数据/请求包的协议标记与 12 字节 QUEUERANKING: 我方按 eMule 标准, aria2-next 是错的
- 搜索数值约束把 u64 直接截断成 u32, 不支持 0x08 64 位数值项
- 登录不发 CT_EMULE_VERSION(0xFB) tag
- LARGEFILES 有而 EXT_GETSOURCES2 无的服务器,对 >4GiB 文件照发老版 0x9A 裸 hash —— 与 aria2 分歧但与 eMule 一致
- 关键字 target 的字节序:我方与 eMule 一致,aria2-next 是错的
- HASHSETREQUEST 对 part_hashes 为空的文件静默不答
- OP_FILEDESC 方向弄反:把远端下载方发来的评分/评论写进我们自己共享文件的元数据
- MULTIPACKET_EXT 的 u64 声明大小解析后被丢弃,不与本地文件大小比对
- TCP OP_QUEUERANKING 我方用 0xC5 协议 + 12 字节载荷,aria2-next 用 eDonkey 协议 + 4 字节 u32(divergent-ok)
- SENDINGPART_I64 协议标记:我方按 aMule 用 eMule 协议且逐包按实际偏移选宽窄,aria2-next 恒用 eDonkey 协议整请求锁定(divergent-ok)
- MULTIPACKET 以多个独立标准应答包回复而非 OP_MULTIPACKETANSWER 聚合包(divergent-ok)
- 数据包粒度:我方按 10240 字节分片发送(eMule 惯例),aria2-next 每个请求区间一整包(divergent-ok)
- decode_aich_answer 强制要求尾部 count32 字段在场,V1 形态(仅 16 位段、无尾零)的 recovery 包被整包拒收
- ed2k 链接 h= 的 base32 解码只认大写,小写 AICH root 被静默丢弃
- 对单 part 文件的 OP_HASHSETREQUEST 回 count=1(内容为 file_hash),成熟实现回 count=0 或不答
- AICH 用作全量逐块前置校验而非 eMule 的失败后恢复(ICH)——行为更强但每 part 多一次 RTT(divergent-ok)
- 握手/连接阶段的 timed_out 被并入 asked_for_file 档吃 600s 退避, 未发过文件请求也按防封禁节律等待
- 收到 QUEUERANKING 后保持 TCP 被动等 ACCEPTUPLOADREQ(对照收到即断连)
- TCP 帧头不校验协议字节, 未知协议(如 0x00)帧被当正常包上交而非断连
- server.met 不支持 dynIP 服务器条目(ST_DYNIP 0x85), 域名型服务器沦为 0.0.0.0 死条目
