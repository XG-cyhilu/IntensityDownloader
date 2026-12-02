# Volt 统一请求协议

壳（WebView2 前端）、`ints-dl.exe`、以及各引擎适配器之间只有这一份协议。所有字段按本文件为准，新增字段向后兼容，删除或改语义必须升 `version`。

## 1. 请求

壳发给核心的是一份 JSON 对象：

```json
{
  "version": 1,
  "id": "job-20261201-0001",
  "source": "https://example.com/a.bin",
  "mirrors": ["https://mirror.example.com/a.bin"],
  "targetDir": ".ints-dl/ints.dl.downloads",
  "filename": "",
  "engine": "auto",
  "options": {
    "splits": 64,
    "connections": 16,
    "maxSpeed": 0,
    "resume": true,
    "headers": { "Referer": "https://example.com" },
    "proxy": ""
  },
  "verify": { "alg": "sha256", "hex": "" },
  "priority": "normal"
}
```

字段说明：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `version` | int | 是 | 协议版本，当前 1 |
| `id` | string | 是 | 壳生成的任务标识，全生命周期不变 |
| `source` | string | 是 | 一个 URI：http(s)/ftp、magnet、ed2k、torrent 文件路径 |
| `mirrors` | string[] | 否 | 备用源，适配器决定怎么用 |
| `targetDir` | string | 是 | 相对 exe 或绝对路径，只用于拼输出路径 |
| `filename` | string | 否 | 空则从源或 Content-Disposition 推导 |
| `engine` | string | 是 | `auto` 或具体引擎 id |
| `options.splits` | int | 否 | 期望分段数，0 表示用引擎默认 |
| `options.connections` | int | 否 | 期望并发连接，0 表示用引擎默认 |
| `options.maxSpeed` | int | 否 | 字节/秒，0 不限 |
| `options.resume` | bool | 否 | 是否允许续传，默认 true |
| `options.headers` | object | 否 | 附加请求头 |
| `options.proxy` | string | 否 | 代理，空则用全局设置 |
| `verify.alg` | string | 否 | `md5` / `sha1` / `sha256` / `sha512` |
| `verify.hex` | string | 否 | 期望摘要，空则跳过 |
| `priority` | string | 否 | `high` / `normal` / `low` |

## 2. 派发规则

1. `engine != auto`：先看该引擎能否处理，再看能力表是否满足 `splits` / `connections` / `maxSpeed` / `resume`；任一不满足直接拒绝（错误码 409），不静默降级。
2. `engine == auto`：在能处理该 URI 的引擎里挑能力最强的，评分 = `maxSplits + maxConnections`，BT / ed2k 各加 2。
3. 找不到可用引擎返回 404；引擎拒绝入队返回 500。

## 3. 引擎能力表

| 引擎 | http | ftp | range | resume | 限速 | 校验 | 最大连接 | 最大分段 | 形态 |
|---|---|---|---|---|---|---|---|---|---|
| zoe | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 32 | 32 | 进程内 |
| hydra | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 自适应 | 自适应 | 进程内（dll） |
| aria2 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 16 | 64 | 子进程 RPC |
| got | ✓ | ✗ | ✓ | ✓ | ✗ | ✗ | 自适应 | 自适应 | 子进程 |
| gdl | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | 自适应 | 自适应 | 子进程 |
| go-bt | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | 不限（peers） | 不适用 | 子进程 agent |
| ed2k | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | 不限（来源） | 不适用 | 进程内 |

## 4. 事件

核心推给壳的是增量事件，不是全量状态：

```json
{
  "version": 1,
  "id": "job-20261201-0001",
  "state": "running",
  "progress": { "done": 1048576, "total": 10485760, "speed": 524288, "connections": 8, "peers": 0 },
  "message": ""
}
```

`state` 取值：`queued` / `connecting` / `running` / `paused` / `merging` / `done` / `failed` / `canceled`。

约定：进度事件最多每 100ms 一条，由核心合并，引擎自身的高频回调不直接透传前端。

## 5. 错误码

| 码 | 含义 |
|---|---|
| 400 | 请求字段非法 |
| 404 | 无引擎可处理该 URI |
| 409 | 指定引擎能力不满足 |
| 500 | 引擎拒绝入队 |
| 501 | 引擎运行期故障 |
| 507 | 目标路径不可写 |
