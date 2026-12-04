# mcp-conformance-kit v1.3.0

[English](README.md)

在本机验证 Model Context Protocol 服务端的协议与工具契约。验证器建立会话，遍历服务端声明的工具、资源和提示词，构造调用参数，并把失败定位到具体交互。已有会话记录也可以离线审计。

支持 Python 3.11 及以上版本，采用 Apache-2.0 许可证。唯一直接运行依赖为 Pydantic v2。

## 快速验证

```console
python -m pip install .
mck verify-stdio --cmd python -m mcp_conformance_kit.reference_servers --junit junit.xml --sarif findings.sarif --html scorecard.html
mck benchmark --profile 1.3.0 --check
```

下面的参考服务端会返回缺少正文的文本块。运行后可在报告中查看失败的工具和规则。

```console
mck verify-stdio --cmd python -m mcp_conformance_kit.reference_servers --defect malformed-content
```

主动验证会**实际调用服务端声明的工具**。请使用状态可重置、能够接受代表性有效参数的本地测试实例。默认检查初始化前拒绝调用、分页顺序稳定性与无效游标。需要首先接收初始化请求的服务端可使用 `--relaxed-lifecycle`。对于未声明的能力或当前版本无法判定的 schema，报告记录 SKIP 和原因。

## 命令

| 命令 | 结果 |
| --- | --- |
| `mck verify-stdio --cmd PROGRAM ARG... --json` | 输出规范化的 JSON 检查结果、失败数与摘要 |
| `mck verify-transcript --input session.ndjson --json` | 按记录顺序审计已发生的交互 |
| `mck check-http --json` | 检查内存参考服务的 HTTP 会话、响应格式和 SSE 断线续传 |
| `mck stress --seed 7 --requests 64 --max-in-flight 8 --json` | 检查并发请求与响应的对应关系、背压和虚拟延迟分位数 |
| `mck check-auth --server compliant --json` | 在内存中执行八条 OAuth 授权检查 |
| `mck audit-security --snapshot candidate.json --baseline baseline.json --json` | 检查工具描述、输入约束及相对可信快照的变化 |
| `mck check-extensions --trace trace.json --out report.json` | 离线核对一次会话的采样、表单征询与根目录访问记录 |
| `mck check-resources --trace resources_trace.json --out report.json` | 按事件顺序离线检查资源、订阅和提示词交互 |
| `mck benchmark --profile 1.3.0 --check --json` | 执行十六个发布场景并比对固定摘要 |
| `mck report --profile 1.3.0 --from-benchmark --out scorecard.html` | 生成按规则显示故障检出结果的单文件 HTML 报告 |
| `mck snapshot-stdio --cmd PROGRAM ARG... --out baseline.json` | 保存服务端契约快照和 SHA-256 指纹 |
| `mck diff-contracts --baseline baseline.json --candidate candidate.json --fail-on-breaking --json` | 按 JSON Pointer 列出变更，遇破坏性变更返回 1 |
| `mck export-schemas --profile 1.3.0 --out-dir schemas` | 导出十六个 Draft 2020-12 模式文件、SHA-256 索引和四个版本的发布包 |

也可使用完整命令名 `mcp-conformance-kit`。子进程命令按参数数组传递。如果服务端自身需要 `--json` 等同名参数，可先写报告选项，再用 `--cmd --` 引出完整服务端命令。退出码 0 表示已执行检查通过，1 表示契约失败或基准摘要变化，2 表示用法、输入或读写错误。

## 转录格式与 Python 接口

`check-resources` 从 JSON 对象的 `capabilities` 读取初始化时服务端声明的能力，再按 `events` 的顺序检查记录。`RES-001` 至 `RES-010` 覆盖能力声明、资源列表与分页、URI 模板、读取请求与内容、订阅生命周期、更新通知，以及提示词参数和消息中的嵌入资源。省略 `--out` 时，报告写入标准输出。

```console
python -c "from pathlib import Path; from mcp_conformance_kit import canonical_json, reference_resources_trace; Path('resources_trace.json').write_text(canonical_json(reference_resources_trace()), encoding='utf-8')"
mck check-resources --trace resources_trace.json
```

合规样例覆盖全部十条规则。向 `reference_resources_trace` 传入规则编号可生成单故障样例，例如 `RES-008` 会生成一条没有对应订阅的资源更新通知。

`check-extensions` 读取一个 UTF-8 JSON 对象。`capabilities` 记录客户端在初始化时声明的能力，`events` 按发生顺序记录已配对的交互与文件访问。将下面的示例保存为 `trace.json`，运行命令表中的检查可得到三条通过记录。省略 `--out` 时，报告写入标准输出。

```json
{
  "capabilities": {"roots": {}},
  "events": [
    {"method": "roots/list", "result": {"roots": [{"uri": "file:///workspace/app"}]}},
    {"method": "file/access", "source": "tool", "operation": "read", "uri": "file:///workspace/app/data"}
  ]
}
```

Python 接口 `reference_extensions_trace()` 提供完整的合规样例。传入规则编号可生成对应故障，例如 `EXT-010` 会将访问目标改成名称前缀相同的相邻目录。事件字段与规则定义见[架构说明](docs/ARCHITECTURE.md#offline-client-extensions)。

升级前后分别用 `snapshot-stdio` 启动新会话并保存快照，再用 `diff-contracts` 比较。采集只需初始化并读取清单。比较覆盖工具输入限制、输出保证、资源、提示词参数与能力声明。省略 `--fail-on-breaking` 可仅查看变更。

采用 UTF-8 NDJSON，每行保存一次请求及其对应回复。通知没有回复时使用 JSON null。以下单行文件可直接交给转录审计命令。

```json
{"request":{"jsonrpc":"2.0","id":"ping","method":"ping"},"response":{"jsonrpc":"2.0","id":"ping","result":{}}}
```

主动套件的完整记录还可通过 `TranscriptReplayTransport` 严格回放。验证后调用 `assert_exhausted()` 可检查是否存在未消费记录。

```python
from mcp_conformance_kit import InMemoryServerTransport, verify
from mcp_conformance_kit.reference_servers import CompliantReferenceServer

transport = InMemoryServerTransport(CompliantReferenceServer())
try:
    result = verify(transport)
finally:
    transport.close()
print(result.failures, result.digest)
```

## 授权与工具安全

`mck check-auth` 使用合成令牌，在内存中检查受保护资源元数据、Bearer 质询、权限范围、受众绑定、过期或畸形令牌、PKCE S256、URI 传输安全及凭据泄露。运行 `mck check-auth --server faulty_scope --json` 可查看 AUTH-003 的失败记录。自定义内存适配器可通过 `run_auth_conformance` 接入。

用 `snapshot-stdio` 采集契约后，将文件交给 `audit-security --snapshot`。报告以 JSON Pointer 定位可疑描述、不可见字符、工具名冲突及缺少约束的参数。指定可信版本的 `--baseline` 后，还会比较同名工具的描述、额外属性和新增诊断参数。两条命令均可用 `--html`、`--junit` 或 `--sarif` 导出结果。

## 发布验收

TEX #11 的 Best-of-2 2x2 交叉验证用两套候选测试分别检查两份实现。混合实现采用候选 B 的多层 URI 解码检查，并修复候选 A 测出的回复字段、能力拒绝和读取请求校验问题。

1.3.0 的十六个场景包含此前的十四项。S15 检查八个资源与订阅故障，S16 检查两个提示词故障，其中一个位于消息的嵌入资源。每个故障都必须只触发预期规则，合规样例必须零误报。顺序合并 `scenarios` 和 `extended_scenarios` 即可复算摘要。CLI 的 `benchmark`、`report` 与 `export-schemas` 默认使用 1.1.0，可显式选择 1.2.0 或 1.3.0。发布脚本默认验证 1.3.0。

自定义内存 HTTP 适配器可实现 `handle(HttpRequest) -> HttpResponse`，然后调用 `run_http_conformance(app)`。续传检查需要初次 GET 提供至少三条事件。使用 `mck check-http --defect replay_inclusive` 可观察重连后重复投递的事件。使用 `mck stress --defect swapped_response_id --json` 可观察响应 ID 与回显不匹配的记录。两个命令都支持 `--junit`、`--sarif` 和 `--html`。

```console
python -m pip install pytest ruff mypy
python -m pytest -q
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy --strict src
python benchmarks/run_suite.py --check
```

CI 矩阵覆盖 Ubuntu、Windows 和 Python 3.11、3.12、3.13。组合式 GitHub Action 接受 JSON 参数数组 `command` 或记录路径 `transcript`。将 `snapshot` 与 `command` 一起提供可保存快照，同时指定 `baseline` 和 `candidate` 可检查破坏性变更，使用 `schema-dir` 可导出模式。无输入时运行固定摘要基准。调用前需选择 Python 3.11 或更高版本。

协议范围、传输限制与报告含义见[架构说明](docs/ARCHITECTURE.md)。
