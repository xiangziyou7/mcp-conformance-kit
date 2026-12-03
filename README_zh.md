# mcp-conformance-kit

[English](README.md)

在本机验证 Model Context Protocol 服务端的协议与工具契约。验证器建立会话，遍历服务端声明的工具、资源和提示词，构造调用参数，并把失败定位到具体交互。已有会话记录也可以离线审计。

支持 Python 3.11 及以上版本，采用 Apache-2.0 许可证。唯一直接运行依赖为 Pydantic v2。

## 快速验证

```console
python -m pip install .
mck verify-stdio --cmd python -m mcp_conformance_kit.reference_servers --junit junit.xml --sarif findings.sarif --html scorecard.html
mck benchmark --check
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
| `mck benchmark --check --json` | 执行六组发布基准并比对固定摘要 |
| `mck report --from-benchmark --out scorecard.html` | 生成包含内嵌 SVG 的单文件基准报告 |

也可使用完整命令名 `mcp-conformance-kit`。子进程命令按参数数组传递。如果服务端自身需要 `--json` 等同名参数，可先写报告选项，再用 `--cmd --` 引出完整服务端命令。退出码 0 表示已执行检查通过，1 表示契约失败或基准摘要变化，2 表示用法、输入或读写错误。

## 转录格式与 Python 接口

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

## 发布验收

六组基准覆盖合规内存服务、真实 stdio 子进程、十种单项缺陷、分页、转录回放和三种报告。检出率与误报数的统计范围是内置参考样本。摘要包含检查证据，排除耗时与主机路径。

```console
python -m pip install pytest ruff mypy
python -m pytest -q
ruff check src tests benchmarks
mypy --strict src
python benchmarks/run_bench.py --check
```

CI 矩阵覆盖 Ubuntu、Windows 和 Python 3.11、3.12、3.13。组合式 GitHub Action 接受 JSON 参数数组 `command` 或记录路径 `transcript`，省略两者时运行固定摘要基准。调用前需选择 Python 3.11 或更高版本。

协议范围、传输限制与报告含义见[架构说明](docs/ARCHITECTURE.md)。
