# ReverseOps Agent M1 调研与可行性验证：Router + File Identification

> 日期：2026-06-06  
> 阶段：M1  
> 前置依赖：M0 安全骨架已通过验证（17 tests passed）

## 1. 目标

M1 目标是在不执行样本、不调用外部逆向工具的前提下，实现安全的文件识别与分析路由基础能力。

M1 不做 APK/PE 深度解析，只做：

- 样本路径读取前校验；
- 文件 hash / size 计算；
- magic bytes 识别；
- APK / PE / Unknown 类型判定；
- 根据类型选择 analyzer key；
- 记录审计事件；
- 为 M2/M3/M4 提供稳定输入模型。

## 2. 可行性调研

### 2.1 APK 识别

APK 本质是 ZIP 文件，但普通 ZIP 不等于 APK。M1 采用两阶段识别：

1. magic bytes 是否为 ZIP：`PK\x03\x04`、`PK\x05\x06`、`PK\x07\x08`；
2. zip entries 是否包含 `AndroidManifest.xml`。

优点：

- 纯 Python 标准库 `zipfile` 可实现；
- 不依赖 apktool/jadx；
- 不执行样本；
- 可区分普通 ZIP 和 APK。

风险与应对：

- 畸形 ZIP 可能触发解析异常：捕获异常并降级为 `unknown` 或 `zip`；
- zip bomb 风险：M1 只读取目录项，不解压文件内容；
- 极大 central directory 风险：后续可加文件大小限制，M1 先记录 size。

### 2.2 PE 识别

PE 文件识别采用：

1. 文件开头是否为 `MZ`；
2. 读取 DOS Header `e_lfanew`；
3. `e_lfanew` 指向处是否为 `PE\0\0`；
4. Machine 字段粗略判断 `x86`、`x64`、`arm64` 或 `unknown`。

优点：

- 纯 Python binary read 可实现；
- 不依赖 pefile/lief；
- 不执行样本；
- 足以支持 M1 Router。

风险与应对：

- 畸形 e_lfanew 越界：检查文件大小和 seek 范围；
- 伪造 MZ：必须同时满足 PE signature；
- 不是完整解析器：深度解析留到 M3。

### 2.3 Unknown 文件

非 APK/PE 文件应被识别为 `unknown`，Router 不得误派 Analyzer。Unknown 文件可以生成 metadata，但不得进入 APK/PE analyzer。

## 3. 设计决策

### 3.1 数据模型

新增 `FileIdentity`：

```python
@dataclass(frozen=True)
class FileIdentity:
    path: Path
    sha256: str
    sha1: str
    md5: str
    size: int
    kind: FileKind
    mime_hint: str
    architecture: str | None = None
```

`FileKind`：

- `APK`
- `PE`
- `ZIP`
- `UNKNOWN`

### 3.2 Router 输出

新增 `AnalysisRoute`：

```python
@dataclass(frozen=True)
class AnalysisRoute:
    kind: FileKind
    analyzer: str | None
    reason: str
```

路由规则：

| kind | analyzer |
|---|---|
| APK | `apk` |
| PE | `pe` |
| ZIP | `None` |
| UNKNOWN | `None` |

## 4. 安全约束

M1 必须遵守：

- 不执行输入文件；
- 不解压 APK/ZIP 内容；
- 不调用外部工具；
- 只读取必要 header 和 zip entries；
- 文件不存在、目录、权限错误必须明确报错；
- 审计记录 `file_identified` 和 `route_selected`。

## 5. 测试计划

M1 必须包含以下测试：

| 测试 | 目的 |
|---|---|
| 识别最小合法 PE | 验证 MZ + PE signature |
| MZ 但无 PE signature | 防止误判 |
| 识别最小 APK-like ZIP | 验证 AndroidManifest.xml entry |
| 普通 ZIP 不判为 APK | 防止误路由 |
| 普通文本为 unknown | 默认安全 |
| 不存在文件报错 | 输入校验 |
| 目录输入报错 | 输入校验 |
| Router APK -> apk | 路由正确 |
| Router PE -> pe | 路由正确 |
| Router unknown -> None | 拒绝误派 |
| 集成审计事件 | 确认记录 file_identified / route_selected |

## 6. 开发结论

M1 可行，且应立即开发。实现应继续使用 TDD，不引入第三方依赖，不接入 jadx/apktool/pefile/lief。这样能确保 M1 是安全、轻量、可测试的基础层。
