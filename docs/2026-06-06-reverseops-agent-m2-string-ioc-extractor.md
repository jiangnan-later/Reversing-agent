# ReverseOps Agent M2 调研与可行性验证：String / IOC Extractor

> 日期：2026-06-06  
> 阶段：M2  
> 前置依赖：M0 安全骨架、M1 文件识别与路由、CLI 部署均已通过验证

## 1. 目标

M2 的目标是在不执行样本、不调用外部工具的前提下，实现轻量字符串提取和 IOC 线索提取能力，并把结果集成到 `reverse-agent analyze` 输出与 workspace `parsed/` 产物中。

M2 仍然不是深度 APK/PE Analyzer；它只做跨文件类型通用的静态线索提取。

## 2. 范围

### 2.1 允许能力

- 从本地样本中提取 ASCII 可打印字符串；
- 从本地样本中提取 UTF-16LE 可打印字符串；
- 提取 URL、域名、IPv4、邮箱、Windows 路径、注册表路径；
- 对疑似 token/key/session 等敏感值应用 Masker；
- 将 parsed JSON 写入 workspace；
- 将提取结果纳入 CLI `analyze --json` 输出摘要。

### 2.2 禁止能力

- 不执行样本；
- 不调用 `strings` 外部命令；
- 不解包 APK；
- 不解析 PE section；
- 不联网验证 IOC；
- 不生成攻击建议。

## 3. 可行性验证

### 3.1 字符串提取

使用 Python 标准库即可实现：

- ASCII：扫描 `0x20-0x7E` 连续字节；
- UTF-16LE：扫描 `printable byte + 0x00` 序列；
- 默认最小长度：4；
- 默认最大返回数量：1000；
- 不加载超大文件策略后续可加，M2 先复用当前本地读能力。

可行性：高。

### 3.2 IOC 提取

使用正则即可初步提取：

| IOC | 策略 |
|---|---|
| URL | `http://` / `https://` 起始 |
| IPv4 | 四段数字 + 0-255 校验 |
| 邮箱 | 常规 email regex |
| 域名 | 基础域名 regex，排除明显文件名 |
| Windows 路径 | 盘符路径 |
| 注册表路径 | `HKLM` / `HKCU` / `HKEY_...` |

可行性：中高。误报不可避免，因此 M2 输出名称为 `indicators` 而非漏洞结论。

### 3.3 敏感信息处理

IOC 与字符串中可能包含 token/key。M2 必须：

- CLI 输出使用 mask 后文本；
- `parsed/iocs.json` 中不保存明文 secret；
- 如需关联，保存 masked value 和 sha256；
- raw 样本不复制到 workspace。

## 4. 数据结构

```python
@dataclass(frozen=True)
class ExtractedString:
    value: str
    encoding: str
    offset: int

@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    source: str
```

## 5. Workspace 产物

M2 analyze 后新增：

```text
parsed/
  strings.json
  iocs.json
```

## 6. 测试计划

- ASCII 字符串提取；
- UTF-16LE 字符串提取；
- 短字符串过滤；
- URL / IPv4 / email / domain / Windows path / registry path 提取；
- URL query secret 脱敏；
- CLI analyze 写入 `parsed/strings.json` 与 `parsed/iocs.json`；
- CLI JSON 输出包含 `strings_count` 与 `iocs_count`。

## 7. 结论

M2 可行，适合立即开发。它不扩大攻击面，不引入第三方依赖，不调用外部工具，是后续 PE/APK 深度分析之前的必要基础能力。
