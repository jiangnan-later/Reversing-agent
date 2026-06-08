# ReverseOps Agent

ReverseOps Agent 是一个面向授权逆向测试与安全审计的轻量级静态分析智能体原型。当前版本聚焦 Android APK 与 Windows PE 的基础静态分析，提供 CLI 入口、样本识别、路由、字符串 / IOC 提取、PE 解析、APK 元信息解析、workspace 归档和审计日志。

> 适用边界：仅用于自有样本、授权测试、企业内部审计、逆向研究和 CTF 学习。项目不会执行样本，不提供漏洞利用链、免杀、持久化、凭据窃取或规避检测能力。

## 功能特性

- **安全骨架**
  - Policy Engine：危险操作默认拒绝。
  - Workspace：隔离 `raw/`、`parsed/`、`reports/`、`audit/` 目录。
  - Audit Logger：记录 JSONL 审计事件。
  - Tool Runner：argv-only 设计，禁止 shell 命令字符串。
  - Sensitive Data Masker：对疑似 token、key、session 等敏感值脱敏。

- **文件识别与路由**
  - APK、PE、ZIP、Unknown 类型识别。
  - SHA256、SHA1、MD5、文件大小、MIME hint。
  - APK 路由到 `apk`，PE 路由到 `pe`。

- **通用静态提取**
  - ASCII 字符串提取。
  - UTF-16LE 字符串提取。
  - URL、IPv4、邮箱、域名、Windows 路径、注册表路径等 IOC 线索提取。
  - URL query 中的敏感字段默认脱敏。

- **PE Analyzer MVP**
  - DOS Header / PE Signature 校验。
  - COFF Header、Optional Header 基础字段。
  - Machine、Subsystem、Image Base、Entry Point RVA。
  - Section Table 与 entropy。
  - 基础 Import Directory 解析。

- **APK Analyzer MVP**
  - APK ZIP 容器目录枚举。
  - 文本 `AndroidManifest.xml` 元信息解析。
  - package、version、minSdk、targetSdk。
  - permissions、Activity、Service、Receiver、Provider。
  - debuggable、allowBackup、usesCleartextTraffic、networkSecurityConfig。
  - DEX、native libraries、assets、resources、signature files。
  - 基础静态 findings。

## 当前安全边界

当前版本默认禁止：

- 执行 APK / EXE / DLL；
- 安装 APK；
- 调用 adb、Wine、模拟器；
- 调用 Frida、objection；
- 调用 apktool、jadx、aapt、dumpbin、rabin2、objdump；
- 联网运行样本；
- 自动生成攻击链、免杀、持久化、凭据窃取或绕过检测方案。

真实 APK 常见的二进制 `AndroidManifest.xml` 目前会安全降级：

```json
{
  "binary_manifest": true,
  "warnings": [
    "binary AndroidManifest.xml parsing is not implemented in M4"
  ]
}
```

完整 AXML 解析计划放在后续 M4.1 阶段。

## 环境要求

- Python >= 3.10
- pip
- pytest（仅开发和测试需要）
- Git（源码部署需要）

项目核心实现目前只依赖 Python 标准库。

## 快速部署

### 方式一：源码方式部署（推荐）

```bash
# 克隆仓库
git clone git@github.com:jiangnan-later/Reversing-agent.git
cd Reversing-agent

# 安装测试依赖
python3 -m pip install pytest

# 安装 CLI
python3 -m pip install .

# 查看帮助
python3 -m reverse_agent.cli --help
```

如果你的环境没有生成 `reverse-agent` 命令，也可以直接使用模块方式运行：

```bash
python3 -m reverse_agent.cli --help
```

### 方式二：本机 wrapper 部署

如果你希望在服务器上直接使用 `reverse-agent` 命令，可以创建 wrapper：

```bash
cat >/usr/local/bin/reverse-agent <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd /path/to/Reversing-agent
exec python3 -m reverse_agent.cli "$@"
EOF

chmod +x /usr/local/bin/reverse-agent
reverse-agent --help
```

请将 `/path/to/Reversing-agent` 替换为你的实际项目目录。

## 基本使用

### 1. 查看帮助

```bash
reverse-agent --help
```

输出示例：

```text
usage: reverse-agent [-h] {identify,route,analyze} ...

ReverseOps Agent safe static-analysis CLI

positional arguments:
  {identify,route,analyze}
    identify            Identify a local sample without executing it
    route               Identify and choose the MVP analyzer route
    analyze             Create workspace, identify sample, and route it
```

### 2. 识别样本类型

```bash
reverse-agent identify ./sample.apk --json
reverse-agent identify ./sample.exe --json
reverse-agent identify ./archive.zip --json
```

输出示例：

```json
{
  "architecture": null,
  "kind": "apk",
  "md5": "...",
  "mime_hint": "application/vnd.android.package-archive",
  "path": "/absolute/path/sample.apk",
  "sha1": "...",
  "sha256": "...",
  "size": 12345
}
```

### 3. 查看分析路由

```bash
reverse-agent route ./sample.apk --json
reverse-agent route ./sample.exe --json
```

路由规则：

| 文件类型 | Analyzer |
|---|---|
| APK | `apk` |
| PE | `pe` |
| ZIP | `null` |
| Unknown | `null` |

### 4. 执行静态分析

```bash
reverse-agent analyze ./sample.apk \
  --workspace ./workspace \
  --json
```

分析完成后会创建：

```text
workspace/<sha256>/
  raw/
  parsed/
    strings.json
    iocs.json
    apk.json      # 仅 APK 样本生成
    pe.json       # 仅 PE 样本生成
  reports/
  audit/
    events.jsonl
```

### 5. 分析 PE 样本

```bash
reverse-agent analyze ./sample.exe --workspace ./workspace --json
```

PE 样本会生成：

```text
workspace/<sha256>/parsed/pe.json
```

其中包含：

- machine；
- optional header magic；
- image base；
- entry point RVA；
- subsystem；
- sections；
- entropy；
- imports；
- warnings。

### 6. 分析 APK 样本

```bash
reverse-agent analyze ./sample.apk --workspace ./workspace --json
```

APK 样本会生成：

```text
workspace/<sha256>/parsed/apk.json
```

其中包含：

- package；
- versionCode / versionName；
- minSdk / targetSdk；
- permissions；
- components；
- debuggable / allowBackup / usesCleartextTraffic；
- dex_files；
- native_libraries；
- asset_files；
- resource_files；
- signature_files；
- findings；
- warnings。

## 示例：完整流程

```bash
# 1. 识别文件
reverse-agent identify ./sample.apk --json

# 2. 查看路由
reverse-agent route ./sample.apk --json

# 3. 执行分析
reverse-agent analyze ./sample.apk --workspace ./workspace --json

# 4. 查看 APK 解析结果
cat ./workspace/<sha256>/parsed/apk.json

# 5. 查看审计日志
cat ./workspace/<sha256>/audit/events.jsonl
```

## 开发与测试

### 安装测试依赖

```bash
python3 -m pip install pytest
```

### 运行测试

```bash
python3 -m pytest -q
```

当前基线：

```text
51 passed
```

### 编译检查

```bash
python3 -m compileall reverse_agent
```

### 基础安全扫描

```bash
python3 - <<'PY'
from pathlib import Path
for p in Path('reverse_agent').rglob('*.py'):
    text = p.read_text(encoding='utf-8')
    if 'shell=True' in text or 'os.system' in text:
        raise SystemExit(f'unsafe shell pattern in {p}')
print('security scan: no shell=True/os.system patterns')
PY
```

## 项目结构

```text
reverse-agent-design/
  reverse_agent/
    cli.py
    analyzers/
      apk.py
      pe.py
    core/
      audit.py
      identification.py
      ioc.py
      masker.py
      policy.py
      router.py
      strings.py
      tool_runner.py
      workspace.py
  tests/
  docs/
  tasks/
  pyproject.toml
  README.md
```

## 文档索引

- [PRD](./tasks/prd-reverseops-agent.md)
- [架构设计](./docs/2026-06-06-reverseops-agent-architecture.md)
- [安全策略与开发准入](./docs/2026-06-06-reverseops-agent-security-policy.md)
- [M3 PE Analyzer 设计](./docs/2026-06-07-reverseops-agent-m3-pe-analyzer.md)
- [M4 APK Analyzer 设计](./docs/2026-06-07-reverseops-agent-m4-apk-analyzer.md)

## Roadmap

| 阶段 | 状态 | 内容 |
|---|---|---|
| M0 | 已完成 | Policy / Workspace / Audit / Masker / ToolRunner |
| M1 | 已完成 | 文件识别与路由 |
| M2 | 已完成 | 字符串与 IOC 提取 |
| M3 | 已完成 | PE Analyzer MVP |
| M4 | 已完成 | APK Analyzer MVP |
| M4.1 | 计划中 | Android Binary XML / AXML Parser |
| M5 | 计划中 | 报告生成器 Markdown / HTML |
| M6 | 计划中 | ToolRunner 接入 apktool / jadx 的安全封装 |

## 许可证

当前仓库尚未添加 LICENSE 文件。正式开源前建议补充 MIT、Apache-2.0 或其他适合的许可证。
