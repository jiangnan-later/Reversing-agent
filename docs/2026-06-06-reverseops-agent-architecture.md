# ReverseOps Agent 初步架构设计

> Draft v0.1  
> 日期：2026-06-06  
> 范围：Android APK + Windows PE 静态逆向测试智能体

## 1. 设计目标

ReverseOps Agent 的第一版目标是构建一个“可复现、可审计、可扩展”的逆向分析智能体。它不追求一次性覆盖所有逆向场景，而是先把 APK 与 PE 两条高频测试链路标准化：

- 输入样本；
- 自动识别类型；
- 调度对应分析器；
- 归档原始输出与结构化结果；
- 由 Agent 汇总证据并生成报告；
- 给出下一步人工逆向建议。

## 2. 总体架构

```text
+-----------------------------+
|         CLI / API            |
| reverse-agent analyze <file> |
+--------------+--------------+
               |
               v
+-----------------------------+
|        Agent Core            |
| Task Planner / Policy / LLM  |
+--------------+--------------+
               |
               v
+-----------------------------+
|       Analysis Router        |
| file type -> analyzer plugin |
+------+----------------------+
       |                      |
       v                      v
+-------------+        +-------------+
| APK Analyzer|        | PE Analyzer |
+------+------+        +------+------+
       |                      |
       v                      v
+-----------------------------+
|        Tool Runner           |
| timeout / sandbox / logging  |
+--------------+--------------+
               |
               v
+-----------------------------+
|       Workspace Store        |
| raw / parsed / reports       |
+--------------+--------------+
               |
               v
+-----------------------------+
|       Report Engine          |
| Markdown / HTML later        |
+-----------------------------+
```

## 3. 核心模块

### 3.1 CLI / API Layer

第一版建议先做 CLI：

```bash
reverse-agent analyze ./sample.apk
reverse-agent analyze ./sample.exe
reverse-agent report <workspace-id>
reverse-agent inspect <workspace-id>
```

CLI 是最小可行入口。后续 Web UI、Hermes MCP、REST API 都调用同一套 Service Layer，避免重复实现。

### 3.2 Agent Core

职责：

- 读取用户意图；
- 创建分析任务；
- 根据样本类型选择分析计划；
- 调用 Tool Runner；
- 将工具结果交给 Finding Engine；
- 生成结论与下一步建议。

Agent Core 必须遵守安全策略：默认只做静态分析，不执行样本。

### 3.3 Analysis Router

职责：根据文件识别结果路由分析器。

识别依据：

- magic bytes；
- MIME/type；
- 文件扩展名仅作为辅助；
- APK 进一步校验 zip 结构与 `AndroidManifest.xml`；
- PE 进一步校验 MZ/PE header。

### 3.4 APK Analyzer

第一版能力：

- Manifest 解析；
- 包名、版本、SDK 信息；
- 权限列表；
- Activity / Service / Receiver / Provider；
- exported 组件识别；
- 证书信息；
- DEX 字符串提取；
- URL / IP / 域名 / API Endpoint / 硬编码 Secret 线索；
- 可选调用 jadx 生成 Java 反编译代码。

推荐工具：

- `apktool`：资源与 Manifest；
- `jadx`：Java/Kotlin 反编译；
- `aapt` 或 Android build-tools：基础包信息；
- `keytool` / `apksigner`：证书；
- Python zipfile：APK 基础结构检查。

### 3.5 PE Analyzer

第一版能力：

- DOS Header / PE Header / Optional Header；
- 架构：x86 / x64；
- 入口点；
- 时间戳；
- 节区表；
- 导入表；
- 导出表；
- 节区熵；
- 可疑 API 分类；
- ASCII / UTF-16LE 字符串；
- IOC 提取。

推荐库/工具：

- `pefile`：PE 基础解析；
- `lief`：增强解析；
- `strings`：基础字符串；
- `yara`：规则初筛；
- `rabin2`：可选备用解析。

### 3.6 Tool Runner

所有外部命令必须经过 Tool Runner，禁止业务代码直接 shell 调用。

必备控制：

- timeout；
- 最大输出大小；
- 独立 cwd；
- stdout/stderr 落盘；
- exit code 记录；
- 命令白名单；
- 禁止危险参数；
- Docker 隔离可选。

### 3.7 Workspace Store

推荐结构：

```text
workspace/
  <sha256>/
    metadata.json
    task.json
    raw/
      file.txt
      strings.txt
      jadx.log
      apktool.log
    parsed/
      apk_manifest.json
      pe_headers.json
      iocs.json
      findings.json
    reports/
      report.md
      report.html
```

### 3.8 Finding Engine

Finding Engine 不直接“臆测结论”，而是基于证据生成发现项。

发现项结构：

```json
{
  "id": "APK-EXPORTED-ACTIVITY-001",
  "severity": "Medium",
  "title": "Exported Activity detected",
  "evidence": {
    "source": "AndroidManifest.xml",
    "value": "com.example.LoginActivity android:exported=true"
  },
  "recommendation": "确认该组件是否需要对外暴露，并检查权限保护。"
}
```

## 4. 数据流

```text
用户输入文件
  -> 计算 hash / 文件识别
  -> 创建 workspace
  -> 路由 APK 或 PE analyzer
  -> 调用静态分析工具
  -> 保存 raw output
  -> 解析为 JSON
  -> 提取 IOC 与 finding
  -> Agent 汇总证据
  -> 生成报告
```

## 5. 安全策略

默认策略：

- 不执行 APK；
- 不执行 EXE/DLL；
- 不联网运行样本；
- 不自动生成攻击投递链；
- 不生成免杀、规避检测、持久化控制代码；
- 不处理未授权目标的攻击请求。

允许策略：

- 静态分析；
- 授权环境下的 Frida 脚本辅助；
- CTF / 靶场 / 自有样本研究；
- 生成防御性检测规则，例如 YARA / Sigma 初稿。

## 6. 推荐技术栈

| 层级 | 推荐 |
|---|---|
| 语言 | Python 3.11+ |
| CLI | Typer |
| 配置 | YAML / TOML |
| 数据模型 | Pydantic |
| 报告 | Markdown + Jinja2 |
| PE 解析 | pefile + lief |
| APK 解析 | apktool + jadx + zipfile |
| IOC 提取 | regex + tldextract |
| YARA | yara-python |
| 隔离 | Docker 可选 |
| 后续 API | FastAPI |

## 7. 阶段规划

Phase 1 进入开发前必须先完成安全骨架：Policy Engine、Tool Runner 安全封装、Workspace 路径防护、Audit Logger、Sensitive Data Masker。详见 `2026-06-06-reverseops-agent-security-policy.md`。

Phase 1 能力：

- CLI；
- 文件识别；
- APK Analyzer；
- PE Analyzer；
- Workspace；
- Markdown 报告。

### Phase 2: Agent 能力增强

- 对话式追问；
- 自动生成下一步分析计划；
- Hermes MCP 接入；
- Frida 脚本模板，但必须手动授权运行。

### Phase 3: Web 控制台

- 上传样本；
- 任务队列；
- 报告浏览；
- 历史样本库；
- 多 Agent 协作。

### Phase 4: 高级逆向插件

- IDA/Ghidra 集成；
- Android 动态 Hook；
- PE 行为沙箱；
- 固件 / ELF / 协议分析。

## 8. 可行性结论

该项目技术上可行，且适合按插件化逐步建设。第一版不需要完整复刻 Hermes，只需要实现：

1. 稳定的 Tool Runner；
2. 清晰的分析器插件接口；
3. 可审计 workspace；
4. 结构化 finding；
5. 报告生成。

这五个能力跑通后，才值得继续增加 Web UI、多 Agent 调度和动态分析能力。
