# ReverseOps Agent 可行性验证报告

> Draft v0.1  
> 日期：2026-06-06  
> 目标：验证 Android APK + Windows PE 逆向测试 Agent 的第一版是否具备工程可行性。

## 1. 结论摘要

初步结论：**可行，建议先做 CLI 静态分析 MVP，再扩展 Agent 与 Web 能力。**

原因：

- APK 与 PE 的静态分析工具链成熟；
- Python 生态中已有大量可复用解析库；
- 分析流程天然适合插件化；
- 报告生成可以先基于结构化 JSON + Markdown 模板实现；
- 风险可通过默认静态分析、命令白名单、样本不执行、Docker 隔离来控制。

## 2. 技术可行性

### 2.1 APK 分析链路

| 能力 | 可用工具 | 可行性 | 备注 |
|---|---|---:|---|
| APK 类型识别 | file / zipfile / magic bytes | 高 | APK 本质是 ZIP |
| Manifest 解析 | apktool / androguard / aapt | 高 | apktool 更通用 |
| 权限和组件提取 | apktool / androguard | 高 | exported 组件是安全测试重点 |
| 证书信息 | keytool / apksigner | 高 | 依赖 JDK/Android build-tools |
| DEX 字符串 | jadx / strings / androguard | 高 | jadx 输出更适合人工审计 |
| URL/API 提取 | regex + 反编译代码 | 高 | 误报需要标记为线索 |
| 动态 Hook | Frida / objection | 中 | 建议 Phase 2，需设备环境 |

### 2.2 PE 分析链路

| 能力 | 可用工具 | 可行性 | 备注 |
|---|---|---:|---|
| PE 类型识别 | file / magic bytes / pefile | 高 | MZ/PE header 明确 |
| Header 解析 | pefile / lief | 高 | Python 直接可做 |
| 节区熵 | pefile + math | 高 | 用于 packer 初筛 |
| 导入/导出表 | pefile / lief | 高 | 可疑 API 分类基础 |
| 字符串提取 | strings / Python parser | 高 | 需支持 UTF-16LE |
| IOC 提取 | regex | 高 | 输出需区分证据与推断 |
| YARA 初筛 | yara-python | 高 | 规则库需要维护 |
| 沙箱执行 | CAPE/Cuckoo/自建 VM | 中-低 | 不进 MVP |

## 3. 工程可行性

### 3.1 推荐 MVP 交付物

第一版最小可交付：

```text
reverse-agent/
  pyproject.toml
  reverse_agent/
    cli.py
    core/
      router.py
      workspace.py
      tool_runner.py
      policy.py
    analyzers/
      apk.py
      pe.py
    extractors/
      strings.py
      ioc.py
    findings/
      engine.py
      rules_apk.py
      rules_pe.py
    reports/
      renderer.py
      templates/report.md.j2
  tests/
    test_router.py
    test_workspace.py
    test_ioc.py
    test_pe_parser.py
    test_apk_parser.py
```

### 3.2 开发复杂度评估

| 模块 | 难度 | 风险 | MVP 必要性 |
|---|---:|---:|---:|
| CLI | 低 | 低 | 必须 |
| Workspace | 低 | 低 | 必须 |
| Tool Runner | 中 | 中 | 必须 |
| APK Analyzer | 中 | 中 | 必须 |
| PE Analyzer | 中 | 中 | 必须 |
| Finding Engine | 中 | 中 | 必须 |
| Report Engine | 低 | 低 | 必须 |
| Web UI | 中 | 中 | 暂缓 |
| Dynamic Hook | 高 | 高 | 暂缓 |
| Sandbox | 高 | 高 | 暂缓 |

## 4. 主要风险与应对

### R-001: 外部工具环境不一致

**风险：** jadx、apktool、Android build-tools、Java 版本在不同机器上差异较大。

**应对：**

- 提供 Docker 镜像；
- 启动时执行 `reverse-agent doctor`；
- 报告记录工具版本；
- 缺工具时降级分析，而不是全局失败。

### R-002: LLM 生成结论可能幻觉

**风险：** Agent 可能把线索夸大成确定漏洞。

**应对：**

- 报告分为“事实证据”和“推断建议”；
- 每个 finding 必须引用 evidence；
- 没有证据不得生成 High 风险结论；
- 对模型总结设置结构化 schema。

### R-003: 样本执行安全风险

**风险：** 用户误把分析工具变成样本执行器。

**应对：**

- MVP 默认静态分析；
- policy 层禁止执行 APK/EXE；
- 高风险命令需要显式 `--allow-dynamic`，且第一版不实现；
- 建议 Docker 隔离。

### R-004: 误报和漏报

**风险：** 字符串与 API 规则会产生误报。

**应对：**

- finding severity 保守；
- 报告使用“线索 / 需人工确认”；
- 增加 allowlist / ignore rules；
- 后续引入样本库回归测试。

## 5. 初步验证路径

建议在正式编码前做三个 Spike：

### Spike 1: PE 静态解析验证

目标：用 Python `pefile` 解析一个测试 PE，输出 header、sections、imports。

通过标准：

- 能解析合法 PE；
- 非 PE 输入返回明确错误；
- 可计算节区熵；
- 可输出 JSON。

### Spike 2: APK 静态解析验证

目标：用 apktool/jadx/zipfile 解析一个测试 APK，输出 Manifest、权限、组件、字符串。

通过标准：

- 能解析 APK 基础元信息；
- 工具缺失时有清晰 doctor 提示；
- 可输出 JSON。

### Spike 3: 报告生成验证

目标：把 PE/APK 的 parsed JSON 渲染成 Markdown 报告。

通过标准：

- 报告结构稳定；
- findings 引用 evidence；
- 无证据的推断不会进入结论区。

## 6. 推荐里程碑

| 里程碑 | 内容 | 预估 |
|---|---|---:|
| M1 | PRD + 架构设计 + 可行性验证 | 已完成初稿 |
| M2 | CLI + Workspace + Router | 0.5-1 天 |
| M3 | PE Analyzer MVP | 1-2 天 |
| M4 | APK Analyzer MVP | 1-2 天 |
| M5 | Finding + Report | 1 天 |
| M6 | Docker + doctor + 测试 | 1 天 |
| M7 | Hermes/MCP 接入设计 | 后续 |

## 7. PM 建议

不要先做完整 Web UI，也不要先接动态分析。第一阶段必须把“静态分析流水线”打磨稳定。

建议下一步进入实现计划：

1. 用 TDD 写 Router、Workspace、IOC Extractor；
2. 做 PE Analyzer，因为它更容易用纯 Python 验证；
3. 再做 APK Analyzer，因为依赖外部 Java/Android 工具链；
4. 最后把报告模板和 Agent 总结接起来。
