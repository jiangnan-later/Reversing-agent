# PRD: ReverseOps Agent（Android APK + Windows PE 逆向测试智能体）

> 状态：Draft v0.1  
> 日期：2026-06-06  
> 适用边界：仅用于授权安全测试、逆向研究、CTF、企业内部审计与样本静态分析。不得用于恶意投递、未授权入侵、凭据窃取、持久化控制或规避检测攻击。

## 1. Introduction / Overview

ReverseOps Agent 是一个面向逆向工程与安全测试的智能体系统。第一版主攻两类目标：

1. Android APK 逆向测试；
2. Windows PE / EXE / DLL 静态样本分析。

系统目标不是替代人工逆向专家，而是自动完成重复性的信息收集、工具调用、结果归档、风险线索归纳和报告生成，让测试人员更快进入关键逻辑分析阶段。

## 2. Goals

- 支持对 APK 与 PE 文件进行自动类型识别和基础静态分析。
- 将常用逆向工具封装成可审计、可复现的 Agent Tool。
- 自动生成结构化 Markdown / HTML 报告。
- 支持工作区管理：样本、原始输出、解析后的 JSON、最终报告分离保存。
- 提供清晰的安全边界，默认不执行样本，不自动触发高风险动态行为。
- 第一版优先 CLI 落地，后续可扩展 Web UI / Hermes MCP / 多 Agent 调度。

## 3. Target Users

- 安全测试人员；
- 移动 App 安全研究人员；
- Windows 样本静态分析人员；
- CTF / 逆向学习者；
- 企业内部安全审计团队。

## 4. User Stories

### US-001: 分析 APK 文件

**Description:** As a security tester, I want to submit an APK file so that the agent can extract manifest, permissions, components, certificates, strings, URLs and basic security findings.

**Acceptance Criteria:**

- [ ] CLI 支持 `reverse-agent analyze app.apk`。
- [ ] 系统识别文件为 APK。
- [ ] 输出 Manifest 摘要、权限列表、Activity/Service/Receiver/Provider 列表。
- [ ] 提取证书信息与包名、版本号、minSdk、targetSdk。
- [ ] 提取 URL、IP、域名、疑似 API Endpoint、硬编码 Key 线索。
- [ ] 生成 Markdown 报告。
- [ ] 分析过程不会执行 APK。

### US-002: 分析 Windows PE 文件

**Description:** As a malware analyst or reverse engineer, I want to submit an EXE/DLL file so that the agent can summarize PE metadata, sections, imports, exports, suspicious APIs and strings.

**Acceptance Criteria:**

- [ ] CLI 支持 `reverse-agent analyze sample.exe` / `sample.dll`。
- [ ] 系统识别文件为 PE32 / PE32+。
- [ ] 输出架构、入口点、编译时间戳、节区表、导入表、导出表。
- [ ] 标记异常节区特征，例如高熵、RWX、可疑节名。
- [ ] 提取 URL、IP、域名、注册表路径、文件路径、命令行片段。
- [ ] 初步标记可疑 API，例如进程注入、网络通信、持久化、加密、反调试相关 API。
- [ ] 生成 Markdown 报告。
- [ ] 默认不运行样本。

### US-003: 工作区与产物归档

**Description:** As a tester, I want each analysis task to have an isolated workspace so that raw outputs, parsed results and final reports are traceable.

**Acceptance Criteria:**

- [ ] 每次分析创建唯一 workspace，例如 `workspace/<sha256>/`。
- [ ] 保存原始样本 hash，而非默认复制危险样本到任意目录。
- [ ] 保存 `metadata.json`、`raw/`、`parsed/`、`report.md`。
- [ ] 报告中记录工具版本、命令参数、开始/结束时间。

### US-004: Agent 任务规划与审计日志

**Description:** As a project owner, I want the agent to explain what it is doing and keep logs so that analysis is auditable.

**Acceptance Criteria:**

- [ ] 每个工具调用都有 command、timeout、exit_code、stdout/stderr 路径记录。
- [ ] 高风险操作必须被策略层拦截或要求显式授权。
- [ ] 报告中区分“事实提取”和“模型推断”。
- [ ] 模型推断必须附带证据引用，例如字符串、导入 API、Manifest 字段。

## 5. Functional Requirements

- FR-1: 系统必须支持文件类型识别：APK、PE32、PE32+、未知文件。
- FR-2: 系统必须计算 SHA256、SHA1、MD5、文件大小、MIME/type 信息。
- FR-3: APK Analyzer 必须解析 Manifest、权限、组件、证书、DEX 字符串与资源线索。
- FR-4: PE Analyzer 必须解析 DOS/PE Header、Optional Header、Section Table、Import Table、Export Table。
- FR-5: String Extractor 必须支持最少 ASCII / UTF-16LE 字符串提取。
- FR-6: IOC Extractor 必须提取 URL、IP、域名、邮箱、路径、注册表键、疑似 Token。
- FR-7: Finding Engine 必须将分析线索归类为 Info / Low / Medium / High。
- FR-8: Report Engine 必须生成 Markdown 报告，后续可选 HTML/PDF。
- FR-9: Tool Runner 必须设置超时、输出大小限制、工作目录隔离。
- FR-10: Safety Policy 必须默认禁止执行样本、禁止联网运行样本、禁止自动生成攻击投递链。
- FR-11: Policy Engine 必须实现 Allow / Deny / Require-Approval 策略矩阵，并记录每次策略决策。
- FR-12: Tool Runner 必须使用 argv-only 调用方式，禁止 `shell=True`，并实现工具/参数白名单。
- FR-13: Workspace 必须防止 path traversal、symlink 逃逸和 workspace 外写入。
- FR-14: 报告与日志必须对疑似 token/key/session 等敏感值默认脱敏。
- FR-15: MVP 必须包含安全测试：拒绝样本执行、命令注入、路径穿越、symlink、secret masking、Markdown/HTML 注入。

## 6. Non-Goals / Out of Scope

- 第一版不做自动漏洞利用。
- 第一版不自动运行恶意样本。
- 第一版不做持久化控制、免杀、绕过 EDR、凭据窃取等功能。
- 第一版不承诺替代 IDA/Ghidra 专家级人工分析。
- 第一版不做完整沙箱行为分析；动态分析可以作为后续独立模块。
- 第一版不做团队权限、多租户、云端样本共享。

## 7. Technical Considerations

- 推荐语言：Python 优先，便于集成逆向工具与快速构建 CLI。
- 推荐 CLI 框架：Typer 或 Click。
- 推荐数据格式：JSON 作为中间结果，Markdown 作为报告初版。
- 推荐工作区：`workspace/<sha256>/`。
- 推荐工具：`file`、`strings`、`yara`、`apktool`、`jadx`、`apksigner`/`keytool`、`pefile`、`lief`、`rabin2` 可选。
- 推荐隔离：Docker 容器运行工具链，挂载只读样本目录与独立输出目录。

## 8. Success Metrics

- 对一个普通 APK，可在 1-3 分钟内生成基础静态报告。
- 对一个普通 PE，可在 30 秒 - 2 分钟内生成基础静态报告。
- 报告中 90% 以上的信息可追溯到工具原始输出或解析 JSON。
- 新增一种分析器插件不需要改动 Agent Core 主流程。
- 所有默认路径不执行样本，降低误操作风险。

## 9. Open Questions

- 第一版是否必须提供 Web UI，还是 CLI 足够？当前建议：先 CLI。
- APK 是否需要第一版集成 Frida 动态 Hook？当前建议：不进入 MVP，作为 Phase 2。
- PE 是否需要沙箱执行行为分析？当前建议：不进入 MVP，作为 Phase 3。
- 是否需要接入 Hermes MCP？当前建议：设计接口时预留，MVP 可先不实现。
