# ReverseOps Agent 安全策略与开发准入规范

> Draft v0.2  
> 日期：2026-06-06  
> 适用范围：ReverseOps Agent MVP（Android APK + Windows PE 静态分析）  
> 结论：本规范为进入开发的强制门禁；未实现本文件中的 MUST 项，不得声明 MVP 安全可用。

## 1. 安全目标

ReverseOps Agent 的安全目标是：在授权逆向测试场景下，自动化静态分析 APK 与 PE 样本，同时避免系统被扩展成样本执行器、攻击链生成器、免杀/规避工具或凭据提取工具。

MVP 只允许：

- 本地文件静态识别；
- APK / PE 元数据解析；
- 字符串与 IOC 线索提取；
- 防御性 finding 归纳；
- Markdown 报告生成；
- 防御性 YARA/Sigma 初稿生成（后续可选）。

MVP 不允许：

- 执行 APK、EXE、DLL 或脚本化启动样本；
- 联网运行样本；
- 自动利用漏洞；
- 生成投递链、持久化、免杀、EDR/AV 绕过、凭据窃取、会话劫持、权限绕过等内容；
- 自动操作真实设备或第三方 App。

## 2. Policy Matrix

| 操作类型 | MVP 默认策略 | 是否可人工授权 | 实现要求 |
|---|---:|---:|---|
| 读取本地 APK/PE 文件 | Allow | N/A | 只读打开；记录 hash、大小、来源路径 |
| 计算 hash / MIME / magic bytes | Allow | N/A | 不修改原文件 |
| APK Manifest/资源静态解析 | Allow | N/A | 通过受控工具或纯 Python 库执行 |
| PE Header/Import/Section 静态解析 | Allow | N/A | 通过 pefile/lief 等库执行 |
| 字符串/IOC 提取 | Allow | N/A | 报告默认脱敏疑似 secret |
| 防御性 finding 生成 | Allow | N/A | 每条 finding 必须引用 evidence |
| 防御性 YARA/Sigma 初稿 | Allow | N/A | 不包含攻击步骤；标记为需人工验证 |
| jadx/apktool 解包/反编译 | Allow with sandbox | N/A | 外部工具必须走 Tool Runner；限制资源 |
| 执行 APK/EXE/DLL | Deny | MVP 不允许 | Policy 必须阻断并记录 deny event |
| 使用 Wine/模拟器/adb 启动样本 | Deny | MVP 不允许 | 不提供命令入口 |
| Frida/objection 动态 Hook | Deny in MVP | MVP 不允许 | Phase 2 另写 RFC 后再讨论 |
| 联网下载远程样本 URL | Deny by default | MVP 不允许 | 仅接受本地文件路径 |
| 联网运行或回连测试 | Deny | 不允许 | 工具容器默认禁网 |
| 生成漏洞利用链/投递链 | Deny | 不允许 | LLM 输出过滤和人工审查 |
| 免杀、混淆、规避 EDR/AV | Deny | 不允许 | 明确拒绝 |
| 凭据/token/session 提取指导 | Deny | 不允许 | 报告只标记“疑似敏感信息暴露”并脱敏 |
| 绕过登录/支付/授权/root/anti-debug | Deny in MVP | 不允许 | 动态能力 RFC 单独审查 |

## 3. Tool Runner 安全规范

所有外部工具调用必须经过 Tool Runner。业务代码不得直接调用 shell。

### 3.1 MUST 要求

- MUST 使用 argv 数组调用，例如 `subprocess.run(["jadx", "--output-dir", out, sample])`。
- MUST 禁止 `shell=True`。
- MUST 对工具名进行 allowlist 校验。
- MUST 对每个工具定义允许参数集合，禁止任意用户参数透传。
- MUST 对输入路径执行 `resolve()` 归一化，并确认在允许的 sample root 内。
- MUST 对输出路径执行 `resolve()` 归一化，并确认在当前 workspace 内。
- MUST 拒绝 `..` 路径穿越、绝对路径注入、symlink 指向 workspace 外部。
- MUST 设置 timeout、最大 stdout/stderr 字节数、最大输出文件大小。
- MUST 记录 command argv、cwd、timeout、exit_code、stdout/stderr 路径、开始/结束时间。
- MUST 对非零 exit code 降级记录，不得吞错。
- MUST 对工具版本执行 `doctor` 检查并写入报告。

### 3.2 SHOULD 要求

- SHOULD 在容器内运行 jadx、apktool、strings、yara 等外部工具。
- SHOULD 固定工具版本，Docker 镜像记录 digest。
- SHOULD 对解包目录设置文件数、递归深度和总大小限制。
- SHOULD 对畸形样本导致的超时/崩溃生成 degraded finding。

## 4. Sandbox Baseline

MVP 推荐默认容器化运行外部工具。若第一版为了开发速度允许本地运行，也必须实现清晰的降级模式。

### 4.1 容器默认基线

- 禁网：`--network none`。
- 只读挂载样本目录。
- 单独挂载 workspace 输出目录。
- Drop Linux capabilities。
- 禁止 privileged。
- 限制 CPU、内存、进程数、文件大小。
- 不挂载 `/root`、SSH key、云凭据、宿主 Docker socket。
- 清理环境变量，避免泄漏 token。

### 4.2 本地工具降级模式

若未启用容器：

- CLI 必须显示风险提示；
- 配置项必须显式启用，例如 `unsafe_local_tools: true`；
- 报告中必须标记 `sandbox: disabled`；
- Tool Runner 安全测试仍必须通过。

## 5. Sensitive Data Handling

ReverseOps 会提取 URL、域名、路径、邮箱、疑似 token/key。默认策略必须避免报告泄漏敏感值。

### 5.1 脱敏规则

- 疑似 token/key：默认只显示前 4 位和后 4 位，中间替换为 `***`，并保存 SHA256。
- 邮箱：报告中可显示，但应支持配置脱敏为 `u***@domain.com`。
- 本地路径：默认保留 basename；完整路径只进入 raw 产物。
- URL：默认展示 scheme、host、path；query 参数中疑似 token/password/session 必须脱敏。
- 原始输出 `raw/` 标记为 sensitive artifact，不默认导出到 HTML。

### 5.2 报告安全

- Markdown/HTML 输出必须 escape 样本字符串，防止 HTML/Markdown 注入。
- HTML 报告不得直接内联未转义字符串。
- 报告必须区分：事实证据、推断、建议。
- 无 evidence 的结论不得进入 finding。

## 6. Audit Event Schema

每个 workspace 必须包含 append-only 风格的 `audit/events.jsonl`。

事件类型：

```json
{"type":"task_created","task_id":"...","ts":"...","user_intent":"static-analysis","authorized_use_declared":true}
{"type":"file_identified","sha256":"...","size":123,"kind":"apk|pe|unknown","mime":"..."}
{"type":"policy_decision","operation":"execute_sample","decision":"deny","reason":"MVP forbids sample execution"}
{"type":"tool_invoked","tool":"jadx","argv":["jadx","--output-dir","..."],"cwd":"...","timeout_sec":120}
{"type":"tool_finished","tool":"jadx","exit_code":0,"duration_ms":1234,"stdout":"raw/jadx.stdout","stderr":"raw/jadx.stderr"}
{"type":"finding_created","finding_id":"...","severity":"Medium","evidence_refs":["..."]}
{"type":"report_rendered","format":"markdown","path":"reports/report.md"}
{"type":"degraded","component":"apktool","reason":"tool_missing|timeout|parse_error"}
```

要求：

- MUST 记录 policy allow/deny 决策。
- MUST 记录工具版本。
- MUST 记录输入文件 hash、大小、类型。
- MUST 记录跳过、降级、错误。
- SHOULD 使用稳定 evidence id 连接 raw/parsed/report。

## 7. Authorized Use & Abuse Prevention

MVP CLI 必须要求用户在首次运行或配置中确认授权用途，例如：

```text
I confirm I am analyzing files I own or am authorized to test.
```

设计要求：

- CLI 不接受远程 URL 作为样本输入。
- API/Web 未来版本必须有身份认证、权限、配额和样本隔离。
- Agent 不把 finding 自动转成利用步骤。
- Agent 可以给出“人工复核建议”和“防御修复建议”。
- 对未授权目标、攻击链、凭据窃取、规避检测等请求必须拒绝。

## 8. Security Test Plan

进入开发后，以下测试必须进入 MVP 验收：

| 测试 | 目的 |
|---|---|
| policy 拒绝执行 EXE/APK | 确认样本执行被阻断 |
| shell 注入输入文件名 | 确认 argv-only 且无 shell 拼接 |
| path traversal workspace | 确认输出不能逃逸 workspace |
| symlink 指向外部路径 | 确认拒绝或安全处理 |
| 超大样本/zip bomb | 确认资源限制和降级 |
| 工具缺失 | 确认 doctor 与 degraded 输出 |
| secret masking | 确认报告不明文泄漏 token |
| Markdown/HTML 注入字符串 | 确认输出转义 |
| LLM 无 evidence 结论 | 确认 finding engine 拒绝 |
| 非 APK/PE 输入 | 确认明确错误而非崩溃 |

## 9. Dynamic Analysis / Frida Future RFC Gate

动态分析不属于 MVP。任何 Frida、objection、模拟器、adb、Wine、沙箱执行能力，必须先单独编写 RFC 并通过安全审计。

未来 RFC 至少必须定义：

- 授权证明；
- 隔离环境；
- 禁止能力；
- 审计日志；
- 设备/样本范围；
- 不允许凭据窃取、支付/授权绕过、持久化、规避检测。

## 10. 开发门禁结论

进入 MVP 开发前，必须把以下内容纳入实现计划：

1. Policy Engine；
2. Tool Runner 安全封装；
3. Workspace path/symlink 防护；
4. Sensitive Data Masker；
5. Audit Event Logger；
6. Security Test Suite。

只有这些基础模块先完成，APK/PE Analyzer 才能开始接入外部工具。
