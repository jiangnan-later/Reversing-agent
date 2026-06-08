# ReverseOps Agent M4 调研与设计：APK Analyzer MVP

> 日期：2026-06-07  
> 阶段：M4  
> 前置依赖：M0-M3 已通过回归与 CLI 冒烟

## 1. 背景调研

公开移动安全与逆向工具的 Android 静态分析能力通常集中在：

- APK 容器结构识别；
- AndroidManifest.xml 解析；
- package、version、minSdk、targetSdk；
- 权限列表；
- Activity / Service / Receiver / Provider 组件；
- exported 组件风险线索；
- debuggable、allowBackup、usesCleartextTraffic 等 manifest 属性；
- 证书/签名信息；
- DEX、native library、asset/resource 清单；
- 字符串、URL、API endpoint、secret 线索；
- 后续用 apktool/jadx/androguard 做反编译与深度分析。

MobSF 这类平台覆盖静态和动态分析，Androguard 面向 Android APK/DEX 解析，apktool 侧重资源和 smali 解包。结合当前 ReverseOps Agent 的安全门禁，M4 不引入外部工具、不执行样本、不反编译，只先实现可测试、轻量、纯 Python 的 APK Analyzer MVP。

## 2. M4 目标

实现 `reverse_agent/analyzers/apk.py`，在 `reverse-agent analyze` 识别到 APK 后生成：

```text
parsed/apk.json
```

M4 聚焦 APK 静态元信息和容器结构，不做动态测试、不接 Frida、不调用 apktool/jadx。

## 3. 范围

### 3.1 允许能力

- 读取 APK ZIP 目录项；
- 判断是否包含 `AndroidManifest.xml`；
- 支持解析文本 XML manifest；
- 对二进制 AXML manifest 给出 `binary_manifest: true` 和 warning；
- 提取 package、versionName、versionCode；
- 提取 minSdk、targetSdk；
- 提取 uses-permission；
- 提取 Activity / Service / Receiver / Provider；
- 识别组件 exported 属性；
- 提取 application 属性：debuggable、allowBackup、usesCleartextTraffic、networkSecurityConfig；
- 枚举 DEX 文件、native libraries、assets、res entries、META-INF 签名相关文件；
- 基于静态元信息生成低风险 finding 线索，例如 debuggable=true、allowBackup=true、exported component。

### 3.2 禁止能力

- 不执行 APK；
- 不安装 APK；
- 不调用 adb；
- 不调用 Frida/objection；
- 不调用 apktool/jadx/aapt；
- 不解压所有文件到磁盘；
- 不生成攻击步骤；
- 不绕过 SSL pinning/root/anti-debug。

## 4. 设计

### 4.1 数据模型

```python
@dataclass(frozen=True)
class APKComponent:
    type: str
    name: str
    exported: bool | None
    permission: str | None

@dataclass(frozen=True)
class APKFinding:
    severity: str
    title: str
    evidence: str
    recommendation: str

@dataclass(frozen=True)
class APKAnalysis:
    package: str | None
    version_name: str | None
    version_code: str | None
    min_sdk: str | None
    target_sdk: str | None
    permissions: list[str]
    components: list[APKComponent]
    debuggable: bool | None
    allow_backup: bool | None
    uses_cleartext_traffic: bool | None
    network_security_config: str | None
    dex_files: list[str]
    native_libraries: list[str]
    asset_files: list[str]
    resource_files: list[str]
    signature_files: list[str]
    findings: list[APKFinding]
    warnings: list[str]
```

### 4.2 Manifest 解析策略

M4 支持文本 XML manifest。这足以覆盖测试夹具、部分解包/重打包样本，以及后续 ToolRunner 调用 apktool 后的 XML 输入。

二进制 AXML 是 Android APK 的常见真实格式。M4 对其先做安全识别与降级：

- 读取 `AndroidManifest.xml` 前若出现 XML 文本前缀 `<`，走 ElementTree；
- 否则标记 `binary_manifest: true`，记录 warning：`binary AndroidManifest.xml parsing is not implemented in M4`；
- 后续 M4.1 可实现 AXML StringPool/ResourceMap/StartElement 解析，或通过 ToolRunner 安全调用 apktool。

### 4.3 Findings 策略

M4 findings 只做保守线索：

- `debuggable=true` -> Medium；
- `allowBackup=true` -> Low；
- `usesCleartextTraffic=true` -> Medium；
- exported component without permission -> Medium；
- high-risk permissions such as SMS/location/storage -> Info/Low 线索。

所有 finding 必须引用 manifest evidence，不输出攻击步骤。

## 5. 测试计划

- 解析文本 manifest 的 package/version/sdk；
- 提取 permissions；
- 提取四类组件与 exported；
- 生成 debuggable/allowBackup/exported component findings；
- 枚举 dex、native libs、assets、res、signature 文件；
- 二进制 manifest 降级 warning；
- CLI analyze APK 写入 `parsed/apk.json`；
- 非 APK 不写 `parsed/apk.json`；
- 全量测试、compileall、安全扫描通过。

## 6. 可行性结论

M4 可行，且适合立即开发。它补齐 Android APK 方向的第一层静态分析能力，同时保持当前项目的安全约束。真实 APK 的二进制 AXML 深度解析应作为后续 M4.1 单独规划，避免在 M4 中引入复杂解析器和潜在风险。
