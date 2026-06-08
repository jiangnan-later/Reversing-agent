# ReverseOps Agent M3 调研与设计：PE Analyzer MVP

> 日期：2026-06-07  
> 阶段：M3  
> 前置依赖：M0 安全骨架、M1 文件识别/路由、M2 String/IOC Extractor、CLI 部署与冒烟均已通过

## 1. 目标

M3 的目标是实现一个安全、轻量、纯静态的 PE Analyzer MVP，用于解析 Windows PE 文件的基础结构，并把结果写入 workspace `parsed/pe.json`。

M3 不执行 EXE/DLL，不调用 Wine/模拟器，不调用外部工具，不引入 `pefile`/`lief` 等第三方库。第一版使用 Python 标准库完成基础解析，后续再决定是否引入更完整的解析库。

## 2. 范围

### 2.1 允许能力

- 校验 DOS Header：`MZ`；
- 读取 `e_lfanew`；
- 校验 PE Signature：`PE\0\0`；
- 解析 COFF File Header；
- 解析 Optional Header 的关键字段；
- 解析 Section Table；
- 计算每个 section 的 entropy；
- 提取导入 DLL 名称与导入函数名（仅支持基础 Import Directory）；
- 输出结构化 JSON；
- CLI `analyze` 对 PE 文件自动写入 `parsed/pe.json`。

### 2.2 禁止能力

- 不执行 PE；
- 不调用外部 `dumpbin`、`rabin2`、`objdump`；
- 不做动态行为分析；
- 不做漏洞利用判断；
- 不生成攻击链或免杀建议；
- 不解析 packed/混淆样本的所有复杂边界，遇到异常应降级记录。

## 3. PE 解析设计

### 3.1 数据模型

```python
@dataclass(frozen=True)
class PEAnalysis:
    machine: str
    number_of_sections: int
    timestamp: int
    characteristics: int
    optional_header_magic: str
    image_base: int
    entry_point_rva: int
    subsystem: str
    sections: list[PESection]
    imports: list[PEImport]
    warnings: list[str]
```

```python
@dataclass(frozen=True)
class PESection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_data_ptr: int
    raw_data_size: int
    characteristics: int
    entropy: float
```

```python
@dataclass(frozen=True)
class PEImport:
    dll: str
    functions: list[str]
```

### 3.2 RVA 映射

导入表在 Optional Header 的 DataDirectory 中给出 RVA。M3 需要实现 `rva_to_offset()`：

- 遍历 sections；
- 当 `section.virtual_address <= rva < section.virtual_address + max(virtual_size, raw_data_size)` 时命中；
- 文件偏移 = `raw_data_ptr + (rva - virtual_address)`；
- 越界则返回 `None` 并记录 warning。

### 3.3 Import Directory

M3 只支持常见未压缩 PE 的基础导入表：

- IMAGE_IMPORT_DESCRIPTOR 每项 20 bytes；
- 读取 `OriginalFirstThunk` / `FirstThunk`；
- 读取 `Name` 指向的 DLL 字符串；
- 按 PE32/PE32+ 区分 thunk 大小 4/8；
- 支持按 name 导入；
- ordinal 导入记录为 `#ordinal:<n>`；
- 解析异常不崩溃，写入 warnings。

## 4. 安全约束

- 只读取本地文件 bytes；
- 所有 offset 读取必须边界检查；
- 异常 PE 返回 warnings，不抛未处理异常；
- CLI 集成只对 `kind == pe` 写 `parsed/pe.json`；
- 非 PE 不调用 PEAnalyzer；
- 不复制原始样本到 workspace。

## 5. 测试计划

- 解析最小 x64 PE header；
- 解析 section table；
- 计算低/高 entropy；
- RVA 到 offset 映射；
- 解析基础 Import Directory；
- 畸形 PE 返回 warning 或明确错误；
- CLI analyze PE 后生成 `parsed/pe.json`；
- 非 PE analyze 不生成 `parsed/pe.json`；
- 全量测试、compileall、安全扫描通过。

## 6. 可行性结论

M3 可行。标准 PE 结构足以用 Python 标准库解析 MVP 所需字段。复杂 PE、packed 样本、延迟导入、重定位、资源表、签名、TLS Callback 等能力不进入 M3，后续作为 M3.x 或 M5 继续扩展。
