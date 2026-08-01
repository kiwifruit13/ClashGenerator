# Clash Generator

> 一款专注于 **Clash/Mihomo** 配置自动化的桌面工具。只需导入一份代理节点文件，自动补全全套配置，生成可直接运行的 `final.yaml`。

---

## 亮点

- **一键生成**：导入节点 → 智能组装 → 35 项红线校验 → 评分导出
- **智能模式**：零配置即可使用，内置最佳实践模板
- **进阶模式**：31 项偏好 × 7 组分类，精细化控制每个环节
- **双重验证**：静态红线检查 + `mihomo -t` 动态启动测试
- **安全放心**：全程只读原始节点文件，不修改、不回传

---

## 安全巧思与逻辑原理

这是本项目的核心价值所在。每一条设计都有明确的来源与动机。

### 一、输入清洗层（Cleaner）

#### 1.1 YAML 安全解析：SafeLoader + 5MB 限制

```python
yaml.safe_load(f)    # 不用 full_load/unsafe_load
MAX_FILE_SIZE = 5 * 1024 * 1024
```

**原理**：`yaml.load()` 可执行任意 Python 对象构造（反序列化漏洞），`safe_load()` 只允许基本类型。5MB 限制防止恶意膨胀文件耗尽内存（Billion Laughs 攻击变种）。锚点（`&ref`/`*ref`）会被 safe_load 自动内联展开，无需额外处理。

#### 1.2 字段名归一化表驱动

```python
FIELD_NORMALIZE = {
    "auth_str": "auth-str",           # 下划线 → 连字符
    "client-figerprint": "client-fingerprint",  # 拼写修正
}
```

**原理**：不同节点订阅源字段命名不一致（`auth_str` vs `auth-str`），硬编码 if-else 容易遗漏。表驱动方案只需在映射表中添加一行，支持嵌套 dict 递归处理（ws-opts、reality-opts、ws-opts.headers）。

#### 1.3 协议必填字段校验

```python
PROTOCOL_REQUIRED_FIELDS = {
    "vmess":     {"uuid"},
    "vless":     {"uuid"},
    "hysteria":  {"auth-str"},
    "tuic":      {"uuid", "password"},
    # ...
}
```

**原理**：用户节点文件经常遗漏认证字段（如 vmess 缺 uuid），mihomo 启动时才报 cryptic error。在清洗阶段即识别缺失，给出明确字段级提示，避免"黑盒调试"。

#### 1.4 节点名自动去重

```python
def _deduplicate_names(nodes, warnings):
    seen = {}
    for node in nodes:
        name = node.get("name", "")
        if name in seen:
            new_name = f"{name} (#{seen[name]})"
            # 重命名 + 警告
```

**原理**：mihomo 不允许重名节点（后者覆盖前者），但部分机场订阅会产生重复节点。工具自动追加 `(#2)` 后缀并记录警告，既不丢失节点信息，又保证下游引用一致。

#### 1.5 并发加速 + 保序输出

```python
with ThreadPoolExecutor(max_workers=min(cpu_count, 8)) as executor:
    futures = {executor.submit(process, raw, i): i for i, raw in enumerate(nodes)}
    # 收集后按原始索引排序
```

**原理**：节点处理是 I/O 轻量的纯字典操作，ThreadPoolExecutor 可有效利用多核。结果按索引排序保证与原文件顺序一致——用户最关心的"节点顺序没变"。20 节点以下降级为单线程（线程开销 > 收益）。

### 二、节点画像层（Analyzer）

#### 2.1 单次遍历双画像

```python
def analyze_all(result):
    for node in result.nodes:  # 只遍历一次
        # 同时构建 NodeProfile（协议分布、IPv6、域名 server）
        # 和 GroupingSuggestion（哪些分组非空、多样性评分）
```

**原理**：原实现两次遍历同一列表，性能浪费。合并后减少 50% 遍历开销。画像数据供下游两个消费者使用：groups.py 依据分组建议决定跳过空组，checker.py 依据协议分布调整校验策略。

#### 2.2 分组可行性评估

```python
@dataclass
class GroupingSuggestion:
    has_safe: bool = False      # 是否有安全专线节点
    has_web: bool = False       # 是否有网页浏览节点
    has_download: bool = False  # 是否有高速下载节点
    diversity_score: float = 0.0  # 0.0-1.0
    suggested_strategy: str = "partial"  # standard/minimal/partial
```

**原理**：没有节点的分组（如全部节点都是 vmess，无 hysteria）生成空 url-test 组毫无意义（PG-4 红线）。画像层先评估，再决定生成全部分组还是最小集。`minimal` 策略只保留 select + auto，适合节点少或纯翻墙用户。

### 三、组装层（Assembler + Builders）

#### 3.1 协议分类表驱动

```python
CLASSIFY_RULES = [
    ("hysteria",  GROUP_DOWNLOAD, lambda ctx: True),
    ("tuic",      GROUP_SAFE,      lambda ctx: True),
    ("vless",     GROUP_SAFE,      lambda ctx: ctx.flow == "xtls-rprx-vision"),
    ("vmess",     GROUP_WEB,       lambda ctx: True),
    # 未匹配 → 自动归入 GROUP_AUTO
]
```

**原理**：分组逻辑是 `if-elif` 的经典重灾区——新增协议（如 shadow-tls）需要插入判断，容易破坏现有分支顺序。表驱动方案将"协议-分组-条件"解耦为数据，新增规则只需追加一行，先匹配先生效的语义明确。条件函数接收 `NodeContext`（已从原始 dict 提取为强类型属性），避免直接操作字典键名。

#### 3.2 规则出口优先级链

```python
RULE_OUTLET_CHAINS = {
    "ai":         [GROUP_SAFE, GROUP_AUTO],
    "streaming":  [GROUP_WEB, GROUP_AUTO],
    "google":     [GROUP_AUTO],
    "domestic":   ["DIRECT"],
    "ad":         ["REJECT"],
}
```

**原理**：核心洞察——"规则语义"与"组是否存在"应解耦。AI 流量应优先走安全专线（reality 抗风控），但如果画像显示没有安全专线节点，自动降级到自动优选。运行时按链顺序找第一个存在的组，全部不存在则 fallback 到 `GROUP_AUTO`。这比硬编码 `safe or auto` 更健壮：当安全专线不可用时仍能正确降级，而不是静默失败。

#### 3.3 跨段命名一致性校验

```python
def _check_cross_section_consistency(proxies, groups, rules, providers, dns):
    # rules 出口必须在 groups 或内置策略中
    for rule in rules:
        outlet = rule.split(",")[2]
        if outlet not in BUILT_IN and outlet not in group_names:
            errors.append(...)
```

**原理**：模块化后最大的风险是"各段自说自话"——rules 引用了一个不存在的组名，或 DNS 的 `nameserver-policy` 引用了未定义的规则集。组装器在输出前进行全链路交叉引用校验，确保"名出有处"。这是多模块架构的必要胶水。

#### 3.4 DNS fake-ip-filter blacklist 模式决策

```python
cfg["fake-ip-filter-mode"] = "blacklist"
cfg["fake-ip-filter"] = [
    "rule-set:private",
    "+.stun.l.google.com",
    "+.msftconnecttest.com",
    # ...
]
```

**原理**：2026-07-31 实测发现，GUI 客户端（Clash Verge/Mihomo Party）合并配置时会注入 `*` 通配条目。若使用 `rule` 模式，`*` 无 action 字段导致 mihomo 报 `invalid action`。改用 `blacklist` 模式，`*` 天然合法（= 全部真实 IP），通用性更好。语义代价是无法用 DOMAIN-KEYWORD，改用具体域名通配符补偿。这是一个"兼容性优先"的决策。

#### 3.5 Prefs 构造时即时校验

```python
class Prefs:
    def __post_init__(self):
        if self.log_level not in self.VALID_LOG_LEVELS:
            raise ValueError(f"log_level 无效: '{self.log_level}'")
        if not (1 <= self.mixed_port <= 65535):
            raise ValueError(...)
```

**原理**：配置错误越早发现越好。构造即校验（Fail Fast），避免"配置通过了校验器但在下游 builder 才爆 TypeError"的延迟错误。用 `ClassVar` 定义合法值集合，一处定义、全局复用。

### 四、校验与验证层（Checker + Verifier）

#### 4.1 35 红线三级严重度

| 级别 | 标记 | 含义 | 示例 |
|---|---|---|---|
| 🔴 | 硬红线 | 必须修复，拦截导出 | port 为字符串、缺 uuid、MATCH 不唯一 |
| 🟠 | 软红线 | 建议修复，影响体验 | fake-ip 未开 sniffer、空 url-test 组 |
| 🟡 | 约定提示 | 规范建议 | reject 不在最前 |

**原理**：不是所有"错误"都同等致命。硬红线会导致 mihomo 无法启动，必须零容忍拦截；软红线可能导致功能缺失但不致命，给用户知情权而非一票否决；约定提示是最佳实践的提醒。三级分类让用户能做权衡（"我知道这个警告，但我要导出"）。

#### 4.2 评分模型

```python
@property
def score(self) -> float:
    if self.has_errors:
        return 0.0
    base = 10.0
    base -= len(self.warnings) * 0.5   # 🟠 每条扣 0.5
    base -= len(self.conventions) * 0.1  # 🟡 每条扣 0.1
    return max(0.0, round(base, 1))
```

**原理**：量化的健康度指标。硬红线直接归零（一票否决），软红线比约定提示权重高 5 倍。用户看到"9.0/10"比"3 个警告"更直观地感知配置质量。

#### 4.3 动态验证双判据

```python
success_markers = (
    result.returncode == 0,
    "test is successful" in output,
)
if any(success_markers):
    return VerifyResult(success=True, ...)
```

**原理**：mihomo `-t` 成功标志不稳定——有时 returncode=0 但无 success 文案，有时有 success 文案但 returncode 非零。使用 OR 组合双判据比单一判据更鲁棒，避免漏报通过。

#### 4.4 错误位置精准提取

```python
fatal_matches = re.findall(r'level=(?:fatal|error)\s+msg="([^"]+)"', output)
```

**原理**：mihomo 错误信息格式不统一（`level=fatal msg="..."` 或 `FATAL[...]`），正则提取比字符串包含更可靠。提取后的错误信息直接展示给用户，无需翻日志。

---

## 快速开始

### 方式一：运行已有 EXE（推荐）

1. 从 [Releases](https://github.com/kiwifruit13/ClashGenerator/releases) 页面下载 `ClashGenerator.exe`
2. 双击启动
3. 导入节点文件 → 生成 → 导出

### 方式二：从源码运行

```powershell
# 克隆项目
git clone https://github.com/kiwifruit13/ClashGenerator.git
cd ClashGenerator

# 安装依赖（使用清华 PyPI 镜像）
uv sync

# 启动 GUI（默认）
uv run python main.py

# CLI 模式
uv run python main.py --cli --input chromego.txt --output final.yaml

# 查看版本
uv run python main.py --version
```

### 方式三：自行打包 EXE

```powershell
# 打包（单文件，无控制台窗口）
uv run pyinstaller clash_generator.spec --clean --noconfirm

# 产物在 dist/ClashGenerator.exe
```

---

## 使用流程

```
┌─────────────────────────────────────────────────────────────┐
│  1. 导入节点文件 (proxies:)                                  │
│     └─ 支持 .txt / .yaml / .yml                             │
│     └─ 自动识别类型（vmess/vless/hysteria/tuic 等）         │
└──────────────────────────┬──────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  2. 清洗 + 画像                                             │
│     └─ 字段归一化（auth_str → auth-str）                    │
│     └─ 类型修正（port 字符串 → 整数）                       │
│     └─ 节点名去重（重名追加 (#2)）                          │
│     └─ 协议分布分析 + 分组可行性评估                        │
└──────────────────────────┬──────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  3. 组装 7 段配置                                           │
│     └─ basic（基础字段）                                    │
│     └─ dns（DNS + fake-ip-filter）                         │
│     └─ sniffer（协议嗅探）                                  │
│     └─ proxies（清洗后的节点）                              │
│     └─ proxy-groups（5 策略组，空组自动跳过）               │
│     └─ rules（优先级链出口 + 10 类规则）                    │
│     └─ rule-providers（7 个规则集）                         │
└──────────────────────────┬──────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  4. 35 红线静态校验 → 评分 0-10                              │
│     └─ 🔴 硬红线：拦截导出                                  │
│     └─ 🟠 软红线：警告提示                                  │
│     └─ 🟡 约定：规范建议                                    │
└──────────────────────────┬──────────────────────────────────┘
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  5. 动态验证（可选，需安装 mihomo）                          │
│     └─ 调用 mihomo -t -f final.yaml                         │
│     └─ 解析错误位置，精准提示修复                           │
└──────────────────────────┬──────────────────────────────────┘
```

---

## 项目结构

```
ClashGenerator/
├── generator/
│   ├── core/                      # 核心生成逻辑（与 GUI 完全解耦）
│   │   ├── builders/              # 6 段生成器
│   │   │   ├── basic.py           #   basic 段（port/mode/log-level...）
│   │   │   ├── dns.py             #   dns 段（fake-ip + blacklist 过滤）
│   │   │   ├── sniffer.py         #   sniffer 段
│   │   │   ├── groups.py          #   proxy-groups 段（表驱动分类）
│   │   │   ├── rules.py           #   rules 段（优先级链出口）
│   │   │   └── providers.py       #   rule-providers 段（7 规则集）
│   │   ├── cleaner.py             # M2: 输入清洗（SafeLoader + 并发）
│   │   ├── analyzer.py            # M3: 节点画像 + 分组建议
│   │   ├── assembler.py           # M5: 7 段组装 + 跨段校验
│   │   ├── checker.py             # M5: 35 红线静态校验
│   │   ├── verifier.py            # M6: mihomo 动态验证
│   │   ├── models.py              # 数据模型（Node / CleanResult / Warning）
│   │   └── prefs.py               # 用户偏好（31 选项 × 7 组）
│   ├── gui/                       # M7: PySide6 GUI
│   │   ├── widgets/               #   4 面板
│   │   │   ├── import_panel.py    #     导入面板
│   │   │   ├── prefs_panel.py     #     偏好面板（智能/进阶双模式）
│   │   │   ├── preview_panel.py   #     YAML 预览
│   │   │   └── report_panel.py    #     校验报告 + 动态验证
│   │   ├── app.py                 #   QApplication 入口
│   │   ├── main_window.py         #   主窗口
│   │   ├── workers.py             #   QThread 后台工作线程
│   │   └── state.py               #   会话状态
│   └── templates/                 # 固定模板（规则集清单等）
├── main.py                        # 入口（GUI / CLI / version）
├── clash_generator.spec           # PyInstaller 打包配置
└── pyproject.toml                 # uv 依赖管理
```

---

## 7 段配置说明

| 段 | 关键配置 | 智能模式默认 | 可调整 |
|---|---|---|---|
| **basic** | mixed-port / mode / log-level / ipv6 | 7890 / rule / info / auto | 全可改 |
| **dns** | enhanced-mode / fake-ip-filter / nameserver | fake-ip / blacklist / 1.1.1.1 | mode + 3 项 |
| **sniffer** | enable / sniff 协议 | true / HTTP+TLS+QUIC | 开关 |
| **proxies** | 归一化后的用户节点 | 来自输入文件 | 不直接改 |
| **proxy-groups** | 5 策略组 | select + auto + safe/web/download | 分组策略 |
| **rules** | 10 类规则 + 优先级链 | 26 条，3 种模板 | 模板 + 自定义 |
| **rule-providers** | 7 规则集 | Loyalsoldier 源，text 格式 | 源切换 + 开关 |

---

## 进阶选项

### 智能 vs 进阶模式

- **智能模式**（默认）：31 选项全部使用内置最佳实践，控件禁用
- **进阶模式**：解锁所有选项，31 选项分为 7 组：
  1. 基础（6）：端口、日志、IPv6 等
  2. DNS（3）：增强模式、规则尊重
  3. 代理组（5）：测速参数、分组策略
  4. 规则（2）：模板选择、自定义规则
  5. 规则集（4）：源选择、开关
  6. 附加（3）：TUN、Profile、MRS 格式
  7. 告知（2）：使用场景、客户端类型

### 3 种规则模板

| 模板 | 规则数 | 适用场景 |
|---|---|---|
| **standard** | ~26 | 全功能（AI + 流媒体 + 翻墙） |
| **minimal** | ~15 | 纯翻墙用户（跳过 AI/流媒体专线） |
| **fine** | ~35 | 精细化控制（预留扩展位） |

### 3 种分组策略

| 策略 | 行为 |
|---|---|
| **auto** | 依节点画像自动选择（推荐） |
| **standard** | 生成全部 5 组（含 safe/web/download） |
| **minimal** | 仅生成 select + auto（节点少时推荐） |
| **partial** | 仅生成有节点的子组 |

---

## 依赖

| 包 | 版本 | 用途 |
|---|---|---|
| PySide6 | ~= 6.6.0 | Qt GUI 框架 |
| PyYAML | ~= 6.0.1 | YAML 解析 + 序列化 |
| PyInstaller | ~= 6.3.0 | dev：EXE 打包 |
| Python | >= 3.10 | 运行环境 |

---

## 技术栈

- **语言**：Python 3.10+
- **GUI**：PySide6（Qt 6.6）
- **打包**：PyInstaller 6.3（单文件 EXE）
- **依赖管理**：uv（pip 兼容）
- **校验引擎**：自研 35 红线规则（参考 mihomo wiki）
- **安全**：SafeLoader YAML 解析 + Fail Fast 配置校验 + 跨段命名一致性

---

## 许可证

MIT
