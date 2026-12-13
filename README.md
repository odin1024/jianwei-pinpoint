<div align="center">

<img src="docs/images/banner.png" alt="见微 Pinpoint · PHP2Shell 暴露面评估与加固平台" width="100%">

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/odin1024/jianwei-pinpoint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/odin1024/jianwei-pinpoint/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-1.9.1-black.svg)](https://github.com/odin1024/jianwei-pinpoint/releases/latest)
[![Release](https://github.com/odin1024/jianwei-pinpoint/actions/workflows/release.yml/badge.svg)](https://github.com/odin1024/jianwei-pinpoint/actions/workflows/release.yml)

[下载最新版](https://github.com/odin1024/jianwei-pinpoint/releases/latest) ·
[漏洞事实](#漏洞事实) · [核心能力](#核心能力) · [界面](#界面) · [判定口径](#判定口径) · [快速开始](#快速开始) · [架构](#架构) · [变更记录](CHANGELOG.md)

<br>

<img src="docs/images/overview.png" alt="态势总览" width="100%">

<sub>态势总览：暴露、待确认、已修复一屏分清；环形图与堆叠条共用同一套语义色。</sub>

</div>

---

## 漏洞事实

| 项目 | 内容 |
|---|---|
| 漏洞 | **CVE-2026-109618**（OOM 内存破坏）· **CVE-2026-109619**（陈旧全局状态 UAF） |
| 代号 | `php2shell` |
| 定级 | CVSS v4.0 **9.2 / Critical**，未认证远程代码执行 |
| 影响面 | PHP-FPM · Apache `mod_php` · `php-cgi` · FrankenPHP · LiteSpeed；跨越近十年分支 |
| 修复基线 | PHP **8.5.12 / 8.4.27 / 8.3.36 / 8.2.35** |
| 在野状态 | 2026-10-21 官方修复；2026-10-26 被 **CISA 列入 KEV**，强制修复截止 2026-10-29 |

> 补丁于 2026-10-26 重新打包（`8.5.12-1` 等），额外并入 Brotli 1.2.1，
> 修复同样被列入 KEV 的 CVE-2026-111497。本项目以**分支基线**判定，不区分打包序号。

---

## 为什么需要它

难点从来不是"知道有这个漏洞"，而是回答三个具体问题：

| # | 问题 | 为什么不好回答 |
|---|---|---|
| **1** | 我的环境里**哪些** PHP 实例在受影响范围内？ | 资产台账通常只记主机名，不记 SAPI 与版本；同一台机器可能同时跑 FPM 和 CLI 两套 PHP |
| **2** | 版本号看着是安全的，**实际**有没有编入修复？ | 版本号可以被自编译篡改；发行版又会把补丁回移进旧版本号 —— 两个方向都会骗人 |
| **3** | 确认受影响之后，**怎么改**、改完怎么**证明**改对了？ | 改完 `php.ini` 不等于生效；改了 CLI 的 ini 不等于改了 FPM 的 |

见微把这三件事串成一条闭环：**发现 → 判定 → 取证 → 加固 → 复核**。

---

## 核心能力

| 能力 | 说明 |
|---|---|
| **暴露面发现** | 存活 → 协议 → 指纹 → 设备类型 → PHP 暴露面五层收敛；把 NAT / tarpit 的"假存活"和噪声端口挡在台账之外 |
| **版本与修复判定** | 按 PHP 分支比对修复基线，四档结论（暴露 / 待确认 / 已修复 / 无 PHP）；多实例按**最差的一个**判定 |
| **补丁标记与二进制证据** | 不只看版本号：读取运行时补丁标志与二进制构建信息，识别"版本号看着安全、实际没修"，以及反向的误报 |
| **本地取证** | Agent 只读清点安装点、生效配置、容器与 K8s 内的 PHP、入侵痕迹、进程与连接，给出主机侧确认结论 |
| **日志被动检测** | 零风险：对现有访问日志做规则匹配，发现利用尝试与扫描器行为，不接触目标 |
| **加固规则库** | **112 条**规则，覆盖会话、信息暴露、高危特性、资源、日志、FPM、Web 服务器、系统服务、K8s、Windows / IIS 共 11 类；其中 25 条可自动执行 |
| **加固执行纪律** | 生成加固包 + 一次性票据 + 计划指纹，动作白名单，逐项回执，失败自动回滚；平台**不直连主机**改配置 |
| **整改跟踪与报告** | 处置状态、责任人、复扫联动；导出 Markdown / HTML / JSON / CSV；规则导出 Sigma / ModSecurity / Suricata |

---

## 界面

**PHP 暴露面** —— 这是整个工具的核心输出：每台主机的版本、SAPI、修复基线、
判定状态与**判定理由**并列，一眼能看出"为什么这么判"。

<img src="docs/images/php-exposure.png" alt="PHP 暴露面" width="100%">

**配置加固** —— 规则带风险等级与"能否自动执行"标记；计划按**目标 ini 文件的实际值**
生成（不是按 CLI 运行值 —— 两者常常不同）。

<img src="docs/images/hardening.png" alt="配置加固" width="100%">

**规则中心** —— 13 条检测规则与 CVE、所需字段、判定说明的对应关系，可一键导出到现有安全设备。

<img src="docs/images/rules.png" alt="规则中心" width="100%">

> 截图使用**内置演示数据集**，全部地址取自 RFC 5737 文档专用段 `203.0.113.0/24`。
> 该网段永远不会被路由 —— 任何人照着截图去扫也不会波及真实资产。
> 复现方式见[试一下](#试一下内置演示数据)。

---

## 判定口径

这套工具的价值不在于"扫出一个洞"，而在于**结论可信到什么程度**。
因此每条判定都带证据来源与等级。

### 证据分级

| 等级 | 名称 | 典型来源 | 能做什么 |
|---|---|---|---|
| **T1** | 产品级 | 页面标题、TLS 证书 CN/O、登录路径、认证域 | 设备**自己写明的身份**，可据此定产品与型号 |
| **T2** | 服务级 | `Server` 头、协议 banner、Cookie、响应正文 | 只说明"跑着什么软件"，**折算系数低于 T1**，不单独定厂商 |
| **T3** | 推断级 | 端口画像、MAC OUI | 只能兜底，且必须显式标注为推断 |

通用词（`server` / `company` / `localhost`）**绝不作判据** —— 实测大量设备证书就是
`CN=server,O=company`。

### 四档结论

| 结论 | 含义 | 依据 |
|---|---|---|
| **暴露 · 需修复** | 可直接据此安排处置 | 版本低于修复基线，或二进制 / 运行时标志证明未编入修复 |
| **待确认** | 需要补一次本地取证 | 远程只能看到线索：版本被隐藏、代理剥离了版本头、版本与补丁标志矛盾 |
| **已修复** | 可以留档结案 | 版本已达基线，且（有条件时）补丁标志与构建信息一致 |
| **无 PHP** | 与本漏洞无关 | 未发现 PHP 运行迹象 |

原则是：**远程只能提出怀疑，本地才能给出证明。**
每一处"待确认"都是产品主动承认的能力边界，而不是含糊过去 ——
**证据不足时宁可说不确定，也不说安全。**

加固同理：**加固不等于修复**。它只降低攻击面，唯一完整的修复是把 PHP 升级到修复版本。

---

## 快速开始

### 方式一：下载预构建包

每次发版都会在 [Releases](https://github.com/odin1024/jianwei-pinpoint/releases/latest)
附上 wheel、源码包和完整交付包。不想 clone 整个仓库时用这个：

```bash
# 从 Releases 页面下载 p2s-x.y.z-py3-none-any.whl 后
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate

# 控制台依赖是可选组 [console]；只要 CLI 时可省略
pip install "p2s-x.y.z-py3-none-any.whl[console]"

export P2S_CONSOLE_PASSWORD='换成你自己的强口令'
p2s serve --port 18080
```

> 附件由对应 tag 的源码构建，并已通过「包数据完整 + 干净环境安装冒烟」校验。
> 基础依赖只有 `httpx`；Web 控制台需要 `[console]`（FastAPI / uvicorn / pydantic）。
>
> 不设 `P2S_CONSOLE_PASSWORD` 也能直接启动，此时用内置默认口令
> `admin` / `Pinpoint@2026`（登录还需填一道数学题验证码）。**对外部署务必改掉。**

### 方式二：Docker（推荐用于正式部署）

```bash
git clone https://github.com/odin1024/jianwei-pinpoint.git
cd jianwei-pinpoint/app

export P2S_CONSOLE_PASSWORD='换成你自己的强口令'
docker compose up -d
# 浏览器打开 http://127.0.0.1:18080
```

默认只发布到回环地址。需要让同事访问时，把 `docker-compose.yml` 里的端口改成
`"18080:18080"`，并务必保留口令设置。

### 方式三：源码运行

```bash
git clone https://github.com/odin1024/jianwei-pinpoint.git
cd jianwei-pinpoint/app

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.lock.txt
pip install -e . --no-deps

export P2S_CONSOLE_PASSWORD='换成你自己的强口令'
python -m p2s.cli serve --port 18080
```

### 固定口令：用 `.env`，不要每次改环境变量

在 `app/` 目录下建一个 `.env`：

```ini
# 换成你自己的强口令（这只是示例，别照抄）
P2S_CONSOLE_PASSWORD=换成你自己的强口令
```

启动时自动读取（`app/.env` 或仓库根 `.env`，向上最多找 3 层）。
**该文件已在 `.gitignore` 里，不会被提交。**

优先级：**真实环境变量 > `.env` > 内置默认口令**。

> ### 默认口令：`admin` / `Pinpoint@2026`
>
> 不配置任何环境变量时，控制台使用内置默认口令，开箱即可登录
> （登录页需要额外填写一道数学题验证码）。
>
> **默认口令是公开的（写在代码里），只适合本机 / 内网可信环境。**
> 任何对外可达的部署必须先改掉，两种改法：
> 1. **运行时**：控制台「右上角账户 → 账户设置」改密码（重启后失效）；
> 2. **永久**：在 `.env` 写 `P2S_CONSOLE_PASSWORD=你的强口令` 后重启。
>
> 启动日志会打印醒目告警提醒这件事。

### 试一下（内置演示数据）

想先看效果、又不想扫任何真实目标，可以生成一套演示数据：

```bash
cd app
python scripts/seed_demo.py --data-dir ./p2s-data-demo

# 用独立数据目录启动，不碰你已有的台账
P2S_DATA_DIR=./p2s-data-demo python -m p2s.cli serve --port 18080
```

生成 10 台资产（3 暴露 / 3 已修复 / 1 待确认 / 3 无 PHP）+ 3 份扫描报告，
地址全部取自 RFC 5737 文档段。上面三张截图就是这套数据。

---

## 命令行

一个引擎，三种用法：Web 控制台、CLI / 无头模式、主机侧 Agent。

```bash
p2s discover --cidr 192.168.1.0/24 --report reports/   # 设备发现 + PHP 暴露面
p2s assets   --file hosts.txt --report reports/        # 资产测绘（版本 + SAPI + 判定）
p2s probe    --cidr 192.168.1.0/24                     # 资产测绘 + 无害主动探测
p2s logs     --file access.log --report reports/       # 日志被动检测（零风险）
p2s host     --report reports/                         # 本机只读取证
p2s ioc      --scan-file sample.txt                    # IOC 匹配
p2s rules    --export sigma                            # 导出规则
p2s serve                                              # Web 控制台
p2s prune                                              # 清理历史（默认只预览）
```

完整参数见 `p2s <子命令> --help`，或看 [检测说明](app/docs/DETECTION.md)。

---

## 支持范围

| 维度 | 范围 |
|---|---|
| PHP 分支 | 8.2 · 8.3 · 8.4 · 8.5（含各发行版向后移植版本） |
| SAPI | `fpm-fcgi` · `apache2handler` · `cli-server` · `cli` · LiteSpeed（**FrankenPHP 未单独识别**，见下） |
| 运行形态 | 裸机 / 虚拟机 / Docker / Kubernetes |
| 检测端系统 | Linux · Windows（含 IIS / Windows 权限加固规则）· macOS |

> **FrankenPHP / Caddy**：只做了 `Server` 头指纹（`signatures.py` 里一条 Caddy 签名），
> **没有 SAPI 识别** —— `_detect_sapi` 只认 LiteSpeed / Apache / IIS，其余按端口兜底成 `fpm`。
> 所以 FrankenPHP 站点会被归到 `fpm-fcgi`，风险评估偏保守（不会漏报，但 SAPI 标签不准）。
> 这是已知限制，不是"已支持"。

细节见 [平台适配](app/docs/PLATFORMS.md)、[架构说明](app/docs/ARCHITECTURE.md)。

---

## 能力边界

| 做 | 不做 |
|---|---|
| 暴露面五层收敛、版本与补丁判定、本地取证 | 不做通用漏洞扫描器 |
| 只读检测；加固只生成包，由你在目标机执行 | 不发送利用载荷、不做打穿验证 |
| 日志被动检测与行为关联 | 不修改被检系统、不上传任何数据 |
| 报告与规则导出到现有安全设备 | 不提供托管服务、无遥测与回连 |

检测准确率有独立的基准集与可复现步骤，同时明确写出"这个基准不能证明什么"——
见 [基准集说明](docs/BENCHMARK.md)。

---

## 架构

```
┌──────────────────────────────────────────────────────────┐
│  Web 控制台（FastAPI）· 浏览器 / 客户侧                  │
│  资产台账 · 扫描编排 · 报告中心 · 规则库 · 加固包        │
└──────────────────────────┬───────────────────────────────┘
                           │ HTTP API
┌──────────────────────────┴───────────────────────────────┐
│  扫描引擎（Python）· 客户侧 / 中枢                       │
│  L0 端口 → L1 协议 → L2 存活 → L3 设备 → L4 PHP 暴露面   │
│  被动日志检测 · 无害主动探针 · IOC 匹配 · 报告生成       │
└──────────────────────────┬───────────────────────────────┘
                           │ POST /api/agent/report
┌──────────────────────────┴───────────────────────────────┐
│  主机侧 Agent · 客户的目标主机                           │
│  生效 php.ini · 安装点 · 落地文件 · 进程 · 连接 · 持久化 │
└──────────────────────────────────────────────────────────┘
```

**为什么必须有 Agent？** L3 检测只能在目标主机本地做 ——
生效的 `php.ini` 值、临时目录里的落地文件、PHP worker 派生的 shell、
出站 C2 连接，这些远程探测拿不到。而 Agent **只读采集、只上报**，
判定由服务端统一计算，保证同一套口径。

### 项目结构

```
jianwei-pinpoint/
├── app/
│   ├── src/p2s/
│   │   ├── cli.py                 # CLI 入口（10 个子命令）
│   │   ├── core/                  # 检测引擎（32 个模块）
│   │   │   ├── versions.py        #   版本 → 修复状态判定（唯一口径）
│   │   │   ├── identification.py  #   设备识别与证据分级 T1/T2/T3
│   │   │   ├── discovery.py       #   五层收敛扫描
│   │   │   ├── patchmarkers.py    #   补丁标记与二进制证据
│   │   │   ├── hardening.py       #   加固计划、票据、回滚
│   │   │   ├── rulebook.py        #   112 条加固规则
│   │   │   ├── rules.py           #   13 条日志检测规则
│   │   │   ├── hostcheck.py       #   跨平台主机侧取证
│   │   │   └── report.py          #   JSON / Markdown / HTML 报告
│   │   ├── console/               # Web 控制台（FastAPI + 16 个页面）
│   │   └── agent/                 # 主机侧只读 Agent
│   ├── tests/                     # 73 个用例文件
│   ├── scripts/                   # 门禁与工具脚本
│   └── docs/                      # 部署 / 检测 / 架构 / 平台
├── docs/                          # 基准集、设计文档、截图
└── tools/                         # 打包与发版
```

---

## 质量与验证

这个项目的门禁不只有"测试通过"：

| 门禁 | 覆盖什么 |
|---|---|
| **单元与契约测试** | 含版本判定口径一致性、API 契约、Agent 脚本双平台语法；用例文件数与本行声明一致（73 个用例文件） |
| **载荷字面量守护** | 源码与文档中不得出现完整 PHP 载荷 —— 否则工具自身会被客户杀毒拦截 |
| **文档数字漂移** | 用例文件数、版本号、规则条数、版本徽章必须与代码一致 |
| **响应式门禁** | 6 个视口 × 16 个页面 + 登录页；查横向溢出、内容裁切、矮视口下弹窗按钮可达性 |
| **交互门禁** | 弹窗焦点陷阱、删除二次确认、键盘可达、轮询定时器泄漏 |
| **视觉规范门禁** | 字号阶梯 ≤9 档且相邻差 ≥1px、同页 KPI 字号一致、控件对齐、对比度 ≥4.5:1、CSS 卫生 |
| **基准集** | 对称的正/负样本，覆盖全部分支；同时声明**这个基准不能证明什么** |

本地一条命令跑完无浏览器门禁：

```bash
cd app && make verify        # 风格 + 格式 + 测试 + 载荷 + 脚本语法 + 一致性
make verify-ui               # 浏览器门禁（需先 make console）
```

---

## 文档

| 文档 | 内容 |
|---|---|
| [部署说明（客户环境）](app/docs/DEPLOY-CUSTOMER.md) | 反向代理、TLS、口令、数据目录、离线安装 |
| [检测原理](app/docs/DETECTION.md) | 五层判定流程、证据分级、结论口径 |
| [架构说明](app/docs/ARCHITECTURE.md) | 模块划分与数据流 |
| [平台适配](app/docs/PLATFORMS.md) | 各发行版与 SAPI 的差异处理 |
| [基准集](docs/BENCHMARK.md) | 准确率复现步骤与判断标准 |
| [发版流程](docs/RELEASING.md) | 版本号同步的 4 处、tag 与 Release 自动化、常见翻车点 |
| [变更记录](CHANGELOG.md) | 版本演进的唯一权威来源 |
| [参与贡献](CONTRIBUTING.md) | 开发规范与门禁清单 |

---

## 授权与免责

这是一个**主动探测**工具。对非自有资产执行扫描，在很多司法辖区属于违法行为，
并可能触发对方的安全响应。

**使用前请确认：**

1. 目标资产属于你本人，或你已取得**书面授权**（含探测范围与时窗）；
2. 已告知目标系统的运维方，避免被误判为攻击而中断业务；
3. 扫描频率与并发控制在业务可承受范围内（本项目默认保守，请勿随意调高）。

**平台的设计约束（按此实现，不是口头承诺）：**

| 约束 | 实现方式 |
|---|---|
| 不主动外联 | 只连接你填写的目标，无遥测、无回连 |
| 控制台默认仅监听回环 | `serve` 默认 `127.0.0.1`，对外暴露需显式指定 |
| 加固不直连主机 | 生成加固包由你在目标机执行，平台不远程改配置 |
| 加固不等于修复 | 只降低攻击面；完整修复是升级 PHP |

本软件按"现状"提供，不附带任何明示或暗示的担保。因使用本软件造成的任何直接或间接损失
（含业务中断、数据损坏、法律纠纷），作者与贡献者不承担责任。
**使用即表示你已理解并接受上述约束。**

---

## 许可

[Apache License 2.0](LICENSE)，附带 [NOTICE](NOTICE) 说明第三方依赖与情报素材的来源与版权。

- ✅ 可商用、可修改、可闭源分发
- ✅ 含专利授权（第 3 条）
- ⚠️ 修改后的文件需保留变更说明；分发时须附上本许可
- ⚠️ 许可不授予使用本项目商标与商品名的权利（第 6 条）