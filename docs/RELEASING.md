# 发版流程（RELEASING）

本文是发版的唯一操作手册。**不要靠记忆发版** —— 版本号散落在 4 个地方，
漏改任何一处都会被门禁拦住（这是设计好的）。

---

## 0. 为什么要有 Release

在 1.7.0 之前，这个仓库**没有任何版本 tag**，GitHub 首页右侧的 Releases 区块
一直是空的。后果是：

- 访客看不出"最新版是哪个"、"还在不在维护"；
- 想试用的人只能 clone 整个仓库，没有带版本号的下载快照；
- 完整的 CHANGELOG 历史在 GitHub 上无处呈现。

版本号只活在 `pyproject.toml` / `__init__.py` / `CHANGELOG.md` 里，
**对外不可见**等于没有。

---

## 1. 版本号规则

遵循 [语义化版本](https://semver.org/lang/zh-CN/)，且本项目的粒度约定是：

| 位 | 什么时候升 | 例子 |
|---|---|---|
| **主版本** `X.y.z` | 不兼容变更：资产/报告数据结构、Agent 上报协议、接口路径 | 2.0.0 |
| **次版本** `x.Y.z` | 一批**可感知**的功能或界面变化 | 1.7.0 |
| **修订号** `x.y.Z` | 只修 bug、不动交互与接口 | 1.6.9 |

> 判断标准：**用户能不能感觉到**。改了配色、改了页面结构、加了门禁 → 次版本；
> 只修了一个崩溃 → 修订号。

---

## 2. 版本号必须同步的 4 处

| # | 位置 | 说明 |
|---|---|---|
| 1 | `app/src/p2s/__init__.py` | **唯一来源**，`__version__ = "x.y.z"` |
| 2 | `app/pyproject.toml` | `version = "x.y.z"` |
| 3 | `CHANGELOG.md` | 顶部新增 `## [x.y.z] - YYYY-MM-DD` 一节 |
| 4 | `README.md` | 版本徽章 `badge/version-x.y.z-black.svg` |

对应的门禁：

| 门禁 | 校验什么 |
|---|---|
| `tests/test_version.py::test_version_matches_pyproject` | 1 ↔ 2 |
| `tests/test_version.py::test_version_in_changelog` | 1 ↔ 3（CHANGELOG **首条**必须是当前版本） |
| `tests/test_doc_freshness.py::test_version_badge_matches_package` | 1 ↔ 4 |
| `tests/test_deploy_version.py` | Dockerfile / compose **不许写死版本号**（必须用 `P2S_VERSION` 注入） |
| `.github/workflows/release.yml` 第一步 | tag 名 ↔ 1 |

### 部署清单的版本号：不要写死

`Dockerfile` 与 `docker-compose.yml` 的版本**从 `P2S_VERSION` 环境变量注入**，
不写死 —— 写死必漂移（历史上就是写死 `1.6.8`，包版本到 1.7.x 也没人发现）。

构建镜像时传版本：

```bash
cd app
export P2S_VERSION="$(python -c 'import p2s; print(p2s.__version__)')"
docker compose build
# 或直接
docker build --build-arg P2S_VERSION="$P2S_VERSION" -t "p2s-console:$P2S_VERSION" .
```

不传时默认 `dev` —— 这样本地试验不会误标成正式版本。

---

## 3. 发版步骤

```bash
# ① 改版本号（4 处，见上表）
#    顺手把 README 顶部导航/截图等需要更新的地方一起改

# ② 写 CHANGELOG
#    格式：## [x.y.z] - YYYY-MM-DD，然后是「主题：一句话」
#    正文按 新增 / 修复 / 变更 / 安全 / 移除 分节；
#    每条都要能对应到代码或测试，不写"优化了体验"这种空话。

# ③ 本地跑完整门禁（CI 会跑同样的东西，但不要依赖 CI 替你发现）
cd app
make verify            # 风格 + 格式 + 测试 + 载荷 + 脚本语法 + 文档一致性
make verify-ui         # 浏览器门禁（需先 make console）

# ④ 预览 Release 正文（不打 tag 就能看）
python scripts/release_notes.py x.y.z | head -40

# ⑤ 提交
git add -A && git commit -m "chore(release): x.y.z"

# ⑥ 打 tag 并推送 —— 推上去即触发 .github/workflows/release.yml
git tag -a vx.y.z -m "见微 Pinpoint vx.y.z"
git push origin main          # 或 master:main，看当前分支映射
git push origin vx.y.z
```

推送 tag 后，Actions 会自动：

1. 校验 **tag 名 == 包版本**（不一致直接失败，避免"tag v1.8.0 但 wheel 是 1.7.0"）；
2. `python -m build` 产出 wheel + sdist；
3. 校验 wheel 里 4 个**必需包数据**齐全（缺了会"装完即崩"）；
4. 在干净虚拟环境里 `pip install` 并 import 冒烟，再跑一次 CLI；
5. 用 `tools/package_release.py` 产出两个交付 zip，并改成 ASCII 文件名；
6. 从 CHANGELOG 摘出该版本章节作为 Release 正文；
7. 创建**已发布**（非草稿）的 Release，附上 4 个附件。

---

## 4. 发布产物

| 文件 | 用途 | 典型大小 |
|---|---|---|
| `p2s-x.y.z-py3-none-any.whl` | Python 包，`pip install` 后可用 `p2s` 命令 | ~320 KB |
| `p2s-x.y.z.tar.gz` | 源码包（sdist） | ~370 KB |
| `jianwei-pinpoint-vx.y.z-delivery.zip` | 完整交付包（文档 + 源码 + 样例） | ~6 MB |
| `php2shell-sentinel-vx.y.z-src.zip` | 仅源码包 | ~5 MB |

> 交付 zip 的中文原名是「见微Pinpoint-vx.y.z.zip」。Release 附件改成 ASCII 名，
> 因为中文在下载 URL 里会被百分号编码，自动化脚本用起来别扭。
> zip **内部**的目录结构仍保留中文产品名。

---

## 5. 常见翻车点

| 现象 | 原因 | 处理 |
|---|---|---|
| Release 工作流第一步就红 | tag 名与包版本不一致 | 删掉本地与远端 tag，改对版本重新打 |
| `CHANGELOG 里找不到版本` | 忘记写 CHANGELOG 章节，或标题格式不是 `## [x.y.z]` | 补章节；格式必须带方括号 |
| 门禁报"CHANGELOG 最新条目是 X，与当前版本 Y 不一致" | 改了版本号但没加章节（或章节顺序反了） | 章节必须加在**最上面** |
| 徽章显示旧版本 | 只改了代码没改 README 徽章 | 第 4 处要一起改 |
| 想重发同一版本 | tag 不可覆盖 | 发下一个修订号；确实要重发就先删 Release 与 tag |

---

## 6. 撤销一次错误发布

```bash
# 删远端 tag
git push --delete origin vx.y.z
# 删本地 tag
git tag -d vx.y.z
# 再到 GitHub 的 Releases 页面把那次 Release 删掉
```

然后修正问题，重新走第 3 节。**不要**用 `git push -f` 覆盖 tag ——
别人可能已经下载了。
