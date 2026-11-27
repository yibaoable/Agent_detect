# Container and source-mount preparation

此目录把用户确认的方案登记为本地可执行清单：每个有预构建官方项目镜像的仓库选一个镜像作为容器环境；对应漏洞版本源码单独按 `(repository, revision)` 导出到挂载目录，供检测器只读访问。**所选镜像只是运行环境，不代表其内部源码就是样本 revision。**

## 清单

- `official_image_plan.json`：每项目一个官方镜像候选、来源链接、对应 revision 和拉取状态。
- `source_mount_manifest.jsonl`：31 个仓库版本所需的源码文件、样本 ID、建议挂载目录和状态。
- `../../../workflow/scripts/prepare_container_data.py`：导出精确源码版本并按清单检查输入文件；镜像可用时也可按计划拉取官方镜像。

45 条样本合并为 31 个仓库版本；每个版本导出完整源码，并核验 ground-truth 输入中声明的 `source_files`。挂载点为 `/workspace/source`，只读挂载。

## 当前准备状态

截至 2026-11-26，8 个计划镜像均已拉取到本机。31 个版本条目中有 24 个源码目录可用（22 个 `exported_verified`，2 个 `exported_with_missing_manifest_files`）；7 个因远端 revision 不存在或仓库返回 404 而跳过。此前 4 个被中断下载遗留 stale lock 的版本和 3 个 fetch 超时版本已重试并成功导出。具体状态、错误和已解析 commit 记录在 `source_mount_manifest.jsonl`。检测器会跳过不可用版本，继续评测可用源码；如果之后补齐了源码，可再次运行准备脚本并用评测器的 `--resume` 接续。

## 分类

**有官方预构建镜像候选（8 项目）：** AnythingLLM、OpenHands Agent Server、AutoGPT Classic、LibreChat API、Docker MCP Gateway、n8n、Open WebUI、OpenClaw。`official_image_plan.json` 内的链接记录了候选依据。镜像标签需等 daemon 可用后执行 `docker pull` 验证。

**官方 Dockerfile、但未查到预构建官方镜像（1 项目）：** Pipeboard Meta Ads MCP。当前镜像拉取脚本不包含它；如需按“除无镜像框架外全部覆盖”，应在该固定源码 revision 上使用项目 Dockerfile 构建本地镜像。

**无独立应用镜像（5 项目）：** FastMCP、Roo Code、Google ADK Python、Microsoft Agent Framework、Pydantic AI；按用户决定从本轮拉镜像列表中排除。框架依赖由具体项目/工具环境提供。

## 本地执行

在 Docker daemon 和 GitHub 网络恢复后，从 `Agent_detect_cli` 仓库根目录执行：

```sh
python3 security-research/workflow/scripts/prepare_container_data.py --all
```

只准备源码可运行 `--sources-only`；只拉取清单中的镜像可运行 `--images-only`。源码按完整仓库 revision 导出到此目录的 `sources/`，并验证该 revision 对应样本的 `source_files`。Git 对象缓存放在 `security-research/workflow/.cache/f1-f4-core-45-git/`，可在导出完成后删除以回收空间。不会把另一个版本镜像中的源码冒充为目标漏洞版本。

## 运行前提

`dataset_eval.py` 按项目使用可用镜像，并按样本 revision 读取精确源码目录，只读挂载到 `/workspace/source`。没有镜像的项目（独立框架和 Pipeboard）默认直接用本地源码运行 PoC，macOS 需 `sandbox-exec`、Linux 需 `bwrap` 以保证禁网；没有相应隔离工具时会拒绝执行。`source_mount_manifest.jsonl` 可为某个版本增加 `source_dir`，指向任意绝对本地源码目录；没有该字段时使用 `mount_source`/`--sources` 下的版本导出路径。`--skip-unmapped-projects` 可选地跳过无镜像项目。镜像和源码真实拉取仍受当前机器的 Docker daemon 与 GitHub 网络状态限制。
