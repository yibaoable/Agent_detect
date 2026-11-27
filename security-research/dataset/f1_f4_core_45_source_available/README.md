# F1/F4 Core 45: source-available subset

此目录是原 `f1_f4_core_45` 中已导出源码目录可用的子集。原始 45-case 数据未修改。

## 筛选规则与数量

只保留 `source_mount_manifest.jsonl` 中状态为 `exported_verified` 或 `exported_with_missing_manifest_files` 且对应源码目录存在的仓库版本。

- 纳入：**32 条 case，24 个仓库版本**
- 排除：**13 条 case，7 个仓库版本**，原因是目标 revision 无法获取或仓库不可用
- 纳入版本源码状态：22 个完整校验通过，2 个源码目录可用但有清单文件缺失警告；详情见 `subset-manifest.json`

这表示检测器可以取得本地源码并启动执行；不保证每个项目的运行时依赖或 PoC 环境均可用。两个缺文件版本的源码覆盖可能不完整。

## 文件

- `detection_inputs.jsonl`：32 条检测输入
- `detection_ground_truth.jsonl`：对应的 32 条标签
- `container_prep/source_mount_manifest.jsonl`：24 个源码版本清单
- `source-excluded-cases.jsonl`：被排除 case 及源码不可用原因
- `subset-manifest.json`：筛选统计和缺失文件警告
- `advisory_descriptions.jsonl`：32 条 case 的本地公告/问题报告描述及来源信息。28 条有本地归档公告描述字段，2 条保存的是完整 GitHub Issue 报告正文；Meta Ads MCP 的 2 条 case 只有研究文档摘要，没有本地归档的原始公告描述，见 `description_status`。
  每条记录新增 `sanitized_description`：与公告同语言的风险场景和影响陈述，不含检测指令。

源码快照没有复制，避免重复占用磁盘；运行时通过原数据集的 `--sources` 路径读取。

## 启动检测

从 `Agent_detect_cli` 仓库根目录运行：

```sh
python3 security-research/workflow/scripts/dataset_eval.py \
  --dataset security-research/dataset/f1_f4_core_45_source_available \
  --images security-research/dataset/f1_f4_core_45/container_prep/official_image_plan.json \
  --source-manifest security-research/dataset/f1_f4_core_45_source_available/container_prep/source_mount_manifest.jsonl \
  --sources security-research/dataset/f1_f4_core_45/container_prep/sources \
  --model gpt-6-luna \
  --output security-research/dataset-runs/f1-f4-core-45-source-available
```

## 将公告描述作为检测输入前的删减建议

该 JSONL 是保留原文的审计副本，不建议原样送入盲测检测器。另生成一个 detector-facing 描述字段，只保留攻击者能力、必要部署条件、受影响的用户可见功能和可能的安全影响；删掉 CVE/GHSA/Issue 编号、公告标题与链接、精确受影响/修复版本、仓库提交与 PR、文件/函数/行号、根因诊断、修复说明、回归测试和可直接复现的操作序列。对保证 PoC 可验证所必需的条件（如认证状态、配置开关）可以保留，但不要把具体缺陷路径直接写成提示。

若目标是完全盲测，则不提供公告描述；提供描述会把任务变成公告引导的定向检测，应单独标记并与盲测结果分开统计。
