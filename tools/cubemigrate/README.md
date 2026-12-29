# Cubemigrate：v0.7.2 S3 → v0.9.1 Cubestor 迁移工具使用与运维手册

本目录是 S3→Cubestor 迁移的两段式工具：

1. **导出端（旧 v0.7.2 集群侧）**：`cubemigrate.py`（`inventory` / `export` / `validate`）把旧 MySQL 行、
   s3lvol 导出对象拼装为 `rootfs.raw` / `memory.raw`、提取 metadata、下载并校验 ext4 artifact，
   经 e2fsck 门禁检查/修复后产出可移交的 **bundle**。
2. **导入端（目标 v0.9.1 集群侧）**：
   - `cubemigrate-ops`（`ops/ops.py`）：`preflight` / `prepare-artifact` / `verify`，做目标前置检查、
     artifact 上传/登记、导入后只读验收。
   - `cubemastercli tpl|snapshot convert --source-backend offline ...`：通过 Master/Cubelet 的 offline
     源分支导入 bundle case（Master + Cubelet 均需包含 offline 改动的构建）。

> 工具只读旧集群数据；不修改 v0.7.2 源包/旧 DB/旧 S3 对象。导入通过正式 convert 接口写目标 DB/卷/包。

---

## 1. 两阶段流程总览

```text
旧 0.7.2 集群 (S3/s3lvol)                         目标 0.9.1 集群 (cubestor)
┌──────────────────────────┐   bundle 目录复制   ┌──────────────────────────────┐
│ cubemigrate.py inventory │ ──────────────────▶ │ ops.py preflight             │
│ cubemigrate.py export    │                     │ ops.py prepare-artifact      │
│ cubemigrate.py validate  │                     │ cubemastercli tpl/snapshot   │
└──────────────────────────┘                     │   convert --source-backend   │
                                                 │   offline ...                │
                                                 │ ops.py verify                │
                                                 │ 冷启动/磁盘级抽检（人工/脚本）│
                                                 └──────────────────────────────┘
```

### 1.1 旧集群：盘点 → 导出 → 校验

```bash
# 1) 盘点（默认脱敏，输出不含旧 artifact token/URL 明文）
python3 tools/cubemigrate/cubemigrate.py inventory \
  --output inventory.json \
  --mysql-dsn 'mysql://user:pass@127.0.0.1:3306/cube_mvp' \
  --s3lvol-sock /var/run/s3lvol.sock

# 2) 导出（默认 --repair-rootfs auto；只读源数据，产物写到新目录）
python3 tools/cubemigrate/cubemigrate.py export \
  --inventory inventory.json \
  --output-dir /path/to/bundle \
  --only tpl-xxx snap-yyy \
  --repair-rootfs auto \
  --artifact-source url --legacy-master-url http://127.0.0.1:8089 \
  --s3-endpoint http://127.0.0.1:9000 --s3-bucket cube-s3lvol \
  --s3-access-key ... --s3-secret-key ... \
  --s3lvol-sock /var/run/s3lvol.sock \
  --node-id <old-node-id>

# 3) 静态校验（默认全量 sha256；--strict 要求所有 case 为 ready 且无 warning）
python3 tools/cubemigrate/cubemigrate.py validate --bundle /path/to/bundle --strict
# 快速排查（跳过 >16MiB raw/artifact 的 sha256，只适合非严格自查）：
python3 tools/cubemigrate/cubemigrate.py validate --bundle /path/to/bundle --fast
```

说明：

- `inventory` 默认对旧 `download_token`、artifact URL/预签名参数、`request_json` 内嵌 token 脱敏为
  `<redacted>`，输出额外带 `"redaction": {"applied": true}`。如导出需要从 inventory 读取旧
  `download_token`（`--artifact-source url --legacy-master-url ...`），可加 `--no-redact`（或导出时改用
  `--artifact-source file|s3`）。`--no-redact` 产物含敏感凭据，务必 `chmod 600` 并在导出后删除。
- `export` 退出码：`0` 全部 ready；`2` 存在 `quarantined` case；`1` 存在 `failed` case/参数错误。
- `export` 默认在 bundle 内重写 case 目录（先写 `.staging-*` 再原子 rename），失败清理临时目录；
  `--resume` 跳过已 ready 且文件 sha 一致的 case；`--dry-run` 只打印计划不调用写 RPC。

### 1.2 目标集群：预检 → artifact 预置 → 转换导入 → 验收

```bash
# 1) 只读预检（在目标节点本机执行；每个目标节点都应执行一遍）
python3 tools/cubemigrate/ops/ops.py preflight \
  --bundle /path/to/bundle --node <node-id-or-ip> --json

# 2) 共享 artifact 预置（默认 dry-run；--execute 才上传/复制并写 DB）
python3 tools/cubemigrate/ops/ops.py prepare-artifact \
  --bundle /path/to/bundle --dry-run --json
python3 tools/cubemigrate/ops/ops.py prepare-artifact \
  --bundle /path/to/bundle --execute --json

# 3) 导入：把 bundle 放到每个执行节点 Cubelet 的 offline_source_root 下
#    例：offline_source_root=/data/cubelet/storage/cubestor/offline
#        bundle 内的 cases/<source_id> 对应 --source-package cases/<source_id>
cubemastercli tpl convert \
  --template-id tpl-383dcf43656e4df9bd41322b \
  --backend cubestor --source-backend offline \
  --source-package cases/tpl-383dcf43656e4df9bd41322b \
  --source-manifest /path/to/bundle/cases/tpl-383dcf43656e4df9bd41322b/source.json \
  --source-node <node-id-or-ip> [--dry-run] --json

cubemastercli snapshot convert \
  --snapshot-id snap-f926a178f1b7449a8d15a5db \
  --backend cubestor --source-backend offline \
  --source-package cases/snap-f926a178f1b7449a8d15a5db \
  --source-manifest /path/to/bundle/cases/snap-f926a178f1b7449a8d15a5db/source.json \
  --source-node <node-id-or-ip> [--dry-run] --json

# 4) 只读验收（DB/包/卷 info+check/可选 artifact HEAD）
python3 tools/cubemigrate/ops/ops.py verify \
  --bundle /path/to/bundle --node <node-id> --check-download --json
```

`cubemastercli` 的 `--source-manifest` 是**本地文件路径**（CLI 读取 source.json 原始字节并计算 sha256，
随 HTTP body 发给 Master，Master 再透传给 Cubelet 校验）。`--source-package` 是相对执行节点
Cubelet `offline_source_root` 的路径，禁止绝对路径/`..`/symlink。

---

## 2. 配置与环境变量

### 2.1 导出端（`cubemigrate.py`）

配置优先级：CLI 参数 > 环境变量 > `--config` JSON > 默认值。凭据不写入日志/报告。

| 用途 | 环境变量（或 CLI/config） |
|---|---|
| 旧 MySQL | `CUBEMIGRATE_MYSQL_DSN`，或 `CUBEMIGRATE_MYSQL_{HOST,PORT,USER,PASSWORD,DATABASE}` / `--mysql-*`；密码通过 `MYSQL_PWD` 传给 mysql CLI |
| fixture/样本盘点 | `CUBEMIGRATE_INVENTORY_JSON` / `--inventory-json` |
| 旧 S3 对象 | `CUBEMIGRATE_S3_{ENDPOINT,REGION,BUCKET,ACCESS_KEY,SECRET_KEY,SESSION_TOKEN}` / `--s3-*` |
| s3lvol RPC | `CUBEMIGRATE_S3LVOL_SOCK` / `--s3lvol-sock`；config `s3lvol.{timeout,poll_timeout,poll_interval}` |
| 本地对象镜像 | `CUBEMIGRATE_OBJECTS_DIR`（`<dir>/<bucket>/<key>` 或 `<dir>/<key>`） |
| 现成 manifest/metadata | `CUBEMIGRATE_MANIFESTS_DIR`、`CUBEMIGRATE_METADATA_DIR`、`CUBEMIGRATE_SOURCE_ROOT` |
| raw 来源 | `CUBEMIGRATE_RAW_SOURCE=auto|manifest|blockdev` |
| artifact 来源 | `CUBEMIGRATE_ARTIFACT_SOURCE=auto|file|url|s3|none`、`CUBEMIGRATE_ARTIFACT_FILE/DIR/URL/URL_TEMPLATE`、`CUBEMIGRATE_LEGACY_MASTER_URL` |
| 其他 | `CUBEMIGRATE_NODE_ID`、`CUBEMIGRATE_SOURCE_CLUSTER`、`CUBEMIGRATE_EXPORTED_BY`、`CUBEMIGRATE_MAX_META_FILE_BYTES`、`CUBEMIGRATE_E2FSCK`（覆盖 e2fsck 路径） |

### 2.2 导入端（`ops/ops.py`）

在导出端配置基础上增加 `ops` 配置段/环境变量（CLI `--offline-source-root` 等可覆盖）：

| 配置项 | 默认值 / 说明 |
|---|---|
| `ops.offline_source_root` | 默认 `/data/cubelet/storage/cubestor/offline`；env `CUBE_OFFLINE_SOURCE_ROOT` / `CUBEMIGRATE_OPS_OFFLINE_SOURCE_ROOT` |
| `ops.component_versions_root` | 默认 `/data/cubelet/root/component_versions`；env `CUBEMIGRATE_OPS_COMPONENT_VERSIONS_ROOT`（支持 `{node}` 占位） |
| `ops.shared_root` / `ops.local_root` | 默认 `/data/cubelet/storage/cubestor/share`、`/data/cubelet/storage/cubestor/packages` |
| `ops.master_url` / `ops.api_health_url` | `CUBEMIGRATE_OPS_MASTER_URL` 或 `CUBE_MASTER_URL`；`--check-download` 需要 `master_url` |
| `ops.cubestorcli` / `ops.cubestorcli_args` | 默认 `cubestorcli`；`--cubestor-config P` 等价 `--config P` |
| `ops.artifact_store` | `local`（默认，`storage_backend=fs` + `blobstore:fs:<key>`）或 `s3`（需 `ops.s3.*` + `ops.s3_upload_cmd`） |
| `ops.artifact_dir` / `ops.artifact_url_template` | 本地 artifact 存储目录 / artifact_url 模板（`{artifact_id} {key} {backend} {path}`） |
| `ops.s3.*` | `CUBEMIGRATE_OPS_S3_{ENDPOINT,BUCKET,PREFIX,REGION,ACCESS_KEY,SECRET_KEY}`；非敏感项可用 `CUBE_S3_*` 兜底 |
| `ops.master_node_id` / `ops.master_node_ip` | 写入 `t_cube_rootfs_artifact` 的 master 标识/IP |
| `ops.target_id_mode` | `converted`（默认，与 T4 `convertedTargetID` 同公式）或 `same`（保留源 ID，手工 PoC 用） |

Cubelet 侧 offline root 配置优先级：环境变量 `CUBE_OFFLINE_SOURCE_ROOT` → Cubelet config
`[cow.cubestor] offline_source_root` → 默认 `/data/cubelet/storage/cubestor/offline`。修改后需重启 Cubelet
生效；目录及每个包路径都会被逐级 `lstat` 拒绝 symlink/逃逸。

Master 超时：`CUBEMASTER_OFFLINE_CONVERT_TIMEOUT`（duration 或秒，默认 `2h`；租约=`timeout+30s`）。

### 2.3 组件版本目录

目标节点 `/data/cubelet/root/component_versions/` 下需存在源 `source.json.component_versions` 声明的 4 项：

```text
/data/cubelet/root/component_versions/
  cube-agent/<version>
  cube-image/<version>
  cube-kernel-scf/<version>          # 如 sha256-25cd3633ca91（也接受 sha256: 变体）
  cube-shim/<version>
```

旧版本组件（如 v0.7.2 的 agent/shim/image/kernel）在目标节点默认不存在，需要从旧安装包复制到每个
**可能执行导入或恢复该模板/快照的节点**。`ops.py preflight --node N` 会列出缺失清单；多节点部署请对每个
节点分别运行 preflight，或在共享根目录/warehouse 中统一分发。

---

## 3. Bundle 与 source.json 结构

```text
<bundle_dir>/
  bundle.json
  cases/<source_id>/
    source.json              # 导入端唯一稳定契约（见下）
    rootfs.raw               # 4096 对齐，保持原 virtual size；fsck 修复后的版本
    memory.raw               # 0.7.2 full 快照必有
    metadata/                # catalog.json / metadata.json / snapshot/{config,state}.json
    artifact.ext4            # 可选：模板/快照共享 ext4 artifact（rootfs_artifact_id 非空时必有）
    artifact-manifest.json   # 可选：artifact sha256/size 校验记录
    fsck.json                # fsck 门禁完整记录
    fsck-logs/               # e2fsck 输出日志
    export.log               # 导出日志（已脱敏）
```

`bundle.json` 的 case 条目：

```json
{
  "source_id": "tpl-... | snap-...",
  "source_kind": "template | runtime_snapshot",
  "target_kind": "template | snapshot",
  "status": "ready | quarantined | failed",
  "path": "cases/<source_id>",
  "files": {"rootfs.raw": {"sha256": "...", "size": 1073741824}},
  "fsck": {"rootfs": "clean | repaired | quarantined | failed"},
  "error": ""
}
```

`source.json` 关键字段：

```json
{
  "schema_version": 1,
  "source_id": "tpl-... | snap-...",
  "source_kind": "template | runtime_snapshot",
  "source_table": "t_cube_template_definition | t_cube_snapshot",
  "target_kind": "template | snapshot",
  "instance_type": "cubebox",
  "display_name": "",
  "alias": "",
  "version": "v2",
  "status": "READY",
  "spec_dir": "2C2000M",
  "mode": "full",
  "rootfs_capture": "",
  "rootfs_size_bytes": 1073741824,
  "memory_size_bytes": 2147483648,
  "rootfs_artifact_id": "rfs-... | \"\"",
  "component_versions": {
    "cube-agent": "v0.7.2",
    "cube-image": "guest-image-260820-1",
    "cube-kernel-scf": "sha256-25cd3633ca91",
    "cube-shim": "v0.7.2"
  },
  "envd_init_hash": "",
  "request_json": {},
  "request_json_artifact_annotations_cleared": [],
  "artifact": {
    "artifact_id": "rfs-...",
    "sha256": "...",
    "size_bytes": 1073741824,
    "template_spec_fingerprint": "...",
    "source_image_ref": "...",
    "source_image_digest": "...",
    "writable_layer_size": "1G",
    "image_config_json": "...",
    "generated_request_json": "..."
  },
  "origin_host_facts_json": "",
  "origin_machine_type": "",
  "origin_sandbox_id": "",
  "export_uuids": {"rootfs": "...", "memory": "...", "metadata": "..."},
  "fsck": {
    "rootfs": "clean | repaired | quarantined | failed",
    "before": "rc=...: ...",
    "after": "rc=0: clean",
    "lossy": false,
    "accepted_lossy": false,
    "lossy_reasons": []
  },
  "source_db": {"table": "...", "row": {}}
}
```

- `source_kind` 始终由旧 DB 表判定（`t_cube_template_definition`→template；`t_cube_snapshot`→runtime_snapshot），
  不信任旧 catalog 的 `kind`。
- `rootfs_artifact_id` 非空时 `artifact` 块与 `artifact.ext4`/`artifact-manifest.json` 必填，sha256/size 与目标
  `t_cube_rootfs_artifact` 行交叉校验；缺失/不一致在 Master 侧直接报错。
- `request_json` 旧 artifact 下载注解（url/token/sha256/size_bytes/direct_url/job_id）已由导出端清理；
  Master/Cubelet 导入时再次清理并写入 `backend=cubestor`、`cube.master.storage.backend=cubestor`、
  `cube.master.appsnapshot.template.id=<target_id>`（annotations 与 labels）、4 组件版本注解、
  `cube.master.rootfs.artifact.id`、`cube.master.rootfs.image.volume=img-<artifact_id>`。

---

## 4. fsck 门禁策略与 repaired/lossy/quarantine（重要风险）

导出时对所有 `rootfs.raw` 运行系统 `e2fsck`（`LC_ALL=C`，非交互 `-n` / `-fy`）：

| `--repair-rootfs` | 初检 rc=0 | 初检损坏 |
|---|---|---|
| `auto`（默认） | `clean` | `e2fsck -fy` 后再 `-n`；复检 0 → `repaired`，否则 `quarantined` |
| `never` | `clean` | 不修 → `quarantined` |
| `strict` | `clean` | 不修 → `failed` |

`repaired` 记录会额外输出 `lossy: bool` 与 `lossy_reasons`。只要 `e2fsck -fy` 输出出现数据丢失/搬迁迹象
（`Unconnected directory inode`、`Connect to /lost+found? yes`、`lost+found`、`Salvage? yes`、`Relocating`、
`directory corrupted`、`Clear? yes`），即标记 `lossy=true`。

### 4.1 默认策略（B1 安全默认）

- `fsck.status == repaired` 且 `lossy == true` 的 case **默认不进入 ready**：bundle case 标记为
  `quarantined`，`error` 说明含 `lost+found`/可能数据丢失/需重建或显式确认；`fsck.json` 与 `source.json`
  均记录 `lossy: true, accepted_lossy: false` 与 `lossy_reasons`。
- `validate`（非 strict）允许 `quarantined` case 存在并忽略；`validate --strict` 要求全部 ready，因此
  未接受的 lossy repaired 在 strict 下失败；把 lossy case 强行改成 ready 会被 validate 报错拒绝。
- 导入端（Master/Cubelet）对 `source.json.fsck.lossy=true && accepted_lossy!=true` 一律拒绝（错误含
  `lossy`/`accepted_lossy`）。
- 注意：`lossy` 判定以 e2fsck 输出中的清理/搬迁迹象为准，**偏保守**。例如 stale journal inode 的
  `Clear? yes`（S1/S3 实测）也可能触发 `lossy=true`，但磁盘目录树仍完整；请查看 `fsck.json.lossy_reasons`
  与 `fsck-logs/`，必要时用 `debugfs` 抽查磁盘文件。确认文件完整后仍可显式 `--accept-lossy-repair`。

### 4.2 显式接受风险：`--accept-lossy-repair`

如果业务确认可以接受 repaired rootfs 的磁盘数据丢失风险（例如依赖 memory 快照恢复或可接受内容缺失），可显式：

```bash
python3 tools/cubemigrate/cubemigrate.py export ... --accept-lossy-repair
```

此时 case 进入 ready，但 `fsck.json` 与 `source.json` 明确写 `lossy: true, accepted_lossy: true`；导出日志与
`validate` 输出显著 warning（`--strict` 仍会因 warning 失败）；Master/Cubelet 允许导入并写日志告警；
`ops.py verify` 记录 `fsck_lossy_accepted` 检查明细。**该选项不能消除数据丢失事实。**

### 4.3 B1 重要风险说明（repaired ≠ 数据恢复）

真实 0.7.2 端到端样本（T2：未 sync 立即 commit 的模板）证明：`e2fsck -fy` 修复可能只是把损坏/断开的目录
重新挂到 `/lost+found` 或清掉无效 inode，**原写入文件（`/workspace/t2dir/t2-file.txt`、
`/etc/t2conf/config.json`）在修复后的 rootfs 磁盘上实际不存在**（`debugfs` 验证）。当时沙箱内能读到
`t2-marker-v2` 是因为 Cubelet 从模板恢复时加载了 **memory 快照**（RAM/page cache），并非磁盘文件树恢复；
清缓存/冷启动后不可依赖。T7b 报告中该用例现标记为 **FAIL/UNVERIFIED（被 memory 掩盖）**。

因此生产规则：

1. **repaired 对象不得直接视为数据完整**；`lossy=true` 必须 quarantine，优先从旧环境重新导出/重建源对象
   （如让旧沙箱 sync 后重新 commit/快照，或回到旧环境修复后再导出）。
2. 确需接受时显式 `--accept-lossy-repair` 并记录风险；导入后必须做**绕过 memory 的验证**：冷启动
   （禁用 memory 热恢复/清 page cache/drop_caches）或直接从目标 rootfs 卷 `debugfs`/只读挂载检查关键文件。
3. `repaired` 但 `lossy=false`（如仅 superblock 计数/bitmap/悬空 journal 修复，见 S3 样本）通常不丢目录树，
   仍需抽检文件内容；验收抽样应覆盖至少一个 repaired 对象做磁盘级检查。
4. `e2fsck` 修复后 sha256 可能跨次不稳定（T2 报告已记录）；校验以 `repaired` + 二次 `e2fsck -n rc=0` +
   记录内 `sha256_before != sha256_after` + 与 `rootfs.raw` 实际 sha 一致为准，不要跨次比较 repair 后 sha。
5. rc=0 但带 warning 的文件按契约判为 `clean`，不自动修复；warning 文本保留在 `before.summary` 与日志中。

---

## 5. 目标 ID、名称/别名、幂等与生命周期

- **target_id**：默认 `convertedTargetID` = `tpl-`/`snap-` + `sha256("convert\0" + source_id + "\0cubestor")[:24]`，
  确定性、可重试复用同一目标行；`ops.py` 的 `--target-id-mode same` 可校验/验收保留源 ID 的手工场景。
- **display_name / alias**：
  - 模板 alias 需满足 `^[a-z0-9][a-z0-9-]{0,63}$`，不能以 `tpl-`/`snap-` 开头；写入目标 definition
    `display_name`/`alias_key`，目标集群已占用时报 Conflict（`validateTemplateAlias` / `alias_key` 唯一检查）。
  - 快照 display_name 不能以 `tpl-`/`snap-` 开头、长度 ≤256；直接写目标 `t_cube_snapshot.display_name`。
  - 导出时非法名称会报错并使该 case failed（不静默改名）。
- **幂等/重试**：
  - `export --resume` 跳过已完成 ready 且文件 sha 一致的 case；导出先 `.staging-*` 再 rename，失败清理。
  - `tpl/snapshot convert` 对相同 source 生成同一 target_id；READY 且请求一致时直接复用（返回已有 ID），
    不重复建卷/行；请求不一致报 `ErrConvertRequestMismatch`；进行中返回 Conflict/重试租约（offline 租约默认 2h+30s）。
  - Cubelet 对同一 target 包加锁；已完整发布的包复用；失败清理本次导入对象（源包不被删除）。
  - `prepare-artifact --execute` 对已有 READY 且一致的 artifact 行幂等跳过、不轮换 download_token；
    fingerprint 冲突自动重生成 `offline:<id>:<sha[:16]>`；`generated_request_json` 清旧注解并写 `img-<id>`。
  - `ops.py verify` 只读，不修改任何状态。
- **缓存**：Master 导入完成后自动 `invalidateTemplateCaches` + `registerConvertedLocality`，**无需重启
  CubeMaster**；Cubelet 发布后 `cacheSnapshotCatalog`。
- **清理**：导出/导入失败时工具自动清理本次 staging/转换残留；生产回滚不自动删除已导入目标对象，需按目标
  集群常规删除接口/流程处理（源 bundle、旧集群数据保持只读不动）。

---

## 6. 支持边界与前提条件

### 6.1 明确不支持

- **pause snapshot / 暂停中的沙箱不迁移**：`inventory` 会列出并标记 unsupported；`export --only <pause_id>`、
  Master/Cubelet 均拒绝 `pause_snapshot`。请先在旧环境 resume，再拍普通快照/commit 后迁移。
- **运行中（非 READY）沙箱不迁移**：项目只迁移模板/已落盘的全量快照；`inventory` 对非 READY 行标记
  unsupported 并列清单。
- **跨沙箱 rollback 不支持**：迁移后的快照仅支持“新建沙箱恢复”；不要承诺把旧快照回滚到已有沙箱。
  迁移后新拍快照的正常生命周期行为不受影响。
- **0.7.2 无 fs-only 模式**：`source.json.mode` 必须为 `full`；`rootfs_capture` 默认必须为空。
- 不改旧 v0.7.2 commit 代码、不做运行时增量同步/双写；迁移是离线一次性拷贝。

### 6.2 单机 / 多节点 / 跨节点前提

- **单机**：T7b/T10 已真实通过（导出→fsck→导入→创建/恢复→verify；0.9.1 新构建含 T9 硬化；
  T10 中使用 `--accept-lossy-repair` 的 8/8 导入与 `verify --check-download` 8/8 PASS）。
- **多节点 / 跨节点**（生产前必须在真实集群验证）：
  - **每个目标节点**都需：cubestor 健康；`offline_source_root` 下可读 bundle（共享存储或逐节点分发）；
    所需 4 项旧组件版本已复制到 `/data/cubelet/root/component_versions`；`ops.py preflight --node N` PASS。
    `preflight` 在本机执行，只检查本机路径；远端节点需登录各节点或挂载共享根后分别执行。
  - 选节点：`--source-node` 指定执行/导入节点时必须健康、匹配 `instance_type`、可读 offline root；
    未指定时 Master 从健康同类型节点中选择，因此多节点下**每个候选节点都必须具备源包与组件版本**，
    或始终显式 `--source-node`。
  - **host facts / 组件版本兼容**：导入时 `origin_host_facts_json` / `origin_machine_type` 刷新为目标执行
    节点当前值；replica 4 组件版本列写源版本。目标集群组件版本/warehouse/兼容矩阵需包含这些旧版本，
    否则恢复/调度可能失败（`t_cube_node_component_version` 与 `EvaluateSnapshotRestoreCompat` 需确认；
    guest 版本维度当前非 required，host facts 维度 required）。
  - **共享 artifact 可达**：`ops.py prepare-artifact` 写入 `t_cube_rootfs_artifact`（READY、`blobstore:` locator、
    新 download_token）与 `cubestor:shared` placement；每个目标节点须能下载对应 blob（同一 S3/MinIO 或共享
    文件根），`ops.py verify --check-download` 可做 HTTP HEAD 校验。旧 artifact 下载 token/URL 不继承。
  - **源包只读**：Cubelet 只读 offline root；不要在导入期间移动/删除源 bundle；源包与目标包目录不能重叠。

---

## 7. 故障排查

| 现象 | 排查/处理 |
|---|---|
| `export` 报 `missing export manifest object: exports/<uuid>.json` | 检查 `--objects-dir`/S3 桶/前缀、export uuid 是否存在；确认旧集群 `rcow_export_snapshot` 已 DONE；可看 `export.log` |
| 模板每次导出都触发 `rcow_export_snapshot` | 正常偏好复用已有 export；确认 s3lvol socket 可用；`list_exports` 现已解析 JSON 字符串/数组，若仍重复检查 RPC 返回结构 |
| `e2fsck` 报 repaired 且 case `quarantined` | 查看 `fsck.json.lossy_reasons` 与 `fsck-logs/`；`lost+found` 等表示可能数据丢失。优先重建源对象；确需接受时 `--accept-lossy-repair` 并做冷启动校验 |
| `validate` 报 `sha256 mismatch` | bundle 文件被改动或传输损坏；重新导出/重新拷贝；确认没有修改源 bundle |
| `validate --strict` 失败 | 检查所有 case 是否 ready（quarantined/failed 会失败）、是否有 accepted lossy warning；`--fast` 只跳过 >16MiB 文件 sha，不能与 `--strict` 同用 |
| `preflight` `component_versions` FAIL | 按输出清单从旧安装包复制组件版本目录到目标节点 `/data/cubelet/root/component_versions/<comp>/<ver>` |
| `preflight` `offline_source_root` WARN 缺包 | 把 bundle 的 `cases/` 目录放到 `offline_source_root/<bundle_name>/cases/` 或 `offline_source_root/cases/`，确保路径安全/非 symlink |
| 全新 v0.9.1 上 `preflight`/`prepare-artifact` 报缺 `/data/cubelet/storage/cubestor/packages` | 先 `sudo mkdir -p /data/cubelet/storage/cubestor/packages`（并确保 Cublet 可写/权限正确），再重跑 preflight（T10 实测首次需手工创建该目录） |
| `cubemastercli convert` 报 `fsck.rootfs must be clean or repaired` | case 是 quarantined/failed；重新导出或显式接受 lossy（仍受 lossy 规则约束） |
| 报 `lossy ... accepted_lossy` | 导出 bundle 未接受 lossy；重建源对象或重新导出加 `--accept-lossy-repair` |
| `artifact ... not pre-provisioned` / `not ready` / `downloadable` | 先 `ops.py prepare-artifact --execute`；确认 DB 行 READY/未软删、`artifact_url`、`download_token`、`master_node_ip` 正常 |
| `rootfs artifact ... sha256/size does not match` | `source.json.artifact` 与目标 `t_cube_rootfs_artifact` 行不一致；确认 prepare 用的是同一 bundle、sha/size 一致；Master 已强制要求 artifact 块 |
| `offline source.json sha256 mismatch` | CLI 读取的 `--source-manifest` 与 Cubelet 节点看到的 `source.json` 不一致（路径/拷贝错误）；确认同一 bundle 且文件未被修改 |
| `source package ... contains an unsafe path segment` / symlink 拒绝 | `--source-package` 必须是相对 offline root 的安全路径且最后一段等于 source_id；offline root 各级及 metadata 树禁止 symlink |
| 恢复后沙箱能读文件但冷启动/清缓存后丢失 | B1 repaired/lossy 风险：确认是否用了 repaired 且 lossy 的 rootfs，依赖了 memory 快照；按 §4.3 quarantine/重建/冷启动验证 |
| `verify` 报 DB/包/卷失败 | 看 `verify --json` 中每个 `reasons`；常见为目标包缺失、catalog backend 非 cubestor、卷 `check` issues>0、artifact 行/token/placement 异常 |
| 导入后新对象不可见/需重启 Master | 正常不需要重启；检查 `convert` 返回与日志、Master locality 刷新；确认使用的是包含 offline 改动的构建 |
| 性能慢（validate/preflight/verify 每次 ~全量 sha） | 11G bundle 全量 sha 约数分钟属预期；排查时可用 `validate --fast`（跳过 >16MiB 文件）；ops 的 preflight/prepare/verify 仍做完整 sha 校验 |

---

## 8. 安全注意事项

- **凭据**：MySQL 密码仅通过 `MYSQL_PWD` 传给 mysql 子进程（不进 argv/日志/报告）；S3 密钥、旧 artifact
  download_token/pre签名 URL 不写入 bundle（`source.json`/`export.log`/`artifact-manifest.json` 会脱敏/清理）。
  `inventory` 默认脱敏旧 token/URL；`--no-redact` 产物属敏感文件，`chmod 600` 并及时删除。
  `ops.py` 报告不输出 download_token；`verify --check-download` 从目标 DB 取 token 只用于 HEAD。
- **路径/符号链接**：输出/输入目录拒绝 `/`、与源目录重叠、symlink；case 目录先 staging 再 rename；
  metadata 提取/复制拒绝 symlink/FIFO/socket/device/超大文件；Cubelet 对 offline package 逐级 `lstat` 拒绝
  symlink/逃逸/绝对路径/`..`，源包只读；validate 全树拒绝 symlink/非常规/未列出文件。
- **只有显式操作才写目标**：`inventory`/`validate`/`preflight`/`verify` 只读；`prepare-artifact` 默认 dry-run，
  `--execute` 才上传/写 DB；`export` 只写指定输出目录；`convert` 通过正式 Master/Cubelet 接口写目标。
- **接受风险需显式**：lossy repaired 必须 `--accept-lossy-repair` 才能进入 ready；无该标志默认 quarantine。

---

## 9. 测试

```bash
# Python 单元/样本测试（在仓库根；真实样例会读取 /home/wgcn007/migration-e2e/exports，不存在则 skip）
python3 -m unittest discover -s tools/cubemigrate/tests -p 'test_*.py' -v
python3 -m unittest discover -s tools/cubemigrate/ops/tests -p 'test_*.py' -v

# Go 测试（示例）
cd CubeMaster && go test -gcflags=all=-l ./pkg/templatecenter/ -run TestConvert -count=1
cd CubeMaster && go test ./pkg/service/httpservice/cube/ ./cmd/cubemastercli/commands/cubebox/ -count=1
cd Cubelet && CGO_ENABLED=0 go test ./storage/ ./services/snapshot/ -count=1
```

交付与测试报告见 vault：
`/home/wgcn007/workspace/notes/work/work/workbuddy/Cubestor 优化审计/migration-s3-to-cubestor/`。
