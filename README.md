# PostgreSQL 16 备份恢复演练（db restore drill）

一套可以直接跑起来的时间点恢复演练：源库 + 隔离恢复实例 + 本地对象存储模拟（可用 MinIO/S3 替换），带 WAL 连续归档、AES-256-GCM 加密备份、按 --target-time 的 PITR、生产标识护栏、逐表行数与整行哈希校验，最后输出 Markdown 演练报告。

所有数据均为脚本生成的虚构会员门户数据（11.2 万行），不含任何真实客户、企业或个人信息。

## 目录

```text
deploy/Dockerfile.pg16       PostgreSQL 16 + pgvector 镜像
docker-compose.yml           源库、隔离恢复实例、对象存储模拟三个服务
docs/backup-strategy.md      备份策略（保留 30 天 / 每月 1 日保留 12 个月、加密、RPO/RTO）
scripts/drill_db_restore.py  演练主脚本：守卫 → 下载 → 解密 → 恢复 → 重放 → 校验 → 报告
scripts/make_backup.py       每日基础备份（pg_basebackup + 加密 + manifest）
scripts/archive_wal.py       WAL 归档代理（加密上传，幂等）
scripts/capture_snapshot.py 采集源库快照（行数、扩展、Alembic、每表 50 行哈希）
scripts/seed_source.py       生成虚构数据（initial / post-backup / post-target 三阶段）
alembic/                     迁移脚本（6 张关键表 + audit_log + pgvector 列）
tests/                       pytest：守卫、加密、对象存储、校验、报告渲染
reports/                     scripts/drill-example-report.md 是真实演练报告样例
```

## 环境要求

* Docker（Compose v2）与 4 GB 以上空闲内存；
* Python 3.11+，依赖见 requirements.txt（psycopg[binary]、cryptography、alembic、pytest）；
* 不需要外网：镜像基于本地 postgres:16 构建，pgvector 通过容器内 apt 安装。

## 从零复现

```bash
cp .env.example .env                 # 全部是本地演练用的假口令
docker compose up -d --build         # 三个容器，源库 15440，恢复实例 15441
python -m pip install -r requirements.txt
export DRILL_SOURCE_DSN=postgresql://drill:<pw>@127.0.0.1:15440/drill
export DRILL_RESTORE_DSN=postgresql://drill:<pw>@127.0.0.1:15441/drill
export DRILL_BACKUP_PASSPHRASE=<passphrase>

python -m alembic upgrade head                        # 建表 + pgvector
python scripts/seed_source.py --phase initial         # 110000 行虚构数据

python scripts/make_backup.py --label nightly         # 02:00 基础备份（加密上传）
python scripts/seed_source.py --phase post-backup     # 备份后的业务写入
docker exec drill-db-source psql -U drill -d drill -c "select pg_switch_wal()"
python scripts/archive_wal.py --once                  # 归档已完成的 WAL 段

python scripts/capture_snapshot.py --target-time 2026-12-08T04:54:52Z
python scripts/seed_source.py --phase post-target     # 目标时间点之后的写入（应被排除）
docker exec drill-db-source psql -U drill -d drill -c "select pg_switch_wal()"
python scripts/archive_wal.py --once

python scripts/drill_db_restore.py --target-time 2026-12-08T04:54:52Z \
    --store drill/objectstore --work-dir drill/work \
    --snapshot drill/source-snapshot.json \
    --report reports/drill-report.md --summary reports/drill-summary.json
```

退出码：0 通过、2 参数错误、3 检测到生产标识而拒绝、4 恢复流程失败、5 超过 RTO 预算。

## 验收判据与命令

| # | 判据 | 命令 | 期望 |
| --- | --- | --- | --- |
| 1 | 恢复到指定时间点成功，关键表行数差异 0，抽样 50 行哈希一致 | python scripts/drill_db_restore.py --target-time <T> ...（见上） | 退出码 0；报告第 3 节全部"通过"，3.1 每表差异 0，3.2 合计 300 行全部一致 |
| 2 | 报告给出 RTO/RPO 实测，全流程不超过 60 分钟 | 同上，报告第 1 节 | RTO 实测值 + RPO 0 行丢失 + 预算 60 分钟；超预算时退出码 5 |
| 3 | 检测到生产连接标识拒绝执行且退出码非 0，有测试覆盖 | python scripts/drill_db_restore.py --restore-dsn postgresql://drill:<pw>@prod-member-portal.internal:5432/drill ... | 退出码 3，stderr 输出 refused: production target detected: ...；pytest tests/test_guard.py 覆盖 |
| 4 | 备份加密存储，报告记录解密与校验步骤 | python scripts/make_backup.py；报告第 4 节 | manifest 记录 AES-256-GCM 与密文 sha256；报告第 4 节列出 5 个解密/校验步骤与实测值 |
| 5 | 用不少于 100000 行虚构数据完成一次演练并附完整日志 | python scripts/seed_source.py --phase initial | 110000 行；drill/work/drill-run.log 与 drill-events.jsonl 为完整日志 |

## 演练产出

| 文件 | 内容 |
| --- | --- |
| reports/drill-report.md | Markdown 报告：结论、RTO/RPO、阶段耗时、校验明细、加密步骤、环境与备份链、失败原因 |
| reports/drill-summary.json | 同一份数据的机器可读摘要（供 CI 断言） |
| drill/work/drill-run.log | 人可读日志：守卫结果、选中的备份、每条 docker 命令与输出、逐项校验 |
| drill/work/drill-events.jsonl | 结构化事件：stage / check / report，便于接入监控 |

## 设计要点

* 演练全程不连生产：比对基线来自 capture_snapshot.py 生成的快照，恢复端只读隔离实例；
* 加密对象自证完整性：头部带 chunks、plain_size、plain_sha256，下载端另有 manifest 的密文 sha256 一层校验；
* 归档命令幂等：archive_command 用 cp 覆盖而非 test ! -f 保护，避免目标已存在时归档队列永久卡死；
* 守卫分静态与动态两层，动态层要求"集群名 + system identifier"同时相同才判定为生产，恢复副本不会被误杀；
* 报告不写本机绝对路径、口令与内网 IP，连接串只保留用户名与掩码。

## 测试

```bash
python -m pytest -q          # 40 passed, 1 deselected（integration 标记默认跳过）
DRILL_INTEGRATION=1 python -m pytest -q -m integration   # 需要 compose 已启动
```

## 已知限制

* 数据集为 11.2 万行、17 MB 明文，实测 RTO 6.8 秒，仅用于验证流程正确性与口径一致性，生产基线需按真实数据量重测；
* 本地目录桶模拟对象存储的 key 布局与校验语义，不含跨区复制与生命周期规则；
* WAL 归档代理为单进程轮询，生产应交给 wal-g/pgBackRest 或调度系统；
* 不覆盖时间线切换（原库 promote 后继续写入）场景；
* 演练环境为单机 Docker，网络耗时按回环计算。

备份策略、保留规则与安全护栏的完整说明见 docs/backup-strategy.md。
