# 会员门户数据库备份与恢复策略

本文描述一套面向 PostgreSQL 16 的备份、归档、加密与恢复演练策略。所有内容基于一套虚构的会员门户库（会员企业、联系人、活动、报名、商机、知识库文章六张关键表，外加一张审计日志表），不含任何真实客户、企业或个人信息。

## 1. 目标

| 项 | 目标 | 说明 |
| --- | --- | --- |
| RPO | 不超过 5 分钟（演练实测上限 60 秒） | 依靠 WAL 连续归档，archive_timeout=60 秒保证空闲期也会切段归档 |
| RTO | 不超过 60 分钟（演练实测 7.5 秒 @ 11.24 万行 / 密文 128.5 MiB） | 从下载开始到校验通过，可写状态更快 |
| 可恢复点 | 任意秒级时间点（PITR） | 由 recovery_target_time 指定 |
| 验证强度 | 行数差异 0 + 抽样整行哈希一致 | 6 张关键表逐表比对，每表 50 行整行 md5 |

## 2. 备份层级

### 2.1 每日基础备份（02:00）

* 命令：在源库容器内执行 pg_basebackup -D /backup/<id> -Ft -z -X stream -c fast --no-sync，产出 base.tar.gz 与 pg_wal.tar.gz；
* 主机侧随即用 AES-256-GCM 加密成 base.tar.gz.enc 与 pg_wal.tar.gz.enc，写入对象存储 basebackups/<id>/；
* 同时写 manifest.json：备份号、创建时间、加密参数、密文 sha256、明文大小与 sha256、源库 system identifier、WAL 位点、各表行数；
* manifest 是恢复端唯一的可信索引：下载后先校验密文 sha256，再解密，再校验明文 sha256。

### 2.2 WAL 连续归档

* 源库 archive_mode=on，archive_command 把完成的 WAL 段复制到归档目录（生产环境替换为 wal-g/pgBackRest 的 archive-push）；
* 归档代理 scripts/archive_wal.py 负责把新段加密上传到 wal/<段名>.enc，上传后本地密文删除，保留明文段供下一次重试；
* archive_timeout=60 秒：即便没有写入，60 秒也会强制切段，保证 RPO 上限可计算；
* 归档是幂等的：同一个段重复上传只会覆盖同名对象，不会因为目标已存在而卡死归档队列。

### 2.3 保留策略

| 备份类型 | 保留期 | 清理方式 |
| --- | --- | --- |
| 每日基础备份 | 30 天 | 按 manifest.created_at 删除超期 basebackups/<id>/ |
| 每月 1 日的基础备份 | 12 个月 | 备份号以日期开头，按 YYYYMM01 前缀识别并跳过清理 |
| WAL 段 | 覆盖到最老保留备份起点之后即可删除 | 以最老保留备份的 start LSN 为下界，删除更早的 wal/ 对象 |
| 演练产物 | 90 天 | drill/work、reports 归档到证据库 |

清理必须先删 WAL 再删基础备份，顺序反过来会产生无法恢复的备份窗口。

## 3. 加密与密钥

* 算法：AES-256-GCM，每 1 MiB 一个块，AAD 绑定块序号，任何字节被改写都会在解密时失败；
* 密钥派生：scrypt(n=32768, r=8, p=1) + 每文件 16 字节随机 salt，头部记录参数与 nonce 前缀；
* 头部自带 chunks、plain_size、plain_sha256，因此单个对象即可自证完整性，不必依赖外部清单；
* 口令只从环境变量 DRILL_BACKUP_PASSPHRASE 读取，仓库里不存在任何口令文件；生产环境应改为 KMS/HSM 托管并从密钥服务注入；
* 口令轮换：新口令只对新备份生效，旧备份用旧口令解密，manifest 中记录 key_source 便于区分。

## 4. 对象存储布局

```text
basebackups/<backup id>/base.tar.gz.enc     基础备份密文
basebackups/<backup id>/pg_wal.tar.gz.enc   备份期间自带的 WAL 密文
basebackups/<backup id>/manifest.json       清单
wal/<24 位段名>.enc                          归档 WAL 密文
```

该布局与 S3 的 key 一一对应，演练环境用本地目录模拟桶（LocalDirStore），换到 S3/MinIO 只需替换这一层。

## 5. 恢复（PITR）流程

1. 选择目标时间点 T，从 manifest 中挑出 created_at <= T 的最近一份基础备份；
2. 下载密文并按 manifest sha256 校验，任一不符立即中止；
3. 解密基础备份与所需 WAL 段，校验明文 sha256、块数与字节数；
4. 清空隔离实例数据目录，解包基础备份，写 recovery 参数：restore_command、recovery_target_time=T、recovery_target_action=promote、recovery_target_inclusive=on，touch recovery.signal；
5. 启动临时实例，重放 WAL 到 T，自动提升为可写；
6. 校验：恢复完成（pg_is_in_recovery()=false）、备份血缘（system identifier 与 manifest 一致）、扩展版本（pgvector 可用）、Alembic 版本一致、关键表行数差异 0、抽样整行哈希一致、目标点之后写入的数据不存在；
7. 输出 Markdown 报告与 JSON 摘要，全程日志留在 drill/work/drill-run.log。

## 6. 安全护栏

演练脚本必须能拒绝"把生产库当演练库"的错误配置，规则分两层：

| 层 | 检查 | 触发后果 |
| --- | --- | --- |
| 静态（未连接任何库） | DRILL_PROTECTED_HOSTS 白名单命中；host/db/user 含 prod、prd、production 片段；DRILL_TARGET_IS_PRODUCTION 为真；DRILL_PRODUCTION_MARKER 出现在集群名里；集群名在 DRILL_PROTECTED_CLUSTER_NAMES 里 | 退出码 3，不触碰任何实例 |
| 动态（连接后立刻检查） | 目标端点与源端点完全相同；目标集群名与源集群名相同且 system identifier 相同 | 退出码 3，未清空数据目录 |

注意：恢复副本天然带有源库的 system identifier，因此身份规则必须同时比较集群名，否则每次演练之后第二次演练都会被自己拦住。演练实例固定以 -c cluster_name=drill-restore-temp 启动，正是为了让这条规则可判定。

密钥纪律：演练不读取生产口令，不写任何凭据到仓库或报告；报告里的连接串只保留用户名、掩码口令与回环占位符。

## 7. 演练节奏与验收

* 每季度至少一次全流程演练，覆盖一次"恢复到指定时间点"；
* 验收标准：报告结论为通过、RTO <= 60 分钟、6 张关键表行数差异 0、抽样 300 行（每表 50 行）哈希一致、目标点之后的数据为 0 行；
* 演练失败必须记录失败原因（报告第 6 节）并创建修复单，不允许"重跑一次就好了"；
* 数据规模变化超过 50% 时重跑基准，更新 RTO 基线。

## 8. 已知限制

* 演练数据集为 11.24 万行、密文 128.5 MiB（9 个对象），RTO 7.5 秒远低于 60 分钟预算，不代表生产（TB 级、跨可用区下载）的绝对值；生产基线应按同一口径实测后替换；
* 本地目录桶只模拟了对象存储的 key 布局与校验语义，未覆盖跨区复制、生命周期规则与最终一致性；
* 演练在单机 Docker 上完成，网络传输按本机回环计算，真实环境需加上跨区带宽评估；
* 归档代理是单进程轮询（--watch 模式），生产应交给 wal-g/pgBackRest 或调度系统托管并做告警；
* 恢复实例的 LSN 与源库在同一 timeline 上，未覆盖时间线切换（promote 后源库继续写入）的复杂场景。
