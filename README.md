# Veydeck Simulation Rules

`veydeck-sim-rules` 是 Veydeck 协议仿真规则库，负责维护可导入协议仿真套件的规则资产，并生成独立发布的 `.vprp` 规则包。

Veydeck（可扩展的分布式 Linux 主机运维平台）通过套件按需扩展平台能力，本仓库提供协议仿真套件所需的规则资产。

规则库只负责规则资产、YAML 审计、Protobuf 载荷生成、签名和发布产物。协议仿真套件 API 与引擎负责规则导入、协议响应、实例生命周期和审计事件；主控与 Agent 提供套件安装、入口代理、工作负载及抓包能力。

## 当前库存

当前规则包包含 51 条规则，覆盖 HTTP、Redis、SMTP、POP3、IMAP、SSH、FTP、RDP、Telnet、MySQL、PostgreSQL、SMB、LDAP、DNS、MongoDB、Memcached、SNMP、MQTT 和 VNC：

| 分类 | 数量 | 说明 |
| --- | --- | --- |
| `cve_sim` | 27 | 真实 CVE 仿真规则。 |
| `vuln_sim` | 4 | Redis 泛漏洞仿真规则。 |
| `honeypot` | 19 | HTTP、缓存、邮件、远程访问、数据库、企业、网络与消息协议诱捕规则。 |
| `test_env` | 1 | HTTP 测试环境规则。 |

## 目录结构

```text
rules/
├── http/
│   ├── cve/
│   ├── honeypot/
│   └── test-env/
├── database/
│   ├── redis/
│   ├── mysql/
│   ├── postgresql/
│   ├── mongodb/
│   └── memcached/
├── enterprise/
│   ├── ldap/
│   └── smb/
├── remote-access/
│   ├── telnet/
│   └── vnc/
├── network/
│   ├── dns/
│   └── snmp/
├── messaging/
│   └── mqtt/
└── mail/
    ├── smtp/
    ├── pop3/
    └── imap/
```

规则目录必须和 `category` 对齐。规则 ID 使用 6 位数字，`[1, 999_999]` 由官方规则库使用，`1_000_000+` 预留给用户自定义规则。

## 规则字段

每条规则使用 YAML 描述，必填字段包括：

- `id`
- `defaultPort`
- `name`
- `nameEn`
- `category`
- `vendor`
- `product`
- `severity`
- `references`
- `tags`
- `ruleVersion`
- `descriptionZh`
- `descriptionEn`
- `protocol`
- `configYaml`

`severity` 只允许 `critical`、`high`、`medium`、`low`、`info`。`references` 至少包含一个 HTTPS 来源链接。

## 服务身份与响应约定

- SMTP、POP3、IMAP、FTP 的 `banner` 只填写正文，不带 `220`、`+OK`、`* OK` 或 CRLF；SSH 填完整 `SSH-2.0-...` 版本行。Telnet 换行由引擎生成。
- Redis 显式配置 `server_version`，欢迎语、认证、INFO、PING、GET、KEYS 和 SET 使用引擎原生 RESP 响应。规则不再覆盖这些命令，也不把 `ERR ...` 文本写进自定义 bulk string 冒充错误响应。
- SMB 通过 `server_name`、`domain` 返回 SMB2/NTLM 身份，不配置共享列表。
- LDAP 通过 `base_dn`、`vendor_name`、`vendor_version` 提供匿名 RootDSE 探测，不配置具名凭据或目录条目。
- DNS 显式配置 `server_version`、`server_name`，分别用于 TCP/UDP 的 `version.bind`、`id.server` CHAOS TXT 查询。
- RDP 配置为 `{}`，规则描述连接协商能力，不宣称弱口令认证或完整远程桌面功能。
- HTTP 的 `exploit_paths[].path` 只填写 URL 路径，不包含查询串或 fragment。同一路径/方法不配置重复或被通配方法覆盖的响应，不声明未实现的 101 协议升级。

当前规则直接对齐协议仿真套件 common crate 的行为契约，不保留旧字段的转换分支。规则 ID 与分类保持不变。

## 构建与审计

```bash
cargo fmt
cargo test
cargo build --release
```

规则审计会检查：

1. YAML 字段完整性。
2. 规则 ID 分区。
3. 协议目录和分类一致性。
4. 协议配置 schema。
5. 规则总数和核心分类数量。
6. 服务身份字段、欢迎语格式、HTTP 响应可达性及 Redis 原生命令覆盖。

服务身份和响应约束同时在打包前执行；`cargo test` 也会调用实际打包审计函数验证全部 51 条规则，无需签名私钥，也不会生成规则包。

## 规则包

协议仿真套件 API 通过导入以下格式的规则包消费规则库：

```text
veydeck-sim-rules-<version>.vprp
```

`.vprp` 文件内部仍是 gzip 压缩的 tar 归档。规则包的 v1 契约包含 `schema_version: 1`、具名端点清单、Protobuf 载荷、Ed25519/minisign 签名和版本声明。manifest 通过 `suite_id = "veydeck.protocol-simulation"` 和 `package_type = "protocol-simulation-rules"` 声明归属，并纳入签名载荷。导入端必须实际验签并检查归属，不能只检查后缀或签名文件存在。

## 契约

规则库和主控必须保持 Protobuf 字段、规则包格式、版本声明和 ID 分区一致。契约文档位于：

```text
docs/design/Veydeck主控与规则库兼容性契约.md
```
