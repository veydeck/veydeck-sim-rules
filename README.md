# Veydeck Simulation Rules

`veydeck-sim-rules` 是 Veydeck 协议仿真规则库，负责维护可导入协议仿真套件的规则资产，并生成独立发布的 `.vprp` 规则包。

规则库只负责规则资产、YAML 审计、Protobuf 载荷生成、签名和发布产物。协议仿真套件 API 与引擎负责规则导入、协议响应、实例生命周期和审计事件；主控与 Agent 提供套件安装、入口代理、工作负载及抓包能力。

## 当前库存

当前规则包包含 51 条规则，覆盖 HTTP、Redis、SMTP、POP3、IMAP、SSH、FTP、RDP、Telnet、MySQL、PostgreSQL、SMB、LDAP、DNS、MongoDB、Memcached、SNMP、MQTT 和 VNC：

| 分类 | 数量 | 说明 |
| --- | --- | --- |
| `cve_sim` | 27 | CVE 专项仿真规则。 |
| `vuln_sim` | 4 | Redis 泛漏洞仿真规则。 |
| `honeypot` | 19 | HTTP、缓存、邮件、远程访问、数据库、企业、网络与消息协议基础蜜罐服务规则。 |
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
- `descriptionZh`
- `descriptionEn`
- `protocol`
- `configYaml`

每种协议提供一条 `<协议> 蜜罐服务` 基础规则。

`severity` 只允许 `critical`、`high`、`medium`、`low`、`info`。`references` 至少包含一个 HTTPS 来源链接。

## 服务身份与响应约定

- SMTP、POP3、IMAP、FTP 的 `banner` 只填写正文，不带 `220`、`+OK`、`* OK` 或 CRLF；SSH 填完整 `SSH-2.0-...` 版本行。Telnet 换行由引擎生成。
- Redis 使用 `server_version` 配置服务身份；认证及保留命令由引擎处理，自定义响应须符合 RESP 类型约束。
- PostgreSQL 基础规则使用 `scram-sha-256`，MySQL 使用 `caching_sha2_password`；两者的 `authentication_method` 显式声明认证方式，并在主端口支持 TLS 升级。数据库用户名不能重复。
- MongoDB 基础规则配置 `auth_database`、`require_auth` 和 `credentials`，提供 SCRAM-SHA-256 与只读合成查询；握手及构建信息仍允许匿名探测。
- SMB 通过 `server_name`、`domain` 返回 SMB2/NTLM 身份，通过 `credentials` 配置不带域前缀的合成用户名；基础规则必须至少配置一个账户，用户名不能存在大小写歧义。认证后提供签名会话及固定的 `Public` 只读共享（`README.txt`），拒绝写入、创建和删除；不配置宿主机路径或共享列表。
- LDAP 通过 `base_dn`、`vendor_name`、`vendor_version` 提供匿名 RootDSE 探测；通过 `credentials` 配置具名 Simple Bind，认证后允许查询基准 DN 的合成条目，不配置任意目录条目。
- DNS 显式配置 `server_version`、`server_name`，分别用于 TCP/UDP 的 `version.bind`、`id.server` CHAOS TXT 查询。
- VNC 可配置 `vnc_auth` 与 1 至 8 字节 ASCII `password`，认证后返回静态虚拟画面；审计保存挑战响应。
- RDP 配置为 `{}`，规则描述连接协商能力，不宣称弱口令认证或完整远程桌面功能。
- HTTP 基础规则使用通用管理登录页，配置 `credentials` 后支持 Basic、真实表单登录和有限会话；基础规则不需要漏洞拦截路径，HTTP CVE 规则仍须声明 `exploit_paths`。
- HTTP 的 `exploit_paths[].path` 只填写 URL 路径，不包含查询串或 fragment。同一路径/方法不配置重复或被通配方法覆盖的响应，不声明未实现的 101 协议升级。

规则行为遵循协议仿真套件 common crate 契约。HTTP、邮件、FTP、LDAP、MQTT、Redis、MongoDB 的规则包端点清单同时声明可选 `tls` 端点；实例证书由套件部署端生成，不写入规则资产。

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

打包前执行全量规则审计。`cargo test` 使用同一审计入口，不需要签名私钥。

## 规则包

协议仿真套件 API 通过导入以下格式的规则包消费规则库：

```text
veydeck-sim-rules-<version>.vprp
```

`.vprp` 文件内部仍是 gzip 压缩的 tar 归档。规则包的 v1 契约包含 `schema_version: 1`、具名端点清单、Protobuf 载荷、Ed25519/minisign 签名和版本声明。manifest 通过 `suite_id = "veydeck.protocol-simulation"` 和 `package_type = "protocol-simulation-rules"` 声明归属，并纳入签名载荷。导入端校验签名、包归属及载荷格式。

## 契约

规则包由协议仿真套件 API 验签和导入。跨仓库规范集中维护于 `veydeck-docs`：

- [规则包设计规范](https://github.com/veydeck/veydeck-docs/blob/main/simulation/Veydeck协议仿真规则包设计规范.md)
- [套件与规则库兼容性契约](https://github.com/veydeck/veydeck-docs/blob/main/simulation/Veydeck协议仿真套件与规则库兼容性契约.md)
