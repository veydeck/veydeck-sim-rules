# Changelog

## [Unreleased]

## [0.1.0-alpha.3] - 2026-12-02

### Changed

- 统一 19 种协议的基础规则名称为 `<协议> 蜜罐服务`，替换原有重复诱捕规则。
- 完善 HTTP、SSH、数据库、SMB、LDAP、MQTT 和 VNC 基础规则的认证配置。
- 为支持加密连接的协议声明可选 TLS 端点。
- 删除单条规则的 `ruleVersion` 字段，统一使用规则包版本号。

## [0.1.0-alpha.2] - 2026-11-02

### Changed

- 对齐协议仿真套件的服务身份配置：修正 SMTP/FTP 欢迎语和 Telnet 换行，补齐 Redis、LDAP 与 DNS 的显式身份字段。
- Redis 规则使用原生认证、版本查询和命令响应，移除影响 RESP 类型与认证状态的自定义覆盖。
- 清理 SMB 共享列表和 LDAP 凭据/目录条目；将 RDP 弱口令规则更正为连接协商诱捕，保留原规则 ID。
- 修正 HTTP 规则中无法匹配的查询串路径，清理重复 CLI 响应和未实现的协议升级。
- 打包前审计服务身份、欢迎语、HTTP 响应匹配与 Redis 覆盖约束，并增加回归检查。

## [0.1.0-alpha.1] - 2026-10-14

### Added

- 创建 Veydeck 协议仿真规则库全新仓库。
- 提供 HTTP、Redis、SMTP、POP3、IMAP、SSH、FTP、RDP、Telnet、数据库、企业及网络协议规则。
- 提供 CVE 仿真、泛漏洞仿真、诱捕规则和测试环境规则分类。
- 提供 YAML 规则审计、Protobuf 载荷生成、Ed25519/minisign 签名和 `.vprp` 规则包交付能力。
- 提供具名端点、版本声明和规则 ID 分区约束。
