# Minecraft 生态高保真蜜罐研究报告（Agent A）

- 版本：v1.0（2026-12-13）
- 范围：Java Edition 服务端/代理、Bedrock/RakNet、RCON、Query、管理协议、面板/控制面、Mod/插件 Web 后端、托管计费层
- 方法：36 次 WebSearch（英文/中文），检索官方文档、GitHub、Docker Hub、社区教程；**未连接任何服务器，未执行 ssh，未部署/安装任何软件**
- 限制：本会话 WebFetch 被网络策略阻断（所有域均提示无法验证安全性）；WebSearch 在完成 36 次查询后触发共享预算上限，无法继续补查。因此协议细节以搜索结果摘要 + 公开规范交叉核对为主；个别未直接取证的端点已在文中标注“版本相关/需复核”。

---

## 1. 执行摘要与优先级

### 1.1 结论

Minecraft 生态的暴露面不是“一个 25565”，而是**游戏协议 + 远程控制 + 面板 API + 插件 Web + 计费模块**五层叠加。对全端口蜜罐而言，最高价值在于：

1. **25565/tcp 的 Server List Ping 是互联网上最廉价的指纹入口**：攻击者/扫描器只发一个 handshake + status request，就能拿到版本、MOTD、玩家列表、favicon、插件线索。它也是把扫描器引入 login/RCON/面板链路的“钩子”。
2. **25575/tcp RCON 是明文口令 + 命令执行面**：一旦被爆破，攻击者会执行 `op`、`whitelist`、`stop`、`save-all` 等命令；蜜罐可完整捕获口令与命令序列，且不需要真实服务器。
3. **25565/udp Query 与 19132/udp RakNet 是反射/放大与版本指纹面**：实现成本低、扫描器覆盖广，但必须做速率限制与反放大。
4. **面板（Pterodactyl/Pelican/Wings、Crafty、AMP、MCSManager、Multicraft、TCAdmin）是凭据收割主战场**：登录页、`/api/client`、`/api/application`、WebSocket console、SFTP 2022 都能捕获账号、API key、JWT、会话 Cookie。
5. **插件 Web（Dynmap 8123、BlueMap 8100、Plan 8804、squaremap 8080）通常无认证或弱认证**，但能提供极强的内容指纹和“真实服务器”氛围，适合做 persona 的一致性拼图。

### 1.2 Top 优先级（建议先做）

| 排名 | 端口/协议 | 仿真对象 | 优先级 | 理由 |
|---|---|---|---|---|
| 1 | `25565/tcp` | Paper/Vanilla status + login | 5 | 扫描量最大；status JSON 可立即建立“真实服务器”信任；login 可捕获用户名/UUID/客户端品牌 |
| 2 | `25575/tcp` | Source RCON | 5 | 明文口令；爆破与命令执行链完整；零成本高交互 |
| 3 | `25565/udp` | GameSpy4 Query | 4 | 与 Java 端口同号；challenge token 流程可区分扫描器与真实客户端 |
| 4 | `19132/udp` | Bedrock RakNet + Geyser | 4 | 移动端/跨平台生态；ping/pong 即可返回 MOTD/版本/玩家数；Geyser 让 Java persona 更真实 |
| 5 | `80/443/tcp` | Pterodactyl / Pelican Panel | 5 | 面板登录页 + `/api/client` + `/api/application`；API key 前缀可区分面板类型 |
| 6 | `8080/8443/2022/tcp` | Pterodactyl Wings | 5 | 节点 API、WebSocket、SFTP；常被错误暴露；daemon token/JWT 高价值 |
| 7 | `8443/tcp` | Crafty Controller | 4 | 自签名 HTTPS + `/api/v2/auth/login`；中小服主常用；默认口令随机但登录页指纹稳定 |
| 8 | `23333/tcp` | MCSManager（中文） | 4 | 中文生态覆盖；默认 `root/123456`；`/api/auth/login` + 24444 daemon |
| 9 | `8123/8100/8804/tcp` | Dynmap / BlueMap / Plan | 4 | 无认证或弱认证的“真实内容”入口；强化 persona 可信度 |
| 10 | `25577/tcp` | BungeeCord/Waterfall | 4 | 代理层；handshake 转发字段可捕获真实后端拓扑意图 |

### 1.3 建议的四个 persona

- **Persona J1「Paper 生存服」**：Paper 1.21.x（协议 767–774），`online-mode=true`，MOTD 中英混合，8 个假玩家，favicon 定制；插件宣称 Dynmap 3.7、Plan 5.6、Geyser 2.4、Floodgate 2.2、ViaVersion 5.x；开放 25565/tcp、25565/udp、25575/tcp、8123/tcp、8804/tcp、19132/udp。这是“主 persona”，用于承接绝大多数 MC 扫描。
- **Persona J2「Pterodactyl 托管节点」**：Pterodactyl Panel 1.11.x（80/443）+ Wings（8080/8443/2022）+ 假节点/分配/egg；登录页与 API 都仿真；用于捕获面板爆破、API key 探测、WebSocket 命令。不要在宿主机跑真实 Panel。
- **Persona J3「Modded Forge/NeoForge 整合服」**：Forge 1.20.1 或 NeoForge 1.21.x，status 返回 `modinfo`（FML modList），login 走 FML 握手；开放 25565/tcp、25575/tcp；用于承接 modded 客户端与 RCE 探测。
- **Persona J4「中文 MCSManager 面板」**：MCSManager 10.x（23333/24444），默认 `root/123456` 的“未改密”诱饵；中文 UI、中文报错、中文服务器名；用于中文攻击面与“弱口令—面板—RCON”链路。

> 资源约束：宿主 2 vCPU / 1.6 GB，不建议同时跑真实 Paper + 真实面板。建议 **L1 协议仿真为主，L2 真实容器只选一个**（Crafty 或一个低内存 Paper），其余用高保真 HTTP/协议仿真。

---

## 2. 协议入门（按“容易做错”的顺序）

### 2.1 Java Edition：framing、VarInt 与状态机

#### 2.1.1 通用 framing

所有 Java 包（1.7+）都是：

```
[VarInt packet_length][VarInt packet_id][payload...]
```

- `packet_length` **不包含自身**，只计算 `packet_id` 的 VarInt 字节 + payload。
- `packet_id` 是 **每个协议状态独立编号**，不是全局编号；Handshake 的 `0x00`、Status 的 `0x00`、Login 的 `0x00` 含义完全不同。
- VarInt：7 bit/字节，**低位组在前**（little-endian groups），最多 5 字节；负数的 `-1` 编码为 `FF FF FF FF 0F`。
- String：`VarInt length` + UTF-8 字节；不要用 `strlen`。长度上限按字段不同（server address 255、username 16、status JSON 32767 等）。
- 压缩开启后：`[VarInt packet_length][VarInt uncompressed_length][zlib(packet_id+payload)]`；`uncompressed_length=0` 表示该包未压缩（小于 threshold）。`packet_length` 是压缩后长度。**threshold 为负数表示禁用压缩**。

#### 2.1.2 Handshake 与 Server List Ping

Handshaking（serverbound，state=handshaking）：

| 字段 | 类型 | 说明 |
|---|---|---|
| Packet ID | VarInt | `0x00` |
| Protocol Version | VarInt | 客户端协议号；扫描器常用 `-1` 或 `0` 探测 |
| Server Address | String | 客户端连接时填的 hostname/IP；Bungee/Velocity 转发时会塞入额外字段 |
| Server Port | Unsigned Short (BE) | 通常是 25565 |
| Next State | VarInt | `1`=status，`2`=login，`3`=transfer（1.20.5+） |

Status 状态：

| 方向 | Packet ID | 名称 | 字段 |
|---|---|---|---|
| C→S | `0x00` | Status Request | 无 |
| S→C | `0x00` | Status Response | JSON String（VarInt 长度） |
| C→S | `0x01` | Ping Request | Long（8 字节，任意时间戳） |
| S→C | `0x01` | Pong Response | Long（原样回显） |

Status Response JSON 典型结构：

```json
{
  "version": {"name": "Paper 1.21.4", "protocol": 769},
  "players": {
    "max": 100,
    "online": 7,
    "sample": [{"name": "Steve", "id": "uuid-with-hyphens"}]
  },
  "description": {"text": "§a生存服 §7| §e1.21.4", "extra": [{"text": "\n§7QQ群 123456"}]},
  "favicon": "data:image/png;base64,iVBORw0KGgo...",
  "enforcesSecureChat": true
}
```

要点/易错点：

- `version.name` 与 `version.protocol` 必须自洽；只改 name 不改 protocol 会被 mcstatus/客户端识别为伪造。
- `favicon` 必须是 **64×64 PNG** 的 `data:image/png;base64,` URI；非法 favicon 会被客户端忽略，但仍是强指纹。
- `description` 可以是字符串，也可以是 chat component 对象；现代客户端接受 `{"text":...}`。
- `players.sample` 的 `id` 是带连字符的 UUID 字符串；`sample` 可省略，客户端显示 `???`。
- `enforcesSecureChat`、`previewsChat` 是常见字段；Forge 还会加 `modinfo`（`type: "FML"`、`modList`），这是识别 modded 服的关键。
- 部分非 vanilla 服务端会加 `preventsChatReports`（No Chat Reports）等字段。
- **扫描器可能跳过 Status Request 直接发 Ping**；服务端应容忍并直接回 Pong。
- Notchian 服务端可能在发送 Status Response 前等待约 30 秒的 Ping；蜜罐应主动立即返回，避免扫描器超时。
- `protocol=-1` 是“我不知道版本”的约定；不要因此断开，直接返回自身版本。

协议版本对照（2026-12 检索，BungeeCord master 已列到 26.1=775）：

| MC 版本 | 协议号 |
|---|---|
| 1.20–1.20.1 | 763 |
| 1.20.2 | 764 |
| 1.20.3–1.20.4 | 765 |
| 1.20.5–1.20.6 | 766 |
| 1.21–1.21.1 | 767 |
| 1.21.2–1.21.3 | 768 |
| 1.21.4 | 769 |
| 1.21.5 | 770 |
| 1.21.6 | 771 |
| 1.21.7–1.21.8 | 772 |
| 1.21.9–1.21.10 | 773 |
| 1.21.11 | 774 |
| 26.1 | 775（BungeeCord master） |

> 快照/预发布版使用 `0x40000000` 高位标记（例如 1.21.4 Pre-1 = `0x400000DF`）。蜜罐不要接受任意高位值后仍宣称稳定版。

#### 2.1.3 Legacy Ping（1.6 及以前）

- 最简：`FE`（Beta 1.8–1.3）、`FE 01`（1.4–1.5）、`FE 01 FA`（1.6，后跟 `MC|PingHost` 插件消息）。
- 1.6 变体：`FE 01 FA` + `00 0B` + UTF-16BE `"MC|PingHost"` + rest length（u16 BE）+ protocol（1 字节）+ hostname 字符数（u16 BE）+ UTF-16BE hostname + port（i32 BE）。
- 响应：`0xFF` + **u16 BE 字符数** + UTF-16BE 字符串，以 `§1\0` 开头，后续以 `\0` 分隔：protocol、version、MOTD、online、max。
- 1.7+ 服务端通常也响应 legacy ping，并把 protocol 报成 **127**；这是判断“现代服务端兼容层”的一个信号。
- 易错：字符数是 UTF-16 code unit 数，不是字节数；字符串是 UTF-16BE，不是 UTF-8；长度字段是大端。

#### 2.1.4 Login 流程（offline / online）

Login 状态 packet ID（1.20.5+ 口径）：

| 方向 | ID | 名称 | 字段 |
|---|---|---|---|
| C→S | `0x00` | Login Start | Username String；1.20.2+ 含 UUID（可选/由客户端发送） |
| S→C | `0x01` | Encryption Request | Server ID String（现代为空）、Public Key（byte array）、Verify Token（byte array）、Should Authenticate Bool |
| C→S | `0x01` | Encryption Response | Shared Secret（RSA 加密）、Verify Token（RSA 加密） |
| S→C | `0x02` | Login Success | UUID（16 字节）、Username、Properties 数组 |
| S→C | `0x03` | Set Compression | Threshold VarInt |
| C→S | `0x03` | Login Acknowledged | 无 |
| S→C | `0x04` | Login Plugin Request | Message ID VarInt、Channel、Data |
| C→S | `0x02` | Login Plugin Response | Message ID、Successful Bool、Data |
| S→C | `0x05` | Cookie Request（1.20.5+） | Key |
| C→S | `0x04` | Cookie Response（1.20.5+） | Key、Payload |

**Offline mode（`online-mode=false`）**：

1. Handshake（next state=2）→ Login Start。
2. 服务端通常直接发 `Login Success 0x02`；可选先发 `Set Compression 0x03`。
3. **不会**有 Encryption Request。
4. 离线 UUID = UUID v3（MD5）基于字符串 `OfflinePlayer:<name>`。

**Online mode（`online-mode=true`）**：

1. Login Start → Encryption Request（RSA 公钥，vanilla 为 1024-bit X.509 SubjectPublicKeyInfo；verify token 通常 4 字节）。
2. 客户端生成 16 字节 shared secret，RSA/ECB/PKCS1Padding 加密 shared secret 与 verify token，发 Encryption Response。
3. 双方启用 **AES/CFB8**，key=IV=shared secret。
4. 客户端向 `https://sessionserver.mojang.com/session/minecraft/join` 提交；服务端调 `hasJoined` 校验。
5. 服务端发 Set Compression（可选）→ Login Success。
6. 客户端发 Login Acknowledged，进入 Configuration/Play。

易错点：

- **Minecraft Java 客户端永远不会把 Mojang 密码发给服务端**；服务端只拿到 username/UUID/会话校验结果。仿真登录页时不要设计“MC 账号密码”字段，真实玩家会识破。
- Encryption Request 的 Server ID 在现代版本为空字符串；不要填 `-` 或旧版 hash。
- 压缩必须在 Login Success 之前；压缩后所有包（包括 Login Success）都按压缩 framing。
- `Should Authenticate` 为 false 时，客户端不会走 session server；这可用于离线/混合模式仿真。
- 1.20.2+ Login Start 带 UUID；1.20.5+ 增加 Cookie 包；版本不匹配会导致状态机错位。
- 登录失败常用 `Login Disconnect 0x00`，payload 是 JSON chat component；不要用 status 的 disconnect。

#### 2.1.5 Mod / 代理握手

- **Forge**：登录阶段走 `fml:loginwrapper` / `fml:handshake` 自定义 payload；旧版是 `FML|HS` 插件通道。Status 常带 `modinfo`（`type: "FML"`、`modList`）。
- **Fabric**：Loader 通过 login plugin message / 自定义 channel 交换 mod 信息；status 可能带 `modinfo`，但字段与 Forge 不同。
- **NeoForge**：Forge 分叉，握手类似但 channel 名不同；不要用 Forge 的固定 channel 判断。
- **Velocity modern forwarding**：后端 `online-mode=false`，代理通过 login plugin message `velocity:player_info` 传玩家信息；`velocity.toml` 的 `player-info-forwarding-mode = "modern"`，后端需 Paper 的 Velocity 支持。
- **BungeeCord/Waterfall legacy forwarding**：handshake 的 `server_address` 字段被塞成 `host\0ip\0uuid\0properties`；`ip_forward: true`。蜜罐解析 handshake 时若看到 `\0`，应记录为代理转发，而不是当成畸形包。
- **Velocity** 默认监听 `0.0.0.0:25565`（旧文档/第三方配置常见 25577）；**BungeeCord/Waterfall** 默认 `25577`。
- 代理的 `ping-passthrough` 可把后端 status 原样透传；蜜罐若伪装代理，应决定返回代理自身 MOTD 还是后端 MOTD，并保持 `version` 一致。

### 2.2 Bedrock Edition：RakNet、登录与 Geyser

#### 2.2.1 RakNet unconnected ping/pong（UDP 19132）

| 方向 | 字节 | 说明 |
|---|---|---|
| C→S | `0x01` | Unconnected Ping；`0x02` 为“仅在接受新连接时回复”的变体 |
| C→S | 8 字节 | Time（u64 BE，客户端时间 ms） |
| C→S | 16 字节 | Magic：`00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78` |
| C→S | 8 字节 | Client GUID（i64 BE） |
| S→C | `0x1C` | Unconnected Pong |
| S→C | 8 字节 | Time（原样回显） |
| S→C | 8 字节 | Server GUID（i64 BE） |
| S→C | 16 字节 | Magic |
| S→C | 2 字节 | MOTD 字符串长度（u16 BE） |
| S→C | N 字节 | UTF-8 MOTD 字符串 |

MOTD 是分号分隔的 12 个字段：

```
MCPE;MOTD line 1;protocol;version;players;max;serverUniqueId;MOTD line 2;gamemode;gamemodeNum;port4;port6;
```

例：`MCPE;Dedicated Server;527;1.19.1;0;10;13253860892328930865;Bedrock level;Survival;1;19132;19133;`

易错点：

- Ping 的 `0x01` 与 Pong 的 `0x1C` 不是同一 ID；`0x02` 也是 ping 变体。
- Magic 是固定 16 字节，错一个字节客户端就丢弃。
- MOTD 字段用分号分隔，MOTD 文本本身不能含分号；长度是 u16 BE。
- 不需要完整 RakNet 握手即可 ping/pong；时间与 GUID 可以全 0，服务端通常原样回显。
- `serverUniqueId` 是 signed i64，注意无符号显示问题。
- Bedrock 默认 **19132/udp**，IPv6 为 **19133/udp**；Geyser 现在在同一端口同时使用 TCP/UDP（NetherNet 过渡）。

#### 2.2.2 Bedrock 登录链路

RakNet 连接建立（可靠 UDP）：

| ID | 包 |
|---|---|
| `0x05` | OpenConnectionRequest1 |
| `0x06` | OpenConnectionReply1 |
| `0x07` | OpenConnectionRequest2 |
| `0x08` | OpenConnectionReply2 |
| `0x09` | ConnectionRequest |
| `0x10` | ConnectionRequestAccepted |
| `0x13` | NewIncomingConnection |

之后是 `0xFE` 批处理（batch），内部为压缩的子包：

| ID | 包 | 说明 |
|---|---|---|
| `0xC1` | RequestNetworkSettings | 客户端协议版本（i32 BE）；现代版本首包 |
| `0x8F` | NetworkSettings | 压缩算法/阈值（Deflate/Zlib 或 Snappy） |
| `0x01` | Login | 协议版本 + JWT chain + client data |
| `0x02` | PlayStatus | `0` = 登录成功；其他为过期/满服/教育版不匹配等 |
| `0x03` | ServerToClientHandshake | JWT，含 ECDH salt |
| `0x04` | ClientToServerHandshake | 空包，确认加密就绪 |
| `0x05` | Disconnect | 断开原因 |

要点：

- Login 的 JWT chain 通常 1 条（离线/未认证）到 3 条（Xbox Live）；每条 header 含 `x5u` 证书链，最后一条为 Mojang 公钥（EC secp384r1）。
- Client data JWT 含皮肤、设备、语言、UI profile 等；这是 Bedrock 蜜罐的高价值指纹。
- 1.21.90+ Login 内部结构改为 JSON 对象/字符串化的 `Certificate`，解析器要按版本分支。
- 加密：ECDH secp384r1 + AES；`ServerToClientHandshake` 的 JWT 含 salt，`ClientToServerHandshake` 后所有包加密。
- **NetherNet 迁移**：2026 年的 BDS 26.50 起 NetherNet 成为默认传输，26.60 起 RakNet 被标记 deprecated，新客户端可能拒绝非 NetherNet 连接。蜜罐至少应同时支持 RakNet ping（扫描器仍大量使用）与 TCP/UDP 19132 的 NetherNet 外观；具体握手需按届时的 BDS 版本复核。

#### 2.2.3 GeyserMC / Floodgate

- Geyser 默认：`bedrock.port: 19132`（现在 TCP+UDP 都要放行），Java 后端 `remote.address: 127.0.0.1`、`remote.port: 25565`。
- `auth-type`：`online` / `offline` / `floodgate`；必须与 Java 后端模式匹配（Geyser online → 后端 offline 是允许的例外）。
- Floodgate：`floodgate-key-file`（默认 `key.pem`），Bedrock 玩家用户名默认加前缀 `.`（如 `.Steve`）；Floodgate 不是监听端口，而是 Java 端认证插件。
- Geyser Standalone 可独立监听 19132；插件版与 Java 服共用 25565，不额外开端口。
- `clone-remote-port` 可让 Geyser 复用后端端口；不要把它和 `bedrock.port` 混淆。

### 2.3 RCON（TCP 25575）

Minecraft 的 RCON 是 **Source RCON** 实现，**小端序**，明文，无 TLS。

包格式：

| 字段 | 类型 | 说明 |
|---|---|---|
| Length | int32 LE | 后续字节数（ID+Type+Payload+2 个 null），最小 10 |
| Request ID | int32 LE | 客户端生成；认证失败时服务端回 `-1` |
| Type | int32 LE | `3`=login，`2`=command（也是 auth response），`0`=command response |
| Payload | bytes | ASCII/ISO-8859-1，**以 `\0` 结尾** |
| Pad | 1 byte | `0x00`（因此常见“两个 null”结尾） |

认证：

1. C→S：Type=3，Payload=password。
2. 成功：S→C：Type=2，Request ID 与请求相同，Payload 空。
3. 失败：S→C：Request ID=`-1`（部分实现关闭连接）。

命令：

1. C→S：Type=2，Payload=command。
2. S→C：Type=0，Payload=输出，可能分多个包，每包最多 **4096 字节**。
3. 没有标准结束标记；常见做法是等待 payload < 4096、用哨兵命令、或发非法 type 触发错误。

易错点：

- 所有整数是 **little-endian**，与 Minecraft 游戏协议的 big-endian 相反。
- `Length` 包含两个结尾 null；不要按“payload 长度”算。
- 认证失败返回的是 `Request ID=-1`，不是 Type=-1。
- 客户端→服务端 payload 上限约 **1446 字节**（Minecraft 不重组 TCP 分片）；服务端→客户端 4096。
- RCON 密码在 `server.properties` 的 `rcon.password`，端口 `rcon.port`，开关 `enable-rcon`；默认关闭。
- Paper/Spigot 的 `tps`、`plugins`、`list` 输出与 vanilla 不同；仿真时应按宣称的服务端类型返回对应文案。

### 2.4 Query（UDP 25565）

GameSpy4/UT3 Query 变体；`enable-query=true`，`query.port` 默认 25565/udp。

通用：

- Magic：`FE FD`。
- Type：`09`=handshake，`00`=stat。
- Session ID：int32，客户端应 `& 0x0F0F0F0F` 掩码。
- 响应：Type（1 字节）+ Session ID（4 字节）+ payload。

Handshake：

```
C→S: FE FD 09 <session_id:4 BE>
S→C: 09 <session_id:4 BE> <challenge_token_ascii>\0
```

- Challenge token 是十进制 ASCII 字符串（如 `"9513307\0"`），解析为 int32。
- Token 绑定客户端 IP:port；全局约每 **30 秒**轮换；错误/缺失 token **完全不回复**（只能超时重试）。

Basic Stat：

```
C→S: FE FD 00 <session_id:4> <token:4 BE>
S→C: 00 <session_id:4> <MOTD>\0 <gametype>\0 <map>\0 <numplayers>\0 <maxplayers>\0 <hostport:2 LE> <hostip>\0
```

Full Stat：

```
C→S: FE FD 00 <session_id:4> <token:4 BE> <00 00 00 00>   // 额外 4 字节 padding
S→C: 00 <session_id:4> "splitnum\0\x80\0" <K/V pairs...> "\0\x01player_\0\0" <players...> "\0"
```

- Full stat 的 K/V：`hostname`、`gametype`、`game_id`、`version`、`plugins`、`map`、`numplayers`、`maxplayers`、`hostport`、`hostip`。
- `plugins` 字段是强指纹，例如 `Paper on 1.21.4: Dynmap, Plan, Geyser`。
- 易错：`hostport` 在 basic stat 是 **little-endian short**；Full stat 的 `hostport` 是字符串；`splitnum\0\x80\0` 是 11 字节固定前缀；玩家列表以 `\0\1player_\0\0` 分隔，末尾多一个 `\0`。
- Query 响应可被伪造源地址反射；Full stat 约 1–2 KB，必须限速。

### 2.5 Minecraft Server Management Protocol（1.21.9+）

- 基于 **JSON-RPC 2.0 over WebSocket**，可选 TLS。
- `server.properties`：`management-server-enabled` 默认 **false**；`management-server-host` 默认 `localhost`；`management-server-port` 默认 **0（随机）**，示例常用 **25585**；`management-server-tls-enabled` 默认 **true**，需 PKCS12 keystore。
- 认证：`management-server-secret` 为 40 字符；HTTP 头 `Authorization: Bearer <secret>`，或 WebSocket 子协议 `Sec-WebSocket-Protocol: minecraft-v1,<secret>`。
- 端点：`ws(s)://host:port`；`{"id":1,"method":"rpc.discover"}` 返回 schema；方法名带 `minecraft:` 前缀，如 `minecraft:players`、`minecraft:allowlist/add`。
- 易错：它不是 RCON，也不是 JMX；`management-server-port=25585` 常被误写成 JMX 端口。默认关闭，扫描器命中率低，但一旦开放价值高。

### 2.6 JMX / Spark

- JRE JMX 需要 JVM 参数：`-Dcom.sun.management.jmxremote`、`-Dcom.sun.management.jmxremote.port=<port>`、`-Dcom.sun.management.jmxremote.rmi.port=<rmi-port>`、`-Djava.rmi.server.hostname=<ip>`；连接 URL `service:jmx:rmi:///jndi/rmi://host:port/jmxrmi`。需要 **registry + RMI 两个端口**。
- `enable-jmx-monitoring=true` 只暴露 MBean `net.minecraft.server:type=Server`（`averageTickTime`、`tickTimes`），**不会**开远程 JMX 端口。
- `management-server-port`（默认 25585）是 MSMP，不是 JMX。
- spark 默认无本地 Web 端口；`/spark profiler start|stop` 上传到 `https://spark.lucko.me/`，`/spark profiler open` 通过 bytesocks 建立实时 viewer；`/spark heapdump` 可生成 HPROF（`/spark heapsummary` 只生成摘要）。Paper 1.21+ 内置 spark。
- 蜜罐可伪造 `spark.lucko.me/<id>` 链接与上传域名，但不要真的接收 heap dump；若捕获上传 URL/token，记录即可。

---

## 3. 项目目录

> 完整字段（auth/endpoints/docker/obscurity/priority）见 `mc.json`。下表按类别列出，端口为默认值，实际部署常被面板改号。

### 3.1 Java 服务端与代理

| 项目 | 类别 | 默认端口 | 前端/接口 | 备注 |
|---|---|---|---|---|
| Vanilla Server | java-server | 25565/tcp, 25575/tcp, 25565/udp | 无 Web | 基线协议；`server.properties` |
| Paper | java-server | 同上 | 插件 Web 可选 | 最常见；1.21+ 内置 spark；`version.name` 常为 `Paper 1.21.x` |
| Spigot | java-server | 同上 | 插件 Web 可选 | 老牌；Bukkit API |
| Purpur | java-server | 同上 | 插件 Web 可选 | Paper 分叉，玩法配置多 |
| Folia | java-server | 同上 | 插件 Web 可选 | 区域化多线程 Paper 分叉 |
| Forge | java-server | 同上 | 无内置 Web | FML 握手；status `modinfo` |
| Fabric | java-server | 同上 | 无内置 Web | Fabric Loader；轻量 mod |
| NeoForge | java-server | 同上 | 无内置 Web | Forge 分叉（1.20.1+） |
| Velocity | proxy | 25565/tcp（旧文档 25577）, 25577/udp query | 无 Web | `velocity.toml`；modern forwarding |
| BungeeCord | proxy | 25577/tcp, 25577/udp query | 无 Web | `config.yml`；legacy forwarding |
| Waterfall | proxy | 25577/tcp | 无 Web | Bungee 分叉，2024 已 EOL |

### 3.2 Bedrock 与跨平台

| 项目 | 类别 | 默认端口 | 前端/接口 | 备注 |
|---|---|---|---|---|
| Bedrock Dedicated Server | bedrock | 19132/udp, 19133/udp | 无 Web | RakNet；无官方 RCON；Xbox Live |
| GeyserMC | bedrock-bridge | 19132/udp+tcp, 25565/tcp | `config.yml` | Java↔Bedrock；`auth-type` |
| Floodgate | bedrock-auth | 无监听端口 | `key.pem` | Bedrock 免 Java 账号；用户名前缀 `.` |

### 3.3 远程控制与查询

| 项目 | 类别 | 默认端口 | 前端/接口 | 备注 |
|---|---|---|---|---|
| RCON | protocol | 25575/tcp | 无 | Source RCON；明文 |
| Query | protocol | 25565/udp | 无 | GameSpy4；challenge token |
| MSMP | protocol | 25585/tcp（示例；默认随机） | WebSocket | 1.21.9+；JSON-RPC/TLS |
| JMX/RMI | protocol | 1099/tcp + 随机 RMI | JConsole/VisualVM | 需 JVM 参数 |
| rcon-web-admin | admin-web | 4326/tcp, 4327/tcp, 25575/tcp | Web UI + WebSocket | itzg/rcon 镜像 |

### 3.4 面板与控制面

| 项目 | 类别 | 默认端口 | 前端/接口 | 备注 |
|---|---|---|---|---|
| Pterodactyl Panel | panel | 80/443/tcp | `/api/client`, `/api/application` | Laravel；`ptlc_`/`ptla_` |
| Pterodactyl Wings | panel-agent | 8080/tcp, 8443/tcp, 2022/tcp | `/api/system`, `/api/servers` | daemon token；SFTP 2022 |
| Pelican Panel | panel | 80/443/tcp | `/api/client`, `/api/application` | Pterodactyl 分叉；`pacc_`/`papp_` |
| Crafty Controller | panel | 8443/tcp（HTTPS）, 8000/tcp | `/api/v2` | 自签名；JWT |
| AMP | panel | 8080/tcp（ADS） | `/API/Core/Login` | CubeCoders；sessionID |
| McMyAdmin 2 | panel | 8080/tcp | `?req=login` | 遗留；MCMASESSIONID |
| Multicraft | panel | 80/8080/tcp | `/multicraft/`, `api.php` | PHP；API key；daemon RPC |
| MineOS | panel | 8443/tcp | `/admin/login.html`, `/api/` | Node.js；PAM |
| TCAdmin 2 | panel | 8880/tcp | `/billingapi.aspx` | Windows/Linux；billing API |
| LinuxGSM | cli | 25565/tcp, 25575/tcp, 25565/udp | 无 Web | 纯 CLI；Web-LGSM 另装 |
| MCSManager | panel | 23333/tcp, 24444/tcp | `/api/auth/login` | 中文；默认 `root/123456` |
| PufferPanel | panel | 8080/tcp, 5657/tcp | `/oauth2/token`, `/api` | OAuth2 client credentials |
| CloudNet v4 | cloud | 2812/tcp（REST）, 1410/tcp（node） | `/api/v3` | Basic Auth；Docker 模块 |
| Agones | orchestration | 7000–8000/tcp+udp, 9357/9358 | K8s API | 动态端口；SDK sidecar |
| Web-LGSM | panel | 12357/tcp | Flask UI | LinuxGSM 的 Web 前端 |
| SimpleCloud | cloud | 8585/tcp（legacy REST） | Dashboard/API | 现代版走 controller API |
| Cuberite | java-server | 8080/tcp, 25565/tcp | WebAdmin | C++ 服务端；`webadmin.ini` |
| Eaglercraft | web-gateway | 8080/8081/tcp, 5200/5201/tcp, 25565/tcp | 浏览器客户端 + WS | 浏览器 MC；WS 网关 |

### 3.5 Mod/插件 Web 与工具

| 项目 | 类别 | 默认端口 | 前端/接口 | 备注 |
|---|---|---|---|---|
| Dynmap | mod-web | 8123/tcp | `/up/*`, `/tiles/` | 内嵌 Jetty；JSON 轮询 |
| BlueMap | mod-web | 8100/tcp | `/maps`, `/maps/{id}/live/*` | Three.js；无内置认证 |
| squaremap | mod-web | 8080/tcp | `/`, `/tiles/` | Pl3xMap 分叉；端点版本相关 |
| Plan | mod-web | 8804/tcp | `/v1/*` | React dashboard；`/v1/network/overview` |
| LuckPerms | plugin | 无（默认） | `luckperms.net/editor/<id>` | `/lp editor`；自托管 LuckPermsWeb 8080 |
| EssentialsX | plugin | 无 | 无 | 命令/经济/聊天；Discord 模块 |
| WorldGuard/WorldEdit | plugin | 无 | 无 | 区域保护；CUI 客户端 |
| DiscordSRV | plugin | 无（出站） | Discord Gateway | bot token 是高价值凭据 |
| ViaVersion/ViaBackwards | plugin | 无 | 无 | 协议转换；影响 status/login |
| Chunky | plugin | 无 | 无 | 预生成区块；`/chunky` |
| spark | plugin | 无（上传） | `spark.lucko.me` | profiler/heap；Paper 内置 |

### 3.6 托管/计费

| 项目 | 类别 | 默认端口 | 前端/接口 | 备注 |
|---|---|---|---|---|
| WHMCS | billing | 80/443/tcp | `/admin/`, `/includes/api.php` | API identifier/secret；MC 模块 |
| Paymenter | billing | 80/443/tcp | `/admin`, `/api` | Laravel；Pterodactyl 扩展 |
| Blesta | billing | 80/443/tcp | `/admin/`, `/api/` | Multicraft/TCAdmin 模块 |
| itzg/docker-minecraft-server | container | 25565/tcp, 25575/tcp, 19132/udp | 环境变量 | 最广泛的 MC 镜像；RCON 默认开 |

---

## 4. 面板/API 端点矩阵

> 认证头默认 `Authorization: Bearer <token>`；表单登录默认 `application/x-www-form-urlencoded`；API 默认 `Accept: application/json`。

| 产品 | 面板端口 | 登录端点/字段 | API 前缀 | 认证 | 典型响应/指纹 | Docker |
|---|---|---|---|---|---|---|
| Pterodactyl Panel | 80/443 | `POST /auth/login`，`_token`、`email`、`password`；2FA checkpoint | `/api/client/*`、`/api/application/*`、`/api/remote/*` | Session Cookie；Client key `ptlc_`；Application key `ptla_`；Bearer | `{"object":"list","data":[...],"meta":{"pagination":...}}`；错误 `{"errors":[{"code","status","detail"}]}`；`pterodactyl_session`、`XSRF-TOKEN` | `ghcr.io/pterodactyl/panel` |
| Pterodactyl Wings | 8080/8443/2022 | 无登录页；daemon token | `/api/system`、`/api/servers`、`/api/servers/{uuid}`、`/api/remote/*` | `Bearer <daemon_token_id>.<daemon_token>`；WebSocket JWT（约 10 分钟） | `/api/system` 返回 `architecture`、`cpu_count`、`kernel_version`、`os`、`version`；2022 为 SFTP | `ghcr.io/pterodactyl/wings` |
| Pelican Panel | 80/443 | `POST /auth/login` | `/api/client/*`、`/api/application/*` | Session；`pacc_`/`papp_`；Bearer | 与 Pterodactyl 同构；无 nests；错误结构相同 | `ghcr.io/pelican/panel` |
| Crafty Controller | 8443/8000 | `POST /api/v2/auth/login`，`username`、`password`、`totp?`、`backup_code?` | `/api/v2/*` | Bearer JWT；API key；Session | `{"status":"ok","data":{"token","user_id","page"}}`；自签名证书；`admin` + 随机初始密码（`default-creds.txt`） | `crafty-controller/crafty-4` |
| AMP | 8080/443 | `POST /API/Core/Login`，`{"username","password","token","rememberMe"}` | `/API/{Module}/{Method}` | `sessionID`，后续 `Authorization: Bearer`；约 5 分钟空闲过期 | `/API/Core/GetStatus`；`/APIBrowser.html`；`result/resultReason/sessionID` | `ghcr.io/imagegenius/amp`（社区） |
| McMyAdmin 2 | 8080 | `POST /?req=login`，`Username`、`Password` | 同源 `?req=...` | `MCMASESSIONID` 参数 | 返回 `success`、`MCMASESSIONID`；老式 HTML/JSON 混合 | `linuxserver/mcmyadmin2`（归档） |
| Multicraft | 80/8080 | `/multicraft/`（Yii `index.php?r=site/login`） | `/multicraft/api.php` | Session；API key（用户 profile） | `api.php` 以 username+key 调用；daemon RPC；`admin/admin` 旧默认 | `mariowi/multicraft` |
| MineOS | 8443 | `/admin/login.html` | `/api/*`（需 `enable_api: true`） | PAM/Session | 自签名 HTTPS；`mc`/`mypass` 常见镜像默认；Node.js | `hexparrot/mineos` |
| TCAdmin 2 | 8880 | `/Interface/` 登录 | `/billingapi.aspx`、`/Aspx/billingapi.aspx` | 表单 `username`/`password`；需授权启用 API | `function=getSupportedGames` 等；表单 POST；XML/JSON | 无官方镜像 |
| MCSManager | 23333/24444 | `POST /api/auth/login`；`/api/auth/install` 初始化 | `/api/*` | Session token / `apikey`；`X-Requested-With: XMLHttpRequest` | `{"status":200,"data":...}`；默认 `root/123456`；24444 daemon | `mcsmanager/mcsmanager`（社区） |
| PufferPanel | 8080/5657 | `POST /oauth2/token`（form-urlencoded） | `/api/servers`、`/api/nodes`、`/api/users`、`/proxy/daemon/*` | `grant_type=client_credentials`；Bearer | `{"access_token","token_type":"Bearer","expires_in":3600}`；401 `invalid_client` | `pufferpanel/pufferpanel` |
| CloudNet v4 | 2812/1410 | 无统一登录页 | `/api/v3/*` | Basic Auth；API user | REST JSON；node 1410；Dockerized services | `cloudnetservice/cloudnet`（需复核） |
| Web-LGSM | 12357 | `/login` | Flask 路由 | Session + TOTP | Bootstrap UI；默认端口 **12357**，不是 8080 | 无 |
| Cuberite WebAdmin | 8080 | HTTP Basic | `/`、`/webadmin/` | `webadmin.ini` 的 `[User:...]` | 默认 `Ports=8080`、`Enabled=1`；无统一默认密码 | `cuberite/cuberite`（需复核） |
| rcon-web-admin | 4326/4327 | Web 登录 | `/`、`/websocket` | Session；RCON password；WebSocket password | WebSocket 单独 4327；RCON 25575 | `itzg/rcon` |
| WHMCS | 80/443 | `/admin/` | `/includes/api.php` | Admin session；API identifier+secret | `action=...`、`responsetype=json|xml`；MC 模块指向 Multicraft/TCAdmin | 无 |
| Paymenter | 80/443 | `/admin` | `/api` | Session；API key | Laravel；Pterodactyl/Pelican 扩展 | `ghcr.io/paymenter/paymenter` |
| Blesta | 80/443 | `/admin/` | `/api/` | Session；API key | PHP；Multicraft/TCAdmin 模块 | 无 |

### 4.1 中文生态：翼龙面板 / 雨云

- **Pterodactyl 在国内常称“翼龙面板”**，大量一键脚本、宝塔教程和“汉化版”基于它；面板仍走 `/auth/login`、`/api/client`、`/api/application`，只是 HTML 文案被翻译。API key 前缀仍是 `ptlc_`/`ptla_`（Pelican 为 `pacc_`/`papp_`），不会因为汉化而改变。
- **雨云（Rainyun）游戏云**同时提供预装 MCSManager（23333/24444）和翼龙面板的一键 MC 实例；其教程里的“翼龙”就是 Pterodactyl，服务器端口多为分配的非 25565 端口，需在面板里看 allocation。
- 中文面板的典型弱口令是 `root/123456`（MCSM）与 `admin/admin`（旧 Multicraft/McMyAdmin）；汉化登录页常暴露 `MCSManager`、`翼龙面板`、`雨云` 等字样，可作为 persona 文案与指纹。
- 中文教程常把 23333/24444/25565 一起放行；24444 daemon 暴露是高频错误配置，应作为独立捕获点。

### 4.2 关键 API 细节

**Pterodactyl / Pelican**

- Client API 基址是 `/api/client`，不是 `/api/client/servers`；服务器列表就是 `GET /api/client`（返回 `data` 数组）。
- 常用：`GET /api/client/servers/{uuid}`、`GET .../resources`、`POST .../command`、`POST .../power`、`GET .../websocket`、`GET .../files/list`、`GET .../files/contents`、`POST .../files/write`、`GET .../backups`、`GET .../schedules`。
- Application API：`/api/application/users`、`/nodes`、`/servers`、`/locations`、`/nests`、`/eggs`、`/servers/{id}/build`、`/servers/{id}/suspend`。
- WebSocket：`GET /api/client/servers/{uuid}/websocket` 返回 `{"data":{"token":"...","socket":"wss://..."}}`；连接后**首条消息**发 `{"event":"auth","args":["<token>"]}`，不是握手头。事件：`status`、`console output`、`stats`、`token expiring`；命令：`{"event":"send command","args":["say hi"]}`。
- Wings：`GET /api/system`、`GET /api/servers`、`POST /api/servers`（body 含 `uuid`、`start_on_completion`、`settings`、`process_configuration`）、`POST /api/update`（轮换 token）、`POST /api/deauthorize-user`。
- 错误指纹：Laravel 419（CSRF）、401 `Unauthenticated`、403 `Forbidden`、422 校验错误、429 rate limit。

**Crafty**

- API v2 全部在 `/api/v2`；OpenAPI 公开在 `docs.craftycontrol.com`。
- 登录成功返回 `status: "ok"`，`data.token` 为 JWT；后续 `Authorization: Bearer <token>`。
- 默认 HTTPS 8443 自签名；Docker 有时映射 8000 HTTP。
- 初始 `admin` 密码随机，写在 `app/config/default-creds.txt`；不要假设 `crafty`。

**AMP**

- URL 大小写敏感：`/API` 必须大写；方法 `POST /API/{Module}/{Method}`。
- 登录 body 含 `username`、`password`、`token`（TOTP，可为空）、`rememberMe`；返回 `sessionID`；后续 Bearer。
- ADS 默认 8080；HTTPS 后 443/80；`ampinstmgr rebind ADS01 0.0.0.0 8080` 可重新暴露。
- `/APIBrowser.html` 是强指纹；`/API/Core/GetAPISpec` 可枚举方法。

**MCSManager**

- `/api/auth/login` 返回 token；`/api/auth/install` 首次初始化；`/api/overview`、`/api/instance`、`/api/protected_instance/open`、`/api/service/remote_services_system`。
- `apikey` 可放 query 或 header；实例操作需 `daemonId` + `uuid`；`X-Requested-With: XMLHttpRequest` 缺失会 403。
- 默认 `root/123456`；24444 是 daemon，不应公网暴露（真实环境常犯）。

**PufferPanel**

- Token 端点 `/oauth2/token`，**必须** `application/x-www-form-urlencoded`；JSON 不支持。
- `grant_type=client_credentials&client_id=...&client_secret=...`；返回 Bearer。
- `/api/servers`、`/api/nodes`、`/api/users`；daemon 路由需 `/proxy/daemon/...`，不能直接 `/daemon/...`。

**Multicraft / TCAdmin / WHMCS**

- Multicraft 面板路径 `/multicraft/`；`api.php` 用 username + API key；daemon 与面板之间是私有 RPC。
- TCAdmin billing API 是 `billingapi.aspx`（注意 `Aspx` 大小写变体），表单 POST，`function` 选择操作；Community Edition 无 API。
- WHMCS API 是 `/includes/api.php`，POST `identifier`、`secret`、`action`，可要求 `responsetype=json`；MC 模块通常把面板 URL、用户名、API key/access hash 存在服务器配置里。

---

## 5. 蜜罐仿真建议

### 5.1 仿真级别选择

| 级别 | 做法 | 优点 | 缺点 | 建议 |
|---|---|---|---|---|
| L1 协议仿真 | asyncio 状态机直接回包 | 零依赖、低资源、可精确控制、易取证 | 指纹可能被高级攻击者识破 | **默认方案**，覆盖 25565/25575/25565udp/19132 |
| L2 真实容器 | 真 Paper/Crafty/Pterodactyl | 协议/页面 100% 真实 | 资源高、攻击面大、启动慢 | 只选 1 个，严格隔离 |
| L3 混合 | 仿真协议 + 真实静态资源/反向代理 | 兼顾真实感与安全 | 架构复杂 | 面板类可用：真实 HTML/JS 静态资源 + 仿真 API |

在 2 vCPU/1.6 GB 上，**不建议**同时跑真实 Paper 与真实 Pterodactyl。Paper 启动即占 500–900 MB；Pterodactyl Panel + MySQL + Redis 约 400–700 MB；Crafty 约 150–250 MB；AMP 约 200–300 MB。推荐 L1 为主，最多一个 L2（Crafty 或低内存 Paper）。

### 5.2 Java 仿真器设计

状态机：

```
WAIT_HANDSHAKE → STATUS (request→response→ping→pong)
              → LOGIN_OFFLINE (start→[compression]→success)
              → LOGIN_ONLINE (start→encryption request→response→[compression]→success)
              → CONFIG/PLAY (可选：brand、settings、keepalive)
```

实现要点：

- 先读 `VarInt length`，再读 `packet_id`，按 state 分派；严格限制包长（如 2 MB）与 VarInt 字节数（5），防止内存滥用。
- Status：返回与 persona 一致的 `version.name/protocol`；`favicon` 用 64×64 PNG；`description` 用 chat component；`players.sample` 3–8 个假名；可加 `modinfo`。
- Ping：原样回显 8 字节，然后关闭；不要在 Pong 后继续读。
- Offline login：`Login Start` → 可选 `Set Compression` → `Login Success`；UUID 用离线 v3 或随机 v4；记录 username、protocol、client brand（后续 `MC|Brand` 插件消息）。
- Online login：生成/加载 RSA 1024-bit 密钥对；发 `Encryption Request`（server id 空、公钥 DER、verify token 4 字节、should authenticate true）；收 `Encryption Response` 后**不真的做 Mojang 校验**，直接 `Login Success`（或按策略返回“验证失败”）。若要更真实，可模拟 `sessionserver` 超时/拒绝。
- 压缩：默认 threshold 256；小于阈值的包用 `uncompressed_length=0`；大于的用 zlib。**压缩后 Login Success 也要压缩**。
- 客户端 brand：1.13+ 在 Play 阶段发 `minecraft:brand` 插件消息（String）；记录为客户端指纹。
- 代理：若 handshake address 含 `\0`，按 Bungee 转发解析；Velocity modern 则等待 `velocity:player_info` login plugin message。
- Legacy：在首字节为 `0xFE` 时进入 legacy 分支，返回 `0xFF` + UTF-16BE + `§1\0`；1.7+ 报 protocol 127。
- 反探测：不要所有端口返回同一 favicon/MOTD；不要用默认 Python `Server` 头；状态响应延迟 20–80 ms 随机化。

### 5.3 RCON 仿真器

- 接受任意/预设密码，返回 `Type=2`、同 Request ID、空 payload；记录 password。
- 命令：返回 Paper 风格文案，例如 `list` → `There are 3 of a max of 100 players online: ...`；`tps` → `TPS from last 1m, 5m, 15m: 19.98, 19.99, 20.0`；`plugins` → `Plugins (5): Dynmap, Plan, Geyser-Spigot, Floodgate, ViaVersion`；`whitelist list` → `There are 2 whitelisted players: ...`。
- 未知命令返回 `Unknown request <hex>. Try "help" for help.` 或 `Unknown command. Type "/help" for help.`（按宣称版本）。
- 分片：大于 4096 字节输出拆多包；最后不发送结束标记，或按实现约定。
- **绝不执行任何命令**；不调用 subprocess；不读写真实文件系统。所有输出来自模板。
- 记录：password、命令、命令序列、时间、源 IP、是否在认证前发命令（扫描器特征）。

### 5.4 Query 仿真器

- 维护 `(ip, port) → token` 映射，token 随机 int32，30 秒轮换；错误 token 静默丢弃。
- Basic/Full 响应严格按字节布局；`hostport` 在 basic 中用 LE short。
- `plugins` 字段与 Java persona 的插件列表一致；`version` 与 status 的 `version.name` 一致。
- Full stat 大小约 1–2 KB；对同一 IP 限速（如 1 req/2s），防止反射。
- 记录：session ID、token、basic/full、源端口、是否先 handshake（扫描器常跳过 handshake 直接 stat，可作为指纹）。

### 5.5 Bedrock 仿真器

- 监听 19132/udp（及 19133/udp IPv6）；解析 `0x01/0x02` ping，回 `0x1C` pong。
- Magic 固定；MOTD 12 字段；`serverUniqueId` 随机 i64；`players/max` 与 Java persona 呼应（Bedrock 玩家数可不同）。
- 可选：实现 RakNet 握手 + `RequestNetworkSettings 0xC1` → `NetworkSettings 0x8F` → 读 `Login 0x01`，解析 JWT chain 的 `displayName`、`XUID`、`identity`、`deviceOS`，然后回 `PlayStatus 0x02`（登录成功）或 `Disconnect 0x05`。
- 不要实现真实 Xbox Live 校验；JWT 只解析不验证（或只验证结构）。
- Geyser persona：在 19132 回 Bedrock MOTD，在 25565 回 Java status；`auth-type` 与 Java `online-mode` 保持一致。
- 反放大：pong 字符串长度受限；对同一 IP 限速；不要对广播/组播源回复。

### 5.6 面板 persona

**登录页**

- 复刻真实 HTML 的 title、favicon、CSS/JS 路径、表单字段、CSRF hidden input、错误提示；不要只返回一个通用登录框。
- Pterodactyl/Pelican：Laravel 风格 `_token`、`email`、`password`；错误 `These credentials do not match our records.`；419/429 页面。
- Crafty：`/login` 页面 + `/api/v2/auth/login`；自签名证书；错误 `Invalid username or password`。
- AMP：`/` 重定向到 `/API` 浏览器或登录页；`/APIBrowser.html`。
- MCSManager：中文登录页；默认 `root/123456` 的“未改密”提示；`/api/auth/login`。
- Multicraft：`/multicraft/` 路径；Yii 表单；`api.php`。
- TCAdmin：`/Interface/`；ASP.NET 风格 `__VIEWSTATE`/`__EVENTVALIDATION`（若仿真）。
- WHMCS/Paymenter/Blesta：`/admin/` 登录；WHMCS 的 `token`/`username`/`password` 字段。

**API**

- 返回真实结构：Pterodactyl `object/list/data/meta.pagination`；Crafty `status/data`；AMP `result/resultReason/sessionID`；MCSManager `status/data`；PufferPanel OAuth2 token。
- 假数据要分页、带 UUID、ISO 8601 时间、合理的 `relationships`；节点有 `allocations`、`servers`；egg 有 `docker_images`、`startup`。
- 认证失败返回 401 + 真实错误体；缺 CSRF 返回 419；权限不足 403；不要一律 200。
- API key 捕获：`Authorization: Bearer ...`、`?apikey=...`、`X-API-Key`、表单 `access_hash`、`identifier/secret`。
- WebSocket：完成 handshake，首条 `auth` 事件；错误 token 返回 `{"event":"jwt error"}` 或关闭；命令事件记录后回显 console output；定期发 `stats`/`token expiring`。

**SFTP（Wings 2022）**

- 实现 SSH banner `SSH-2.0-...`、密码认证；捕获用户名/密码；返回真实目录列表（`plugins/`、`world/`、`server.properties`）但只读；不要允许写入/执行。
- 这是面板攻击链中常被忽略的高价值入口。

### 5.7 插件 Web persona

- **Dynmap 8123**：`GET /up/configuration` 返回包含 `dynmap` 配置的 JSON；`GET /up/world/{world}/{timestamp}` 返回玩家/时间/天气；`/tiles/` 返回 PNG；`/up/login` 仅在 `login-enabled: true` 时存在。响应头可仿 Jetty。
- **BlueMap 8100**：`GET /maps` 返回地图列表；`/maps/{id}/live/players.json` 返回玩家坐标；`/maps/{id}/live/markers.json`；tiles 路径 `/maps/{id}/tiles/{z}/{x}/{y}.png`。无内置认证。
- **squaremap 8080**：默认与面板冲突；`/` 返回地图 HTML，`/tiles/` 返回瓦片；JSON 端点随版本变化，实施前需按目标版本复核。
- **Plan 8804**：`/v1/network/overview`、`/v1/graph`、`/v1/players`；根路径可能 403；`/swagger` 可能暴露 API 文档。
- **LuckPerms**：默认没有本地端口；`/lp editor` 生成 `https://luckperms.net/editor/<session>`，需 `/lp trusteditor <code>` 确认；自托管 LuckPermsWeb 默认 8080。蜜罐若出现 8080 且页面是 LuckPerms，价值高（权限数据）。
- **EssentialsX/WorldGuard/DiscordSRV/ViaVersion/Chunky**：无网络监听；不要为它们开端口。它们的价值在文件诱饵（`config.yml`、`plugins/`、`server.properties`）和聊天/命令捕获。

### 5.8 建议捕获的凭据字段

| 协议/入口 | 字段 | 位置 | 备注 |
|---|---|---|---|
| Java Login | username、UUID、protocol、client brand、locale、view distance、mod list | Login Start / MC|Brand / Client Information | Java 客户端不会发送密码 |
| Java Online | username、UUID、verify token、shared secret（加密） | Encryption Response | 不要尝试解密真实会话；记录元数据即可 |
| RCON | password、命令、命令序列 | Type=3 / Type=2 payload | 最高价值；明文 |
| Query | session ID、challenge token、basic/full | UDP payload | 扫描器指纹 |
| Bedrock | displayName、XUID、UUID、deviceOS、JWT chain、skin | Login JWT | 只解析不验签 |
| Pterodactyl/Pelican | email/username、password、2FA、`ptlc_`/`ptla_`/`pacc_`/`papp_`、session cookie、XSRF | 登录表单/API header | API key 可长期复用 |
| Wings | daemon token、JWT、SFTP username/password | `/api/*`、2022 | token 格式 `id.secret` |
| Crafty | username、password、TOTP、JWT、API key | `/api/v2/auth/login` | 自签名 |
| AMP | username、password、TOTP、sessionID | `/API/Core/Login` | 5 分钟过期 |
| MCSManager | username、password、apikey、daemonId | `/api/auth/login`、query | 默认弱口令 |
| Multicraft | username、API key、daemon password | `api.php`、面板配置 | 高价值 |
| TCAdmin | username、password、billing API 参数 | `billingapi.aspx` | 可创建服务器 |
| WHMCS/Paymenter/Blesta | admin 账号、API identifier/secret、模块 key | `/admin/`、`/includes/api.php` | 计费层横向 |
| DiscordSRV | bot token | `config.yml` 文件诱饵 | 出站，不是端口 |
| LuckPerms | editor session code、自托管账号 | URL/登录页 | 权限数据 |
| SFTP | username/password | 2022 | 面板生态常见 |

### 5.9 该伪造什么、不该伪造什么

**应该伪造：**

- 版本、协议号、MOTD、favicon、玩家列表、世界名、插件列表、TPS、在线时长。
- 面板的节点、分配、egg、用户、服务器、备份、计划任务、审计日志。
- 真实感错误：401/403/404/419/422/429、Laravel 校验消息、Crafty/AMP 的 JSON 错误。
- 文件树：`plugins/`、`world/`、`server.properties`、`logs/latest.log`、`config.yml`（只读，内容为诱饵）。
- TLS：自签名证书的 CN/SAN 与 persona 主机名一致；Pterodactyl 可仿 Let's Encrypt 证书链（但不要真的申请）。

**不应伪造/不应实现：**

- 不执行 RCON 命令、不调用 shell、不写真实文件、不代理到真实后端。
- 不实现真实 Mojang/Xbox 登录、不接收真实 access token、不保存明文密码到普通日志。
- 不提供可用的 WebShell/上传执行；上传只落隔离目录并标记。
- 不伪造“支付成功”或真实计费操作；避免法律/欺诈风险。
- 不使用真实玩家用户名/UUID/皮肤；全部生成。

### 5.10 事件与检测建议

建议事件字段：

```json
{
  "proto": "minecraft-java",
  "phase": "status|login|play|rcon|query|bedrock-ping|bedrock-login|panel-http|panel-ws|sftp",
  "persona": "paper-1.21.4",
  "src": "1.2.3.4:54321",
  "fields": {"username": "...", "protocol": 769, "client_brand": "vanilla"},
  "fingerprint": {"ja3": "...", "ja4": "...", "favicon_hash": "..."},
  "raw_hex": "....",
  "verdict": "scanner|bruteforce|interactive|exploit"
}
```

检测规则：

- 同一 IP 在 25565 status 后 5 分钟内探测 25575 → RCON 爆破链。
- RCON 认证前发 Type=2 → 扫描器/工具特征。
- Query 无 handshake 直接 stat → 批量扫描器。
- 面板 `/api/client` 401 多次 → API key 爆破；`/api/application` 401 → 管理面探测。
- WebSocket auth 后立刻 `send command` → 交互式攻击者。
- Bedrock Login JWT 的 `deviceOS`/`UIProfile` 异常、chain 长度不为 1/3 → 伪造客户端。
- Legacy ping 后接现代 status → 兼容性扫描器。

---

## 6. 端口映射建议

> 真实管理服务 65530–65533、专用后端 49/1433/1521、内部 10101/10102/2222/830 必须避让。以下端口均由 hp-core 仿真或容器后端接管。

| 端口/协议 | 仿真对象 | Persona | 优先级 | 备注 |
|---|---|---|---|---|
| 25565/tcp | Java status + login | J1/J3 | 5 | 主入口；支持 offline/online、legacy |
| 25565/udp | Query | J1 | 4 | 与 Java 同号；token/限速 |
| 25575/tcp | RCON | J1/J3 | 5 | 明文口令；命令模板 |
| 25577/tcp | BungeeCord/Waterfall | J1 | 4 | 代理；handshake 转发解析 |
| 25577/udp | Bungee Query | J1 | 2 | 可选 |
| 19132/udp | Bedrock RakNet / Geyser | J1 | 4 | 主 Bedrock 入口 |
| 19132/tcp | Geyser NetherNet 外观 | J1 | 2 | 新版本可能需要 |
| 19133/udp | Bedrock IPv6 | J1 | 2 | 双栈 |
| 8123/tcp | Dynmap | J1 | 4 | JSON + tiles |
| 8100/tcp | BlueMap | J1 | 4 | `/maps` |
| 8804/tcp | Plan | J1 | 4 | `/v1` |
| 8080/tcp | Wings / AMP / McMyAdmin / squaremap / Cuberite | J2/J4 | 4 | **端口复用**：按 path/Host/UA 路由 |
| 8443/tcp | Crafty / Wings TLS / MineOS | J2 | 4 | TLS SNI + 证书指纹 |
| 2022/tcp | Wings SFTP | J2 | 3 | SSH banner + 密码捕获 |
| 23333/tcp | MCSManager Panel | J4 | 4 | 中文；默认弱口令 |
| 24444/tcp | MCSManager Daemon | J4 | 3 | 常被误暴露；API key |
| 8880/tcp | TCAdmin | J2 | 3 | `billingapi.aspx` |
| 12357/tcp | Web-LGSM | J2 | 2 | Flask |
| 5657/tcp | PufferPanel daemon | J2 | 2 | OAuth2 |
| 2812/tcp | CloudNet REST | J2 | 2 | `/api/v3` Basic |
| 1410/tcp | CloudNet node | J2 | 1 | 集群 |
| 5200/5201/tcp | Eaglercraft | J1 | 2 | 浏览器 MC |
| 4326/4327/tcp | rcon-web-admin | J2 | 3 | WebSocket console |
| 25585/tcp | MSMP | J1 | 3 | JSON-RPC/TLS；默认关闭 |
| 80/443/tcp | Pterodactyl/Pelican/WHMCS/Paymenter/Blesta | J2 | 5 | 虚拟主机路由；TLS |
| 8081/tcp | Eaglercraft WS 备用 | J1 | 1 | 可选 |

### 6.1 端口冲突与路由

- **8080** 是最拥挤的端口：Wings API、AMP、McMyAdmin、squaremap、Cuberite、PufferPanel、Eaglercraft 都可能用它。建议按以下优先级：
  1. `POST /API/...` → AMP；
  2. `GET /api/system` / `/api/servers` → Wings；
  3. `/api/v2/...` → Crafty（若 8443 不可用）；
  4. `/oauth2/token` → PufferPanel；
  5. `/multicraft/` → Multicraft；
  6. `?req=...` → McMyAdmin；
  7. `GET /` 且 HTML title 含 `squaremap`/`Cuberite` → 对应 Web；
  8. 默认 → Wings JSON 401。
- **8443**：按 TLS SNI/证书 CN 区分 Crafty（`Crafty Controller`）、Wings、MineOS；无 SNI 时按 path `/api/v2` vs `/api/system`。
- **80/443**：按 `Host` 头区分 `panel.*`、`billing.*`、`map.*`；无 Host 时按 path：`/api/client`/`/api/application` → Pterodactyl/Pelican；`/admin/` → WHMCS/Paymenter/Blesta；`/multicraft/` → Multicraft。
- **25565** 同时有 TCP/UDP：dispatcher 必须双栈分流；UDP 不经过 TCP REDIRECT，需 TPROXY。
- **19132** 未来可能同时 TCP/UDP：Geyser NetherNet 需要两者；当前以 UDP 为主。

---

## 7. 风险与隔离

### 7.1 真实容器风险

- **Paper/Forge 真实容器**：插件 RCE、Log4Shell（CVE-2021-44228）、反序列化、chunk ban、book exploit、恶意皮肤/资源包；即使 `online-mode=false` 也可能被用作 Botnet 或 DDoS 跳板。必须无出站、只读根文件系统、非 root、cap_drop ALL、no-new-privileges、pids/mem/CPU 限制。
- **真实面板**：Pterodactyl < 1.11.11 存在 CVE-2025-49132（未认证 RCE）；< 1.12.0 存在 CVE-2025-69198（配额绕过竞态）；Wings 也有 token 泄漏/越权历史。**不要在蜜罐里跑未修补的真实面板**；用仿真器复刻旧版本外观即可。
- **RCON 真实后端**：即使只读，攻击者也能 `op`、`stop`、`ban`、`whitelist`；不要给真实 Paper 开 RCON 到公网。仿真器绝不执行命令。
- **Docker socket/宿主挂载**：面板类容器绝不挂 `/var/run/docker.sock`、`/proc`、宿主目录；否则一次 RCE 即逃逸。

### 7.2 反射/放大

- Query Full Stat 约 1–2 KB；RakNet Pong 可达数百字节；两者都可被伪造源 IP 反射。
- 对策：只回应格式正确且带有效 token 的 Query；RakNet 限制 MOTD 长度；按源 IP 限速；对广播/组播/非公网源不回复；记录异常放大比例。
- 不要实现“无限玩家列表”导致响应膨胀。

### 7.3 凭据与隐私

- 捕获的密码/Token 按现有 CBPI（AES-GCM + HMAC 指纹）加密存储；日志与报告脱敏；限制访问。
- 不保存完整 JWT/皮肤数据超过必要期限；不尝试用捕获的凭据登录任何真实服务。
- 蜜罐页面不要诱导用户输入真实 Microsoft/Xbox 密码；Minecraft 官方登录不在游戏服页面完成，伪造“Microsoft 登录”会降低可信度并带来法律风险。

### 7.4 资源与稳定性

- 单进程 asyncio 仿真器：每连接内存上限、读超时、最大包长、VarInt 字节数、并发连接数、每 IP 配额。
- UDP：每源 IP token 表上限、LRU 淘汰、30 秒轮换定时器。
- 容器：`--memory 256m --cpus 0.5 --pids-limit 128`，只读 rootfs，tmpfs `/tmp`，`ulimit nofile`。
- 监控：`hp_backend_up`、MC 协议计数、RCON 认证失败率、面板 401/429、UDP 放大比、容器 OOM。
- 日志：JSONL 哈希链 + PCAP；PCAP 按小时/128MB 轮转，避免磁盘打满。

### 7.5 检测规避（蜜罐自身）

- 不要所有端口同一 favicon、同一 MOTD、同一 `Server` 头。
- 不要让 status 的 `version.name` 与 protocol 不匹配；不要让 Query `plugins` 与 status 矛盾。
- 不要让面板 API 返回 Python/Flask 默认错误页；用 Laravel/Crafty/AMP 风格错误。
- 不要让 TLS 证书 CN 与 Host 不一致；Crafty 自签名是合理的，Pterodactyl 前面通常有 nginx/LE。
- 不要让 RCON 对任意密码都立即成功且无失败记录；加入轻微延迟与失败计数。

---

## 8. 参考链接

### 协议/官方文档

- [Minecraft Wiki – Server List Ping](https://minecraft.wiki/w/Java_Edition_protocol/Server_List_Ping)
- [Minecraft Wiki – Protocol Packets](https://minecraft.wiki/w/Java_Edition_protocol/Packets)
- [Minecraft Wiki – Protocol History](https://minecraft.wiki/w/Minecraft_Wiki:Projects/wiki.vg_merge/Protocol_History)
- [Minecraft Wiki – Protocol and data versions](https://minecraft.wiki/w/Java_Edition_data_values/Protocol_and_data_versions)
- [Minecraft Wiki – RCON](https://minecraft.wiki/w/RCON)
- [Minecraft Wiki – Query](https://minecraft.wiki/w/Query)
- [Minecraft Wiki – RakNet](https://minecraft.wiki/w/RakNet)
- [Minecraft Wiki – Bedrock Edition protocol](https://minecraft.wiki/w/Bedrock_Edition_protocol)
- [Minecraft Wiki – Bedrock Login Sequence](https://minecraft.wiki/w/Minecraft_Wiki:Projects/wiki.vg_merge/Bedrock_Login_Sequence)
- [Minecraft Wiki – Minecraft Server Management Protocol](https://minecraft.wiki/w/Minecraft_Server_Management_Protocol)
- [Bedrock Wiki – RakNet Protocol](https://wiki.bedrock.dev/servers/raknet)
- [Bedrock Wiki – Bedrock Protocol](https://wiki.bedrock.dev/servers/bedrock)
- [PrismarineJS – minecraft-data bedrock proto.yml](https://github.com/PrismarineJS/minecraft-data/blob/master/data/bedrock/latest/proto.yml)
- [BungeeCord ProtocolConstants](https://github.com/SpigotMC/BungeeCord/blob/master/protocol/src/main/java/net/md_5/bungee/protocol/ProtocolConstants.java)

### 服务端/代理/插件

- [PaperMC](https://papermc.io/software/paper)
- [PaperMC – Velocity configuration](https://docs.papermc.io/velocity/configuration/)
- [Purpur](https://github.com/PurpurMC/Purpur)
- [Folia](https://github.com/PaperMC/Folia)
- [MinecraftForge](https://github.com/MinecraftForge/MinecraftForge)
- [Fabric](https://fabricmc.net/)
- [NeoForge](https://neoforged.net/)
- [GeyserMC – Setup](https://geysermc.org/wiki/geyser/setup/)
- [GeyserMC – Understanding the Config](https://github.com/GeyserMC/Geyser/wiki/Understanding-the-Config)
- [Floodgate](https://github.com/GeyserMC/Floodgate)
- [Dynmap Wiki](https://github.com/webbukkit/dynmap/wiki)
- [BlueMap API](https://deepwiki.com/BlueMap-Minecraft/BlueMap/7-bluemap-api)
- [Plan default config.yml](https://github.com/plan-player-analytics/Plan/blob/master/Plan/common/src/main/resources/assets/plan/config.yml)
- [LuckPerms – Web Editor](https://luckperms.net/wiki/Web-Editor)
- [LuckPerms – Self-hosting web interfaces](https://luckperms.net/wiki/Self-hosting-the-web-interfaces)
- [spark](https://github.com/lucko/spark)
- [EssentialsX](https://essentialsx.net/wiki/Home.html)
- [WorldGuard](https://worldguard.enginehub.org/en/latest/)
- [DiscordSRV](https://github.com/DiscordSRV/DiscordSRV)
- [ViaVersion](https://viaversion.com/)
- [Chunky](https://github.com/pop4959/Chunky)

### 面板/控制面/计费

- [Pterodactyl API Overview](https://docs.pterodactyl.io/v2/api)
- [Pterodactyl – Get websocket credentials](https://docs.pterodactyl.io/v2/api/client-api/clientGetWebsocketCredentials)
- [Pterodactyl Wings API notes](https://raw.githubusercontent.com/devnote-dev/ptero-notes/main/wings/README.md)
- [Pelican Panel install](https://pelican.dev/docs/panel/install/)
- [Pelican Panel repository](https://github.com/pelican-dev/panel)
- [Crafty Controller API OpenAPI](https://docs.craftycontrol.com/pages/developer-guide/api-reference/openapi-spec.yml)
- [Crafty Controller config](https://docs.craftycontrol.com/pages/getting-started/config/)
- [AMP API Python](https://pypi.org/project/ampapi/)
- [AMP – How to start with the API](https://github.com/CubeCoders/AMP/wiki/Developers:-How-do-I-start-working-with-AMP's-API%3F)
- [Multicraft docs](https://multicraft.org/site/docs)
- [MineOS-node](https://github.com/hexparrot/mineos-node)
- [TCAdmin Billing API](https://docs.tcadmin.com/billing-api/billing-api-examples/)
- [TCAdmin – Blesta module](https://docs.blesta.com/integrations/modules/tcadmin/)
- [LinuxGSM mcserver](https://linuxgsm.com/servers/mcserver/)
- [MCSManager API – instance](https://docs.mcsmanager.com/apis/api_instance.html)
- [MCSManager API – apikey](https://docs.mcsmanager.com/apis/get_apikey.html)
- [PufferPanel – Common problems](https://docs.pufferpanel.com/en/latest/guides/common-problems.html)
- [CloudNet](https://github.com/CloudNetService/CloudNet)
- [Agones GameServer spec](https://agones.dev/site/docs/reference/gameserver/)
- [Web-LGSM](https://github.com/BlueSquare23/web-lgsm)
- [SimpleCloud developer docs](https://simplecloud.app/docs/_llms/en/developer.md)
- [Cuberite Docker](https://github.com/mehmetahsen/cuberite-docker)
- [Eaglercraft server](https://github.com/yangchuansheng/eaglercraft-server)
- [WHMCS API credentials](https://docs.whmcs.com/8-10/system/authentication/api-credentials/)
- [Paymenter](https://github.com/Paymenter/Paymenter)
- [Blesta](https://www.blesta.com/)
- [itzg/docker-minecraft-server](https://github.com/itzg/docker-minecraft-server)
- [itzg WebSocket console](https://github.com/itzg/docker-minecraft-server/blob/master/docs/sending-commands/websocket.md)

### 安全/漏洞参考

- [Pterodactyl CVE-2025-49132 讨论](https://github.com/pterodactyl/panel/security/advisories)
- [Wings 安全公告 GHSA-g7vw-f8p5-c728](https://osv.dev/vulnerability/GHSA-g7vw-f8p5-c728)
- [Wings GHSA-pfvc-3p5h-x7h6](https://vulnerability.circl.lu/vuln/ghsa-pfvc-3p5h-x7h6)
- [RCON 端口扫描统计/风险](https://scansearch.net/en/resources/ports/25575/)
- [MCBrutal RCON 爆破 PoC](https://github.com/metah4cker/mcbrutal)

---

### 附：实施顺序建议

1. **第 1 周**：25565/tcp status+login（offline/online）、25575/tcp RCON、25565/udp Query；接入凭据/事件。
2. **第 2 周**：19132/udp RakNet + Geyser persona；legacy ping；favicon/player sample/MOTD 生成器。
3. **第 3 周**：Pterodactyl/Pelican Panel + Wings 仿真（登录、`/api/client`、`/api/application`、WebSocket、SFTP 2022）。
4. **第 4 周**：Crafty、AMP、MCSManager、Multicraft、TCAdmin；插件 Web（Dynmap/BlueMap/Plan/squaremap）。
5. **第 5 周**：Persona 一致性校验、反放大/限速、红队自测（用 mcstatus/rcon-cli/真实客户端）、文档与回归。
