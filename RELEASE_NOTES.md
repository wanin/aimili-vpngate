# AimiliVPN V2.3.9 VPNGate 累积池 · 池源 CDN 优先 · SSL 菜单渲染修复

## VPNGate 累积池（新增取源）

- 新增第四个节点来源：`GeorgeXie2333/vpngate-list-mirror` 的累积池清单 `pool/servers.json`，只收 `present_in_latest_source` 为真且探针状态为 `verified` 的节点，单轮上限 `POOL_MAX_NODES=200`。
- 与既有来源按出口 IP 并集，主源优先、重复 IP 保留主列表那一份，总数仍受 `MAX_SCAN_ROWS` 约束；原「官方 HTTPS → GitHub Pages → 官方 HTTP → 镜像 HTTP」链路与并集补充顺序完全不变。
- 单个节点拉配置失败只记 `[pool] 跳过池节点 <ip>` 并继续，不影响整轮；默认开启，`VPNGATE_POOL_SOURCE=0` 关闭。

## 池清单 · CDN 优先与三级回退

- 清单默认走 jsDelivr CDN（`POOL_BASE_URL`），失败依次回退 `gh-proxy.com` 前缀代理与 `raw.githubusercontent.com`，可用 `VPNGATE_POOL_FALLBACK_BASE_URLS` 覆盖。
- 原因：池清单约 7.1 MB，直连 `raw.githubusercontent.com` 在部分线路只有 3 KB/s，40 秒总时限内必然截断（实测报 `Expecting ',' delimiter`）。改走 CDN 后同机 25 秒内拿到 20 个 verified 候选。

## SSL 子菜单 · 渲染修复

- SSL 子菜单改为独立缓冲区整体渲染，不再与滚屏日志叠字；选 0 直接返回，不再二次回车。
- `configure_ssl` 纳入免回车白名单，非交互调用不再卡在输入。
- 状态页与 `ml ssl status` 的访问地址按 TLS 实际状态显示 `https://<域名>` 或 `http://<公网IP>`，并新增「访问地址」行。

## 面板在线升级 · 菜单自动同步

- `web_update.py` 新增 `refresh_menu()`：升级落地新 `install.sh` 后按 heredoc 重新生成 `/usr/bin/ml`，避免只换脚本、菜单仍是旧版。
- 注意：2.3.8 → 2.3.9 这次升级执行的是旧 `web_update.py`，`refresh_menu()` 不会自动触发，`/usr/bin/ml` 需随包手工覆盖；2.3.9 之后的升级才会自动同步。

## 兼容性

- 池子默认开启但不改原取源判定：任一主源成功即返回，池子只在并集阶段追加。
- 关闭开关 `VPNGATE_POOL_SOURCE=0`；清单源顺序可用 `VPNGATE_POOL_FALLBACK_BASE_URLS` 调整。
- systemd 单元 `EnvironmentFile=-/etc/default/aimilivpn` 带 `-`，该文件不存在不报错，无需新建。

## 校验

- `python -m unittest discover -s tests` 共 160 项通过。
- 新增用例：`test_pool_source_keeps_only_live_verified_unblocked_nodes`、`test_pool_source_falls_back_to_next_mirror`。

---

# AimiliVPN V2.3.8 SSL 证书菜单 · 镜像回滚防护 · 通道自动接回 · 取源兜底

## SSL 证书 · 内置菜单（`ml ssl`）

- 新增 SSL 模块，证书申请与续签全部在 `ml` 菜单内完成：菜单 `s` 入口或命令 `ml ssl issue <域名> [dns|http]`、`ml ssl renew`、`ml ssl status`、`ml ssl off`。
- 两套独立验证方式，互不依赖：
  - **Cloudflare DNS-01**：只需 API Token（Zone.DNS 编辑权限），不需要 80 端口，域名解析可以先不指向本机。
  - **HTTP-01**：用 80 端口做验证，适合没有 Cloudflare 账号、域名直接解析到本机的情况。
- 使用 Let's Encrypt，密钥算法统一 `ec-384`（不再使用 `ec-256`）。
- 签发后自动开启面板 HTTPS 并重启服务；acme.sh 自带续期 cron（剩余 30 天自动续），续期成功自动重启服务，无需手工操作；菜单里的续期项作为手动兜底。
- 交互式选择验证方式时对 EOF 做了保护，非交互环境（管道、脚本调用）不会崩溃退出。
- 申请失败时按「Token 权限不足 / 域名 NS 未托管在 Cloudflare / DNS 传播超时」给出排查方向，并提示删除 `_ecc` 残留后重试。

## 面板 TLS · Python 3.12 兼容

- `ssl.wrap_socket` 改为 `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` + `load_cert_chain` + `wrap_socket`。`ssl.wrap_socket` 在 Python 3.12 已被移除，此前启用 TLS 会直接报错。

## 镜像快照 · 回滚防护

- 新增 `guard_mirror_rollback`：镜像快照只允许向前推进，本次生成时间早于上次已接受值即判为回滚，直接放弃该源，不落缓存。
- 容忍窗口默认 300 秒（环境变量 `VPNGATE_MIRROR_ROLLBACK_TOLERANCE_SECONDS` 可调），用于吸收 CDN 与本地时钟抖动，不构成放行旧快照的依据。

## 代理通道 · 重启自动接回

- 各附加通道记录上次成功连上的节点（`channel_last_nodes.json`），服务重启、升级或崩溃拉起后自动按上次节点接回，不再掉回空闲且不监听端口。
- 手动断开的通道仍由 `disabled_channel_indexes` 拦住，不会被自动拉起。

## 取源兜底 · 超时放宽

- 在线源全部失败时，经已建立的通道出口补拉官方源与镜像源，避免完全断流。
- API 拉取超时、源总时限与并集补充时限统一放宽到 30 秒，弱网和跨境线路下不再过早放弃。

## 修复

- `ml ssl status` 的「剩余 X 天」此前恒显示 None：`openssl x509 -enddate` 输出键为 `notAfter`，代码按 `enddate` 取值未做归一化，已修正。

## 兼容性

- 未使用 SSL 的机器行为不变：没有 `certs/`、`acme/` 与 systemd drop-in 时面板仍是 HTTP。
- 新增状态文件 `channel_last_nodes.json`，缺失时按空处理；旧配置可直接沿用。
- 升级不会删除 `certs/`、`acme/`、`ui_auth.json` 与 `/root/.acme.sh`。

## 校验

- `python -m unittest discover -s tests` 共 158 项通过。

---

# AimiliVPN V2.3.7 通道 IP 白名单 · 多视角并集补充 · 镜像拉取有限重试

## 通道凭证 · IP 白名单

- 每条代理通道的访问凭据新增「IP 白名单」：可填 IPv4/IPv6 单 IP 或网段（CIDR），逗号、空格、分号、顿号分隔；保存时校验非法条目并拒绝落盘。
- 白名单留空即关闭来源限制，仅靠账号口令鉴权；命中白名单后仍需填写账号口令。本机回环 `127.0.0.1` / `::1` 及整个回环段始终免密，不查白名单。
- 面板「SOCKS5 访问凭据」弹窗在账号口令下方提供白名单输入框与说明；`/api/channel_auth` 返回并回显 `allow_ips`，提交链路同步透传。
- 白名单只认 IP / 网段，不支持域名、国家或地区名；前置 NAT / 反代时应填其出口 IP。

## 节点源 · 多视角并集与通道补充

- 主源之外的补充视角按出口 IP 去重并入候选池，只补主源没有的节点，总条数仍受单轮扫描上限约束。
- 官方源失败时，可经现有已建立的通道作为补充取源；补充视角独立设超时，失败不拖垮主流程。

## 镜像快照 · 拉取有限重试

- GitHub Pages 镜像构建脚本对拉取快照增加有限重试：默认 3 次，退避 5 / 10 / 20 秒；仅对限流 429、5xx 与网络/超时类故障重试，4xx 等确定性错误直接失败。
- 响应携带 `Retry-After` 时按其秒数等待（上限 60 秒）；重试次数可由环境变量 `MIRROR_FETCH_ATTEMPTS` 覆盖。失败轮次不写旧快照，发布页保留上一次成功产物。

## 兼容性

- 通道凭证新增 `allow_ips` 字段，缺省或非法条目按空名单处理，旧配置可直接沿用；回环免密与账号口令校验逻辑不变。

---

# AimiliVPN V2.3.6 出口检测窄屏不换行 · 通道标签多国与三种匹配模式

## 出口检测卡片对齐修正

- 窄屏（≤760px）下出口 IP 不再从中间折行：`出口 IP:` 标签与地址同一行显示，`.proxy-probe-ipblock` 加 `white-space: nowrap; flex: none`，`.proxy-probe-ip` 由 `overflow-wrap: anywhere` 改为 `normal`。
- 新增 `@media (max-width: 760px)` 两行网格：第一行通道名 + 状态徽章，第二行出口 IP + 延迟；宽屏仍为四列网格，通道名 / 徽章 / 出口 IP / 延迟各自成列，延迟右对齐等宽数字。

## 通道策略 · 节点标签关键词

- 支持多关键词：`JP,KR` 表示日本或韩国，逗号、空格、中文逗号、分号均可分隔，命中任一即通过；长度上限由 24 提升到 64。
- 两位字母按国家代码精确匹配（`country_short` / 国家名相等），不再走子串搜索，避免 `kr` 命中主机名 `kr-node.example` 这类误判；三个字符以上的关键词仍按 IP / 主机名 / 国家名包含匹配。
- 保存链路单独使用宽松清洗函数，逗号等分隔符不再被过滤（修复 `RU,JP` 存成 `RUJP` 的问题）。

## 通道策略 · 标签匹配方式（新增，三选一）

- **并集**（默认）：任一关键词命中即进入候选池，按选路优先级取最优；与旧版本行为一致。
- **顺序降级**：按书写顺序逐档尝试，前一档有可用节点就不再往后看；`RU,JP` 表示优先 RU，RU 无可用节点才降级到 JP。
- **优先回切**：在顺序降级基础上增加回切——当前不在第一档时，每 60 秒评估一次，第一档恢复可用且通道空闲（无活跃连接、近期无流量）就自动切回；有业务流量时跳过，不打断连接。

## 其他

- 后端固定国家字段支持 `US,JP` 多值写法（面板下拉仍为单选，多国请用标签关键词）。
- 策略弹窗内的候选节点预览同步支持三种分档逻辑，预览数量与实际选路一致。

## 兼容性

- 通道策略新增 `tag_mode` 字段，缺省或非法值按「并集」处理，旧配置行为不变；标签为空时该字段自动归空。
- 端口、代理通道、节点与鉴权数据格式未变，旧版 `ui_auth.json` / `ui_sessions.json` 可直接沿用。

---

# AimiliVPN V2.3.5 网关自检卡片收敛为一行

- 网关自检里每条通道卡片只保留：通道名 + 运行状态徽章 + 一行详情（监听 · 网卡 · 出口 IP · 上次心跳 · 运行状态），去掉此前新增的独立「心跳」「网卡」两行，避免一卡三行、信息重复。
- 主通道详情与 2/3 号通道完全同构：`监听: 127.0.0.1:7928 · 网卡 tun0 · 出口 x.x.x.x · 上次心跳 HH:MM:SS · 主进程运行中`。
- `/api/gateway_status` 不再返回 `heartbeat` / `nic` 两个对象，信息合并进 `details`，接口更干净。
- 卡片详情行加 `line-height: 1.6` 与 `word-break: break-word`，长行折行后依然对齐、不溢出。

---

# AimiliVPN V2.3.4 主通道信息与附加通道对齐

- 网关自检里通道 #1（主通道）的详情由「监听地址」一句，扩展为与 #2/#3 相同的信息结构：监听地址 · 网卡 tun0 · 当前节点 · 实际出口 IP · 实测延迟（仅在有值时显示）。
- 心跳、网卡两行在主通道同步展示，与附加通道口径一致。
- 面板已无任何实时流量统计（在线连接数以外的累计连接、上下行字节、运行时长、清零按钮均不存在），本版无新增统计项。

---

# AimiliVPN V2.3.3 网关自检补全 · 下线流量统计

## 网关自检新增心跳与网卡

- 每条代理通道（含通道 #1 主通道）的自检卡片新增两行结构化信息：
  - **心跳**：最近一次心跳时间、距今秒数、后台巡检周期、当前在线连接数。主通道取节点巡检/测速/同步三个后台线程的心跳，附加通道优先取自身最近健康时间。
  - **网卡**：隧道网卡（tun0 / tunN）的 IP、MTU、operstate，以及默认路由所在物理出口网卡的 IP、MTU、operstate。
- 自检接口 `/api/gateway_status` 的每条服务新增 `heartbeat` 与 `nic` 字段，原有 `details` 文本保持不变。

## 下线实时流量统计

- 通道卡片与网关自检不再显示「在线 / 累计连接 / ↓↑ 流量 / 运行时长」，`/api/channel_traffic_reset` 清零接口一并删除。
- `proxy_server` 不再累计 `rx_bytes` / `tx_bytes` / `total_conn` 三个计数器，转发路径上少一次字典写入；`last_traffic` 时间戳保留，仍供通道定时轮换的「空闲判断」使用，行为不变。

## 兼容性

- 通道、代理端口、节点数据格式未变；旧版本 `ui_auth.json`、`ui_sessions.json` 可直接沿用。
- 面板侧仅前端展示与自检字段调整，代理与隧道行为不受影响。

---

# AimiliVPN V2.3.2 安全巡检整改

按 2026-12-09 只读安全巡检结论逐条整改，全部为面板侧加固，不改动通道与代理行为。

## 登录与鉴权

- **限速窗口内不再执行 PBKDF2**：登录失败触发限速后，后续请求在口令校验前直接返回 429 并带 `Retry-After`，不再白烧 600,000 次迭代。代价是限速期内正确密码也要等窗口结束。
- **登录校验并发槽**：同时执行的 PBKDF2 校验上限为 `UI_LOGIN_PBKDF2_SLOTS`（默认 4），槽位耗尽直接 429，避免并发登录把 CPU 打满。
- **会话 token 摘要落盘**：`ui_sessions.json` 的键改为浏览器 token 的 SHA-256，文件泄露无法直接复用会话。升级后旧版本的明文会话键会被丢弃，管理员需重新登录一次。

## 敏感操作二次确认

- 修改账号 / 密码 / 端口 / 安全后缀、以及面板在线升级，除「最近 10 分钟登录过」外还必须提交当前管理密码（前端已加输入框）。
- 关闭开关 `UI_SENSITIVE_REAUTH=0` 可退回旧行为；首次初始化尚未设置密码时不做二次确认。

## 浏览器安全头

- 新增 `Content-Security-Policy`（`default-src 'self'`、`object-src 'none'`、`frame-ancestors 'none'`、`form-action 'self'`，脚本与样式因内联暂用 `'unsafe-inline'`）。
- 新增 `Permissions-Policy`（摄像头 / 麦克风 / 地理位置等全部禁用）、`Cross-Origin-Opener-Policy: same-origin`、`Cross-Origin-Resource-Policy: same-origin`。

## 状态与部署一致性

- `/api/nodes` 每次按真实黑名单列表重算 `blacklisted_nodes`，修复自动拉黑到期后计数残留。
- 连接被取消时显式把状态文案改为「连接已取消」，不再保留「正在建立连接」之类的旧描述。
- `compose.yaml` 默认镜像标签由 `2.1` 改为 `2.3.2`；README 中「不提供在线检查更新入口」「通道口令明文可见」两处过期描述同步修正。

## 兼容性

- 未设置 `UI_SENSITIVE_REAUTH`、`UI_LOGIN_PBKDF2_SLOTS` 时使用默认值；通道、代理端口、节点数据格式均未变更。
- 升级本版需重新登录一次（旧明文会话键失效）。

---

# AimiliVPN V2.3.1 安全加固 · 通道流量统计

## 安全加固

- 通道代理口令不再以明文落盘、不再回传前端；旧配置里残留的明文字段在加载时自动清除，仅保留 PBKDF2 哈希。已设过口令后，凭据弹窗口令框留空即沿用原口令，需要修改时重新输入。
- 可选内置 HTTPS：通过 `UI_TLS_CERT` / `UI_TLS_KEY` 指定证书与私钥路径后启用；未配置时保持 HTTP，行为不变。启用后会话 Cookie 自动带 `Secure` 并返回 HSTS。
- 响应头不再暴露底层 HTTP 库与 Python 版本；未预期的后端异常不再把内部路径 / 堆栈回传前端，细节仅写入后台日志。
- 写接口保留同源（Origin / Sec-Fetch-Site）校验与会话 Cookie `SameSite=Strict`。

## 通道流量与在线统计

- 网关状态面板按通道展示当前在线连接数、累计连接次数、上下行流量（↓ 下行 / ↑ 上行）与运行时长，支持单通道一键清零。

## 兼容性

- 未配置 TLS 证书、未使用新接口时，行为与上一版一致；旧 `ui_auth.json` 中的明文字段在下次加载 / 保存时自动清理。

---

# AimiliVPN V2.3.0 黑名单管理 · 通道定时轮换 · 代理出口鉴权

## 节点黑名单管理

- 节点详情弹窗新增「拉黑 / 解除拉黑」按钮，与收藏、复测并列；手动拉黑长期有效。
- 管理菜单新增「节点黑名单」弹窗：查看全部被拉黑节点、单条解除或一键清空。
- 节点列表筛选行新增「只看拉黑」复选框；因连通性失败自动拉黑的节点到期后仍会自动恢复候选。

## 通道级定时轮换出口

- 每条通道可单独设置轮换间隔（分钟），填 0 关闭；有效值 5 ~ 1440 分钟。
- 到点后通道空闲即自动换一个出口；当前有活跃连接或近期有流量时跳过本轮，下次巡检再判断。
- 手动切换节点后计时重新开始；定时轮换与故障自愈相互独立，关闭轮换不影响断线重连。

## 代理入口鉴权与公网接入（按通道设置）

- 通道卡片「凭据」按钮按通道序号单独保存入口账号口令；后台切换或更换出口节点不影响入口地址与账号口令。
- 没有全局公网总开关：是否对外开放由每条通道在凭据弹窗里单独勾选。**勾选「允许公网其他设备通过 SOCKS5 接入」**后该通道以 `0.0.0.0` 绑定现有代理端口，且必须设置账号口令；不勾选则只监听本机回环，外地来源直接拒绝。
- 开放公网时账号、口令必填；「随机生成账号和口令」按钮可同时重生成；口令框带「显示 / 隐藏」眼睛开关。口令在面板内明文可见以便回看随机值，同时仍保留 PBKDF2 哈希用于校验；`ui_auth.json` 权限 0600。
- 本机回环地址（127.0.0.1、::1 等）直连免账号密码；外地/非回环 IP 才校验账号口令。未开放公网的通道对外地一律拒绝；本次不做通用来源 IP 白名单。

## 公网代理接入（复用内网端口段）

- 入口端口从基础端口 7928 起顺延，上限 20 条通道；未开放公网的通道绑定本机回环地址。
- 不再分配高位随机端口；接入地址为 `socks5://账号:口令@公网主机:通道端口`，安全组只放行你对外开放的那些通道端口即可。回环地址始终免密。
- 旧版本的全局「允许外部设备通过公网接入代理」开关不再读取，公网开放状态以各通道凭据弹窗的勾选为准；旧 `enabled` 字段自动按通道公网开放兼容。

## 兼容性

- 旧配置没有黑名单、轮换、鉴权相关字段时行为与上一版一致；轮换间隔缺省按 0（关闭）处理。

## 升级说明

面板内「版本更新 → 检查更新 → 立即升级」即可，也可 `sudo ml update`。

本次涉及 `vpngate_manager.py`、`proxy_server.py`、`auth_store.py`，从 V2.2.10 手工升级：

```bash
# 上传到安装目录（默认 /opt/aimilivpn）后重启
vpngate_manager.py
proxy_server.py
auth_store.py
systemctl restart aimilivpn
```

## 安装

```bash
curl -fsSL https://github.com/wanin/aimili-vpngate/releases/latest/download/install.sh -o aimili.sh && sudo bash aimili.sh
```

## 校验

- `python -m unittest tests.test_manager_logic` 共 132 项通过。
