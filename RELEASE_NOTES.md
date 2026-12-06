# AimiliVPN V2.2.7 安全与轮询修复

这一版处理四项审计问题：升级接口不校验版本号、登录限速把管理员锁在门外、会话只存在内存、节点轮询每次全量下发。

## 升级接口必须校验版本号

- `/api/apply_update` 现在要求版本号符合 `x.y.z`，空串、乱码直接 400。
- 服务端自己向 GitHub 查一次最新 Release，确认请求的版本等于最新版、且高于当前版本，否则 409 并说明原因。前端传什么不再直接进入更新流程。
- 执行升级要求 10 分钟内重新验证过身份（`recent`），避免页面被诱导点击就让全网掉线。

## 登录限速不再锁住管理员

- 以前是先占额度再验密码，锁定期内输对密码也返回 429。现在先验凭据：密码正确就放行并清零计数，只有输错才计一次。
- 429 一定带 `Retry-After`，前端能显示还要等多久。
- 每 IP 10 次/60 秒之外增加全局 30 次/60 秒上限，慢速爆破也会被压住。

## 会话不再随重启丢失

- 会话写入 `vpngate_data/ui_sessions.json`（0600），启动时恢复。
- 只恢复没过期、且账号密码哈希与当前配置一致的会话；改密码后旧会话自动作废。

## 节点轮询只发变化

- 长轮询超时但内容没变时，返回 `{"revision": "...", "unchanged": true}`，约 54 字节，不再每轮重发全量节点表。
- 响应体超过 1 KB 且客户端支持时走 gzip：94 个节点的快照从 23 KB 压到 1.6 KB。
- 前端轮询间隔 150ms → 500ms，收到 `unchanged` 立刻重挂长轮询。

## 升级说明

面板内「版本更新 → 检查更新 → 立即升级」即可，也可 `sudo ml update`。

本次涉及 `vpngate_manager.py`，若从 V2.2.6 手工升级：

```bash
# 上传到安装目录（默认 /opt/aimilivpn）后重启
vpngate_manager.py
systemctl restart aimilivpn
```

## 安装

```bash
curl -fsSL https://github.com/wanin/aimili-vpngate/releases/latest/download/install.sh -o aimili.sh && sudo bash aimili.sh
```

## 校验

- `python tests/test_manager_logic.py` 共 108 项通过（新增 4 项：限速不锁正确密码、会话重启恢复、`unchanged` 短响应、升级版本校验）。
- 实测 94 节点快照：明文 23,308 B → gzip 1,640 B；`unchanged` 响应 54 B。