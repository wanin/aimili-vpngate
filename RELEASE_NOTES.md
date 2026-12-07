# AimiliVPN V2.2.9 僵死隧道自愈 + 通道独立策略

## 僵死隧道检测与自愈

- 每条附加通道由独立守护线程维持，定时做出口健康探测；进程退出、监听线程终止或出口探测失败时自动重建通道。
- 新增僵死判定：连接建立超过 180 秒仍无中继流量、且出口探测不通，即标记为“隧道僵死（无流量且出口不通）”并重启该通道；健康检查通过后刷新心跳时间并清零连续失败次数。
- 自检页逐条展示守护线程是否运行、上次心跳时间、连续失败次数、出口 IP 与通道别名；守护线程不在时该通道显示 stopped。

## 每通道独立策略与别名

- #2 起的附加通道可单独设置：别名、固定国家、IP 类型（住宅 / 机房 / 不限）、节点标签关键词、选路优先级（延迟 / 评分 / 速度）。
- 节点标签关键词按子串、不区分大小写匹配节点编号、出口 IP、主机名、国家名与国家代码；留空表示不做标签限制。
- 策略保存后在下一次选路时生效，不影响主通道与其他通道；别名直接显示在通道卡片上。

## 修复

- 修复启动阶段前向引用导致管理配置加载异常被静默吞掉、网页端口回落到默认 8787 的问题。
- 前端保存失败时直接展示后端返回的具体错误，不再笼统提示“连接服务器失败”。

## 升级说明

面板内「版本更新 → 检查更新 → 立即升级」即可，也可 `sudo ml update`。

本次涉及 `vpngate_manager.py`、`proxy_server.py`，从 V2.2.8 手工升级：

```bash
# 上传到安装目录（默认 /opt/aimilivpn）后重启
vpngate_manager.py
proxy_server.py
systemctl restart aimilivpn
```

## 安装

```bash
curl -fsSL https://github.com/wanin/aimili-vpngate/releases/latest/download/install.sh -o aimili.sh && sudo bash aimili.sh
```

## 校验

- `python -m unittest tests.test_manager_logic` 共 115 项通过。
