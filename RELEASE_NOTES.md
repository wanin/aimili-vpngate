# AimiliVPN V2.2.2 延迟口径与版本检查

V2.2.1 之后的一次聚焦修正：把「延迟」这个最容易误判的数字拆开说清楚，把「版本」这件事从手改源码变成面板可查。

## 节点延迟不再骗人

- **不可用节点不再显示好看的历史延迟**：探测失败、检测中、尚未检测的节点统一显示灰色「—」，鼠标悬停提示「延迟为探测时点值，不代表可连接」。此前失败节点仍挂着上一次的低延迟数字，选谁谁不好用。
- **已连接节点不再显示「-」**：主连接与各附加通道会按当前出口给出实测值，取不到才显示灰色「—」，不再出现空值占位。
- **双口径角标**：本机探测值后标「实测」，VPNGate 官方公示值保留 `~` 前缀并标「公示」，tooltip 写明「非本机探测」。列表底部提示压缩为一句规则，不再靠猜。

## 节点详情拆成两行

- `网络延迟 RTT`：当前出口探测的往返时延，单位毫秒。
- `OpenVPN 握手`：从发起连接到隧道就绪的耗时，单位毫秒，连接成功时记录并缓存，未记录时显示「—（本次连接未记录）」。

两个数字含义不同，不再合并为一行「本机实测」。

## 国家与地区名本地化

- 内置完整 ISO 3166-1 国家代码中文表（249 项），并扩充 60 余条地区别名映射；前端在表外自动回退浏览器 `Intl.DisplayNames`。节点申报国家、IP 归属地不再中英混排。
- 已知局限：州 / 市级（如 Georgia、Atlanta）仍保留英文原名。

## 版本页恢复「检查更新」

- 面板「版本与帮助」新增「检查更新」，直接查 GitHub Releases 最新 tag 与本地 `VERSION` 比对，返回「已是最新 / 发现新版本（含更新命令）/ 无法检查」三种结果，网络异常只提示不红屏。
- 仓库为私有时，同一弹窗内可填**只读 Token**（细粒度 PAT，权限只勾 Contents: Read）。Token 保存在 `vpngate_data/github_settings.json`（权限 600），页面仅回显 `ghp_…cdef` 形式掩码，不写日志、不随导出泄露。
- 错误原因直说：`401/403` 提示「Token 无效或权限不足」，`404` 提示「仓库为私有或不存在」，限流与网络超时分别提示。
- 版本页的项目源码、正式版下载链接改由后端配置驱动，底部标注改为实际更新命令（源码版 `ml update`，Docker 版 `docker compose pull && docker compose up -d`）。

## 升级说明

源码部署（本次无配置文件与目录结构变更）：

```bash
sudo ml update
```

或用本 Release 的源码包覆盖 `vpngate_manager.py`、`vpn_utils.py`、`update_check.py` 后重启：

```bash
systemctl restart aimilivpn
```

Docker 部署：

```bash
docker compose pull && docker compose up -d
```

注意：`update_check.py` 是 V2.2.2 新增文件，只替换 `vpngate_manager.py` 会在启动时 `import update_check` 失败。

## 安装

```bash
curl -fsSL https://github.com/wanin/aimili-vpngate/releases/latest/download/install.sh -o aimili.sh && sudo bash aimili.sh
```

选择 **1 系统版** 或 **2 Docker 版**。安装器在登录页就绪后显示完整地址、账号和密码。

## 校验

- `python -m unittest discover -s tests` 共 87 项通过（新增延迟角标、详情行、版本检查、Token 掩码用例）。
- `py_compile` 全量通过；前端两段内联脚本 `node --check` 通过。

多通道改造细节与历史实测记录见 [`docs/CHANGES-multi-channel.md`](docs/CHANGES-multi-channel.md)。