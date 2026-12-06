# AimiliVPN V2.2.3 面板内一键升级

V2.2.2 修的是「看得准」，这一版修的是「升得动」：把版本页收干净，只留两个动作，检查更新和立即升级，升级不再需要登录服务器敲命令。

## 面板内直接升级

- 「版本与帮助」里检查到新版本后，出现「立即升级」按钮：下载正式 Release 源码包 → 校验 SHA-256 → 解压 → 语法自检 → 备份当前版本 → 替换文件 → 自动重启服务，全程在面板里完成。
- 升级过程实时回显阶段与文字进度（获取清单 / 下载 / 校验 / 解压 / 备份 / 替换 / 重启），重启阶段页面会自动刷新。
- 替换前把当前文件备份到 `vpngate_data/update_backup/v<旧版本>-<时间>/`，`vpngate_data` 里的账号、通道、节点数据完全不参与替换。
- 校验不过、包结构异常或语法检查不通过时直接中止，线上文件保持原样；失败原因写进面板状态和服务日志。
- 只有通过校验的正式 Release 才会被采用；Docker 部署仍提示用 `docker compose pull`，面板不接管镜像。

## 版本页精简

- 移除「项目源码」「正式版下载」「Telegram」「私有仓库 Token」「项目支持与 VPS 推荐」五块内容，弹窗只保留版本号、部署方式、检查更新与升级进度。
- 私有仓库改用配置文件带凭据：在 `vpngate_data/github_settings.json` 写入 `{"token": "github_pat_xxx"}`（权限 600，只勾 Contents: Read），也支持环境变量 `GITHUB_TOKEN`。检查更新与在线升级共用这份凭据。

## 延迟与本地化（沿用 V2.2.2）

- 不可用、检测中节点显示灰色「—」，不再出现“历史延迟很漂亮但连不上”。
- 实测值标「实测」，VPNGate 官方值标「公示」并加 `~` 前缀，tooltip 注明非本机探测。
- 节点详情拆「网络延迟 RTT」与「OpenVPN 握手」两行，握手耗时在连接成功时记录。
- 国家与地区名完成中文映射（ISO 3166-1 全表 249 项）。

## 升级说明

从 V2.2.2 起可直接在面板内升级。从 V2.2.1 或更早版本升级，因为需要引入新模块，先手动替换一次：

```bash
# 上传到安装目录（默认 /opt/aimilivpn）
vpngate_manager.py  vpn_utils.py  update_check.py  web_update.py
systemctl restart aimilivpn
```

之后即可在面板「版本与帮助 → 检查更新 → 立即升级」完成后续升级。

## 安装

```bash
curl -fsSL https://github.com/wanin/aimili-vpngate/releases/latest/download/install.sh -o aimili.sh && sudo bash aimili.sh
```

选择 **1 系统版** 或 **2 Docker 版**。

## 校验

- `python -m unittest discover -s tests` 共 90 项通过（新增在线升级：安装包路径校验、SHA-256 校验、发行包与镜像文件清单覆盖）。
- `py_compile` 全量通过；前端两段内联脚本 `node --check` 通过。
- 用真实 Release 资产跑通下载与 sha256 校验，用本地构建的源码包跑通解压、语法自检、备份、替换。

多通道改造细节与历史实测记录见 [`docs/CHANGES-multi-channel.md`](docs/CHANGES-multi-channel.md)。