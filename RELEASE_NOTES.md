# AimiliVPN V2.2.6 版本检查改为公开仓库

版本检查与在线升级不再需要任何 Token。仓库是公开的，直接读 Release 就行；要更新时把仓库切 public，升完想切回 private 也不影响已经装好的版本。

## 检查更新不再读凭据

- 删掉 `vpngate_data/github_settings.json` 这条通路，以及 `GITHUB_TOKEN` / `GH_TOKEN` 环境变量回退。代码里不再拼 `Authorization` 头，请求就是一个普通匿名请求。
- 删掉写入 Token 的 `/api/github_token` 接口，面板上也没有任何地方再提示「写只读 Token」。
- `update_check` 的三个函数去掉了 `token` 参数：`check_latest_release(repo, current_version)`、`list_release_assets(repo)`、`download_asset(asset_url, dest)`。

## 私有仓库的提示改成人话

命中 404 时提示：

> 仓库为私有或不存在：需要更新时请把 GitHub 仓库设为 public，本功能不需要 Token

403/401 时提示「GitHub 拒绝访问：仓库可能为私有，请先设为 public」。不会再让人去找一个已经不存在的配置文件。

## 升级说明

面板内「版本更新 → 检查更新 → 立即升级」即可，也可 `sudo ml update`。

从 V2.2.1 及更早版本升级，仍需手动放一次模块再重启：

```bash
# 上传到安装目录（默认 /opt/aimilivpn）后重启
vpngate_manager.py  vpn_utils.py  update_check.py  web_update.py
systemctl restart aimilivpn
```

## 安装

```bash
curl -fsSL https://github.com/wanin/aimili-vpngate/releases/latest/download/install.sh -o aimili.sh && sudo bash aimili.sh
```

## 校验

- `python tests/test_manager_logic.py` 共 104 项通过。
- 实测（无 Token、无代理）：`check_latest_release` 返回 `2.2.5`、`has_update: false`；`list_release_assets` 取到 5 个资产；`download_asset` 下载源码包 394,744 B，`sha256sums.txt` 校验通过。