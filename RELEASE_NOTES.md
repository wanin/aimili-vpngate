# AimiliVPN V2.2.4 界面精修

一次纯前端收尾：通道行的列终于对齐了，管理菜单的说法统一了，面板里那堆没人用的样式删掉了。功能逻辑与 V2.2.3 一致，含面板内一键升级。

## 通道行四列对齐

- 「代理状态」卡里每条通道改成固定列宽网格：通道名 142px、代理地址 190px、出口 IP 178px、国家 · 延迟自适应、按钮右对齐。
- 改前「代理通道 #1（主）」比其它通道名宽，会把同一行后面的出口 IP 和延迟往右顶，三行看下来是锯齿状；现在四列在所有行上起始位置一致。
- 出口 IP 与延迟不再折行（`white-space: nowrap`），窄屏 820px 以下自动退回横向换行，不会挤成竖排单字。

## 管理菜单文案统一

- 「代理与路由」→ **代理路由**
- 「登录与安全」→ **登录安全**
- 「版本与帮助」→ **版本更新**（弹窗标题同步）
- 通道节点弹窗里那句「请在管理 → 代理与路由把 IP 出站类型改为全部」也跟着更名。

## 清理废弃样式

- 删除「项目支持与 VPS 推荐」删除后遗留的全部选择器：`.vps-links`、`.vps-item`、`.vps-tag`、`.tag-normal`、`.tag-premium`、`.vps-desc`、`.vps-btn`、`.vps-footer`、`.forum-link` 及其 hover 规则、只服务 `.vps-links` 的 `@media` 断点。
- 一并删除 `.about-links`、`.about-links a`、`.project-links summary`。
- 内联样式表净减约 110 行，面板每次加载少发这部分 CSS。

## 面板内一键升级（沿用 V2.2.3）

- 「版本更新」里检查到新版后，点「立即升级」自动完成：下载正式 Release 源码包 → SHA-256 校验 → 解压 → 语法自检 → 备份到 `vpngate_data/update_backup/` → 替换文件 → 自动重启，全程有阶段进度，失败则线上文件原样不动。
- 私有仓库需在 `vpngate_data/github_settings.json` 写入只读 Token（`{"token":"github_pat_..."}`，权限 600，只勾 Contents: Read），或设环境变量 `GITHUB_TOKEN`。

## 升级说明

面板内「版本更新 → 检查更新 → 立即升级」即可；也可 `sudo ml update`。

首次从 V2.2.1 及更早版本升级，需要手动放一次新模块：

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

- `python -m unittest discover -s tests` 共 91 项通过（新增菜单文案与废弃样式回归断言）。
- `py_compile` 全量通过；前端两段内联脚本 `node --check` 通过。
- 通道行布局用无头 Chrome 在 1353px 与 760px 两个宽度下渲染确认：宽屏四列对齐，窄屏正常换行。