# AimiliVPN 安卓客户端（公开版）

把 AimiliVPN 面板包成原生安卓 App 的开源实现。包名 `com.aimili.vpn.open`，与私用版（`com.aimili.vpn`，内嵌固定节点）可以共存安装。

## 功能

- 登录页手动填写：服务器地址（`IP:端口`，只填 IP 时默认 `8787`）、安全后缀、管理账号、安全密码
- 登录走面板的 `POST /api/login`，成功后把会话 Cookie 注入 WebView 直接进面板，失败原样回显错误与剩余尝试次数
- 顶部可填完整登录链接（`http://ip:port/后缀/`），App 自动拆出地址与后缀；后缀优先于地址里的路径
- 在面板里点“退出登录”会检测到网站登录页并自动退回 App 登录页，不会卡在浏览器登录界面
- “记住地址与密码”用 `SharedPreferences` 本地保存

## 构建

纯 Android SDK 工具链离线打包，不需要 Gradle。需要 JDK 17+、Android SDK（`platforms/android-34`、`build-tools/34.0.0`），以及 R8 9.6.1（脚本首次运行会从 Google Maven 自动下载到 `build/r8.jar`）。

```powershell
# 按需修改 build.ps1 顶部的 JDK / SDK 路径
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

产物：`AimiliVPN-Public-<版本>.apk`（已用 keystore 中 v1+v2+v3 签名）。签名用的 `aimili-release.keystore` 不入库，自行用 `keytool` 生成后在 `build.ps1` 里指向即可。

## 说明

- 面板只对 `/{安全后缀}/` 前缀响应，根路径返回 400，因此 App 无法从 IP 反查后缀；后缀在后台 `vpngate_data/ui_auth.json` 的 `secret_path` 里，改了就在 App 里改。
- 全程 HTTP（面板默认不启用 TLS），账号密码在登录请求体里明文传输，建议只在可信网络下使用，或为面板配置 `UI_TLS_CERT` / `UI_TLS_KEY` 后填 `https://` 地址。
