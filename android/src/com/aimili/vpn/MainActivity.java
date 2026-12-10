package com.aimili.vpn.open;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.webkit.CookieManager;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;

import java.net.SocketTimeoutException;
import java.net.UnknownHostException;

public class MainActivity extends Activity {

    private static final String SP = "aimili_prefs";

    private boolean busy = false;

    private EditText etAddr, etSuffix, etUser, etPass;
    private TextView tvError, btnLogin;
    private CheckBox cbRemember;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_login);

        etAddr = findViewById(R.id.et_addr);
        etSuffix = findViewById(R.id.et_suffix);
        etUser = findViewById(R.id.et_user);
        etPass = findViewById(R.id.et_pass);
        tvError = findViewById(R.id.tv_error);
        btnLogin = findViewById(R.id.btn_login);
        cbRemember = findViewById(R.id.cb_remember);

        SharedPreferences sp = getSharedPreferences(SP, MODE_PRIVATE);
        boolean remember = sp.getBoolean("remember", true);
        cbRemember.setChecked(remember);
        etAddr.setText(sp.getString("addr", ""));
        etSuffix.setText(sp.getString("suffix", ""));
        etUser.setText(sp.getString("user", ""));
        if (remember) {
            etPass.setText(sp.getString("pass", ""));
        }

        btnLogin.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { doLogin(); }
        });
        etPass.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            public boolean onEditorAction(TextView v, int actionId, KeyEvent event) {
                doLogin();
                return true;
            }
        });
    }

    /** 把「地址 + 后缀」拼成完整的面板根地址，返回 null 表示不合法，原因写入 tvError */
    private String buildBaseUrl() {
        String raw = etAddr.getText().toString().trim();
        String suffix = etSuffix.getText().toString().trim();
        if (raw.isEmpty()) {
            showError("请填写服务器地址，例如 43.135.142.76:28787");
            return null;
        }
        String scheme = "http://";
        String lower = raw.toLowerCase();
        if (lower.startsWith("http://")) {
            raw = raw.substring(7);
        } else if (lower.startsWith("https://")) {
            scheme = "https://";
            raw = raw.substring(8);
        }
        raw = raw.replace(" ", "");
        while (raw.endsWith("/")) {
            raw = raw.substring(0, raw.length() - 1);
        }

        String host;
        String pathInAddr;
        int slash = raw.indexOf('/');
        if (slash < 0) {
            host = raw;
            pathInAddr = "";
        } else {
            host = raw.substring(0, slash);
            pathInAddr = raw.substring(slash + 1);
        }
        while (pathInAddr.endsWith("/")) {
            pathInAddr = pathInAddr.substring(0, pathInAddr.length() - 1);
        }

        // 只填 IP 时默认端口 8787
        if (!host.isEmpty() && host.indexOf(':') < 0) {
            host = host + ":8787";
        }

        if (host.isEmpty() || host.contains("/")) {
            showError("服务器地址格式不正确，例如 43.135.142.76:28787");
            return null;
        }

        // 后缀框优先；留空时用地址里自带的路径（支持直接粘贴完整登录链接）
        String path = suffix;
        while (path.startsWith("/")) path = path.substring(1);
        while (path.endsWith("/")) path = path.substring(0, path.length() - 1);
        if (path.isEmpty()) {
            path = pathInAddr;
        }
        if (path.isEmpty()) {
            showError("请填写安全后缀（登录链接里那串随机字符）");
            return null;
        }
        return scheme + host + "/" + path + "/";
    }

    private void showError(String msg) {
        if (msg == null || msg.isEmpty()) {
            tvError.setVisibility(View.GONE);
            tvError.setText("");
            return;
        }
        tvError.setText(msg);
        tvError.setVisibility(View.VISIBLE);
    }

    private void setBusy(boolean value) {
        busy = value;
        btnLogin.setText(value ? "正在登录…" : "登 录");
        btnLogin.setAlpha(value ? 0.6f : 1f);
        btnLogin.setEnabled(!value);
    }

    private void doLogin() {
        if (busy) return;
        final String base = buildBaseUrl();
        if (base == null) return;

        final String user = etUser.getText().toString().trim();
        final String pass = etPass.getText().toString();
        if (user.isEmpty()) {
            showError("请输入管理账号");
            etUser.requestFocus();
            return;
        }
        if (pass.isEmpty()) {
            showError("请输入安全密码");
            etPass.requestFocus();
            return;
        }

        hideInput();
        showError("");
        setBusy(true);

        new Thread(new Runnable() {
            public void run() {
                try {
                    final Api.Result r = Api.login(base, user, pass);
                    runOnUiThread(new Runnable() {
                        public void run() { onLoginResult(base, user, pass, r); }
                    });
                } catch (final Exception e) {
                    final String msg;
                    if (e instanceof UnknownHostException) {
                        msg = "地址无法解析：" + base;
                    } else if (e instanceof SocketTimeoutException) {
                        msg = "连接超时：" + base + "（网络慢或被拦截，开着 VPN/代理请先关掉）";
                    } else if (e instanceof java.net.ConnectException) {
                        msg = "无法连接（端口不通）：" + base;
                    } else {
                        msg = "网络错误：" + base + "（" + e.getClass().getSimpleName() + "）";
                    }
                    runOnUiThread(new Runnable() {
                        public void run() {
                            setBusy(false);
                            showError(msg);
                        }
                    });
                }
            }
        }).start();
    }

    private void onLoginResult(String base, String user, String pass, Api.Result r) {
        setBusy(false);
        if (!r.ok) {
            showError(r.error);
            return;
        }

        boolean remember = cbRemember.isChecked();
        getSharedPreferences(SP, MODE_PRIVATE).edit()
                .putBoolean("remember", remember)
                .putString("addr", etAddr.getText().toString().trim())
                .putString("suffix", etSuffix.getText().toString().trim())
                .putString("user", user)
                .putString("pass", remember ? pass : "")
                .apply();

        if (!r.cookies.isEmpty()) {
            CookieManager cm = CookieManager.getInstance();
            cm.setAcceptCookie(true);
            for (String c : r.cookies) {
                cm.setCookie(base, c);
            }
            cm.flush();
        }

        Intent it = new Intent(this, WebActivity.class);
        it.putExtra("url", base);
        it.putExtra("user", user);
        it.putExtra("pass", pass);
        it.putExtra("autofill", r.cookies.isEmpty());
        startActivity(it);
        overridePendingTransition(0, 0);
    }

    private void hideInput() {
        try {
            InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            View v = getCurrentFocus();
            if (imm != null && v != null) {
                imm.hideSoftInputFromWindow(v.getWindowToken(), 0);
            }
        } catch (Exception ignored) {
        }
    }
}
