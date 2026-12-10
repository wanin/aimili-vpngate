package com.aimili.vpn.open;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.webkit.CookieManager;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

public class WebActivity extends Activity {

    private WebView webView;
    private ProgressBar progress;
    private TextView tvLoading;

    private String startUrl;
    private String username;
    private String password;
    private boolean autofill;
    private int autofillTries = 0;
    private boolean historyCleared = false;
    private boolean exiting = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_web);

        startUrl = getIntent().getStringExtra("url");
        username = getIntent().getStringExtra("user");
        password = getIntent().getStringExtra("pass");
        autofill = getIntent().getBooleanExtra("autofill", false);
        if (startUrl == null) {
            finish();
            return;
        }

        progress = findViewById(R.id.progress);
        tvLoading = findViewById(R.id.tv_loading);
        webView = findViewById(R.id.webview);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setLoadsImagesAutomatically(true);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        s.setBuiltInZoomControls(false);
        s.setSupportMultipleWindows(true);
        s.setJavaScriptCanOpenWindowsAutomatically(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        try {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        } catch (Exception ignored) {
        }

        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webView, true);

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                progress.setProgress(newProgress);
                progress.setVisibility(newProgress >= 100 ? View.GONE : View.VISIBLE);
            }
        });

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleUrl(url);
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(request.getUrl().toString());
            }

            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                tvLoading.setVisibility(View.VISIBLE);
                tvLoading.setText("正在进入管理面板…");
                progress.setVisibility(View.VISIBLE);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                progress.setVisibility(View.GONE);
                tvLoading.setVisibility(View.GONE);
                if (autofill && autofillTries < 2) {
                    autofillTries++;
                    injectLogin();
                    return;
                }
                checkLoginPage();
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request != null && request.isForMainFrame()) {
                    showRetry("网络连接失败，点击重试");
                }
            }

            @Override
            public void onReceivedError(WebView view, int errorCode, String description, String failingUrl) {
                showRetry("网络连接失败，点击重试");
            }
        });

        webView.loadUrl(startUrl);
    }

    private boolean handleUrl(String url) {
        if (url == null) return false;
        if (url.startsWith("http://") || url.startsWith("https://")) {
            return false;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception ignored) {
        }
        return true;
    }

    private void showRetry(String msg) {
        progress.setVisibility(View.GONE);
        tvLoading.setVisibility(View.VISIBLE);
        tvLoading.setText(msg);
        tvLoading.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                tvLoading.setOnClickListener(null);
                webView.reload();
            }
        });
    }

    /** 兜底方案：拿不到 Cookie 时，在页面内自动填充并提交登录表单 */
    private void injectLogin() {
        String js = "(function(){try{"
                + "var u=document.getElementById('username');"
                + "var p=document.getElementById('password');"
                + "if(!u||!p)return;"
                + "u.value=" + JSONObject.quote(username) + ";"
                + "p.value=" + JSONObject.quote(password) + ";"
                + "var f=document.getElementById('login_form');"
                + "if(f){if(typeof window.handleLogin==='function'){"
                + "f.dispatchEvent(new Event('submit',{cancelable:true,bubbles:true}));"
                + "}else{f.submit();}}"
                + "}catch(e){}})();";
        webView.evaluateJavascript(js, null);
    }

    /**
     * 页面加载完成后判断当前是「面板」还是「网站登录页」：
     * 面板页 -> 清空浏览历史，避免返回键退回网站登录页；
     * 登录页 -> 直接结束本页，回到 APK 自己的登录首页。
     */
    private void checkLoginPage() {
        String js = "(function(){try{"
                + "var f=document.getElementById('login_form');"
                + "var u=document.getElementById('username');"
                + "var p=document.getElementById('password');"
                + "return (f&&u&&p)?'L':'P';"
                + "}catch(e){return 'P';}})()";
        webView.evaluateJavascript(js, new ValueCallback<String>() {
            public void onReceiveValue(String value) {
                if (value == null) return;
                if (value.contains("L")) {
                    exitToNativeLogin("已退出登录，请重新登录");
                } else if (!historyCleared) {
                    webView.clearHistory();
                    historyCleared = true;
                }
            }
        });
    }

    private void exitToNativeLogin(String msg) {
        if (exiting) return;
        exiting = true;
        try {
            Toast.makeText(WebActivity.this, msg, Toast.LENGTH_SHORT).show();
        } catch (Exception ignored) {
        }
        finish();
    }

    @Override
    public void onBackPressed() {
        if (exiting) {
            super.onBackPressed();
            return;
        }
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            finish();
        }
    }

    @Override
    protected void onPause() {
        if (webView != null) webView.onPause();
        super.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) webView.onResume();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.loadUrl("about:blank");
            webView.stopLoading();
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}

