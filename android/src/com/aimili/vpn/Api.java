package com.aimili.vpn.open;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 面板登录接口：POST /api/login  {"username":"..","password":".."}
 * 成功返回 200 + {"ok":true}，并下发会话 Cookie；
 * 失败返回 403 + {"ok":false,"error":"..","attempts_left":N}
 */
public class Api {

    public static class Result {
        public boolean ok;
        public String error = "";
        public List<String> cookies = new ArrayList<>();
    }

    public static Result login(String baseUrl, String username, String password) throws Exception {
        try {
            return attempt(baseUrl, username, password);
        } catch (java.net.SocketTimeoutException first) {
            // 弱网/首次握手慢，重试一次
            return attempt(baseUrl, username, password);
        }
    }

    private static Result attempt(String baseUrl, String username, String password) throws Exception {
        Result res = new Result();

        String endpoint = baseUrl.endsWith("/") ? baseUrl + "api/login" : baseUrl + "/api/login";
        HttpURLConnection conn = (HttpURLConnection) new URL(endpoint).openConnection();
        try {
            conn.setConnectTimeout(25000);
            conn.setReadTimeout(45000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("User-Agent", "AimiliVPN-Android/1.0.0");

            JSONObject payload = new JSONObject();
            payload.put("username", username);
            payload.put("password", password);
            byte[] body = payload.toString().getBytes("UTF-8");
            conn.setFixedLengthStreamingMode(body.length);

            OutputStream os = conn.getOutputStream();
            os.write(body);
            os.flush();
            os.close();

            int code = conn.getResponseCode();
            InputStream is = (code >= 400) ? conn.getErrorStream() : conn.getInputStream();
            String text = readAll(is);
            is = null;

            JSONObject json = null;
            try {
                json = new JSONObject(text == null ? "" : text);
            } catch (Exception ignored) {
            }

            boolean ok = (code == 200) && json != null && json.optBoolean("ok", false);
            if (ok) {
                res.ok = true;
                Map<String, List<String>> headers = conn.getHeaderFields();
                for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                    if (e.getKey() == null) continue;
                    if (!"set-cookie".equalsIgnoreCase(e.getKey())) continue;
                    for (String raw : e.getValue()) {
                        String pair = raw.split(";", 2)[0].trim();
                        if (pair.contains("=") && pair.indexOf('=') > 0) {
                            res.cookies.add(pair + "; path=/");
                        }
                    }
                }
            } else {
                String msg = json == null ? "" : json.optString("error", "");
                int left = json == null ? -1 : json.optInt("attempts_left", -1);
                if (msg.isEmpty()) {
                    msg = (code == 401 || code == 403)
                            ? "账号或密码不正确，请重新输入"
                            : "登录失败（HTTP " + code + "）";
                }
                if (left >= 0) {
                    msg = msg + "（剩余尝试次数 " + left + "）";
                }
                res.error = msg;
            }
        } finally {
            conn.disconnect();
        }
        return res;
    }

    private static String readAll(InputStream is) throws Exception {
        if (is == null) return "";
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        is.close();
        return new String(bos.toByteArray(), "UTF-8");
    }
}

