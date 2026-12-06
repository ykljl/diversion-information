package cn.local.routetest;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.os.Build;
import android.os.SystemClock;

import com.chaquo.python.PyObject;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLException;

/** Android 网络适配层。TLS 和 VPN 路由交给系统，回显校验交给共用的 Python 逻辑。 */
final class NetworkProbe {
    record Target(String name, String host, String group, String url, String echo) {
        static Target fromJson(JSONObject data) {
            return new Target(data.optString("name"), data.optString("host"),
                    data.optString("group"), data.optString("url"), data.optString("echo"));
        }
    }

    record Result(String status, long millis, String quality, String ip, String location, String country) {}

    record Location(String label, String country) {}

    record NetworkInfo(String local, String dns) {}

    private final PyObject python;
    private final Map<String, Location> locations = new ConcurrentHashMap<>();

    NetworkProbe(PyObject python) {
        this.python = python;
    }

    /** 从 Android 活动网络读取本机接口和 DNS 配置；VPN 可以提供自己的虚拟接口。 */
    static NetworkInfo networkInfo(Context context) {
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        LinkProperties props = manager == null ? null : manager.getLinkProperties(manager.getActiveNetwork());
        if (props == null) return new NetworkInfo("未识别", "系统未提供 DNS 配置");
        List<String> addresses = new ArrayList<>();
        for (LinkAddress entry : props.getLinkAddresses()) {
            if (!entry.getAddress().isLinkLocalAddress()) addresses.add(entry.getAddress().getHostAddress());
        }
        List<String> servers = new ArrayList<>();
        for (var server : props.getDnsServers()) servers.add(server.getHostAddress());
        String interfaceName = props.getInterfaceName();
        String local = addresses.isEmpty() ? "未识别" : android.text.TextUtils.join("、", addresses);
        if (interfaceName != null) local += "（接口 " + interfaceName + "）";
        String dns = servers.isEmpty() ? "系统未提供 DNS 配置" : android.text.TextUtils.join("、", servers);
        if (Build.VERSION.SDK_INT >= 28 && props.isPrivateDnsActive()) {
            String privateName = props.getPrivateDnsServerName();
            dns += privateName == null ? "\n系统私人 DNS 已启用" : "\n系统私人 DNS " + privateName;
        }
        return new NetworkInfo(local, dns);
    }

    /** 对目标域名发起一次 HTTPS 请求，禁止跳转以保留证据来源。 */
    Result check(Target target) {
        long start = SystemClock.elapsedRealtime();
        HttpsURLConnection connection = null;
        int status = 0;
        String echo = "";
        try {
            connection = open(target.url());
            connection.setRequestMethod(target.echo().equals("trace") ? "GET" : "HEAD");
            status = connection.getResponseCode();
            if (target.echo().equals("trace") && status == 200) {
                try (InputStream input = connection.getInputStream()) {
                    echo = readSmall(input);
                }
            } else if (!target.echo().isEmpty() && !target.echo().equals("trace")) {
                String value = connection.getHeaderField(target.echo());
                echo = value == null ? "" : value;
            }
        } catch (IOException error) {
            if (status <= 0) {
                String message = error instanceof SocketTimeoutException ? "连接超时"
                        : error instanceof UnknownHostException ? "域名解析失败"
                        : error instanceof SSLException || error.getCause() instanceof CertificateException
                        ? "安全连接验证失败" : "连接失败";
                return new Result(message, -1, "red", "", "", "");
            }
        } finally {
            if (connection != null) connection.disconnect();
        }
        long elapsed = SystemClock.elapsedRealtime() - start;
        try {
            JSONObject data = new JSONObject(python.callAttr("probe_result", target.host(), target.echo(),
                    status, elapsed, echo).toString());
            String ip = data.optString("address");
            String region = data.optString("region");
            Location location = ip.isEmpty() ? new Location("", "") : locations.computeIfAbsent(ip, NetworkProbe::locate);
            String country = location.country().isEmpty() ? region : location.country();
            String statusText = status >= 200 && status < 300 ? "请求成功"
                    : status < 400 ? "站点返回跳转" : "收到站点响应";
            return new Result(statusText + "（HTTP " + status + "）", elapsed,
                    data.optString("quality", "red"), ip,
                    location.label().isEmpty() ? region : location.label(), country);
        } catch (Exception error) {
            return new Result("无法读取检测结果", -1, "red", "", "", "");
        }
    }

    /** 统一启用系统 HTTPS 证书校验，限制等待并避免使用持久缓存。 */
    private static HttpsURLConnection open(String url) throws IOException {
        HttpsURLConnection connection = (HttpsURLConnection) new URL(url).openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        connection.setConnectTimeout(4500);
        connection.setReadTimeout(5000);
        return connection;
    }

    /** 只读诊断正文，避免正常网页或异常回应占用大量内存。 */
    private static String readSmall(InputStream input) throws IOException {
        try (ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[1024];
            int count;
            while ((count = input.read(buffer)) >= 0) {
                if (output.size() + count > 16384) throw new IOException("响应超限");
                output.write(buffer, 0, count);
            }
            return new String(output.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /** 仅向数据库查询已经验证为公网地址的回显，返回地区和运营商。 */
    private static Location locate(String ip) {
        HttpsURLConnection connection = null;
        try {
            connection = open("https://ipwho.is/" + ip + "?fields=success,country,country_code,region,city,connection.isp");
            if (connection.getResponseCode() != 200) return new Location("", "");
            try (InputStream input = connection.getInputStream()) {
                JSONObject data = new JSONObject(readSmall(input));
                if (!data.optBoolean("success")) return new Location("", "");
                List<String> parts = new ArrayList<>();
                for (String key : new String[]{"country", "region", "city"}) {
                    String value = data.optString(key);
                    if (!value.isEmpty() && !parts.contains(value)) parts.add(value);
                }
                JSONObject provider = data.optJSONObject("connection");
                String isp = provider == null ? "" : provider.optString("isp");
                if (!isp.isEmpty()) parts.add(isp);
                String country = data.optString("country_code");
                if (!country.matches("[A-Za-z]{2}")) country = "";
                return new Location(android.text.TextUtils.join(" · ", parts), country);
            }
        } catch (Exception error) {
            return new Location("", "");
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}
