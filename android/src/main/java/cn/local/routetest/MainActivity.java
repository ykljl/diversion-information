package cn.local.routetest;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.GradientDrawable;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ImageSpan;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** 中文安卓界面。表格每个站点只占一个卡片，点开后才显示 DNS 详情。 */
public final class MainActivity extends Activity {
    private static final int NAVY = 0xff163349;
    private static final int MUTED = 0xff37576c;
    private static final int TEAL = 0xff176866;
    private static final int BACKGROUND = 0xffedf3f7;
    private static final String[] FILTERS = {"全部网站", "国内", "国外", "国外 · 谷歌",
            "国外 · 人工智能", "国外 · 媒体社交", "国外 · 开发", "国外 · 其他国际网站"};

    private final ExecutorService workers = Executors.newFixedThreadPool(6);
    private final List<NetworkProbe.Target> sites = new ArrayList<>();
    private final Map<String, NetworkProbe.Result> results = new LinkedHashMap<>();
    private final Map<String, Bitmap> flags = new LinkedHashMap<>();
    private final Map<String, Row> rows = new LinkedHashMap<>();
    private NetworkProbe network;
    // 查询运行在独立线程，不占用网站探测的工作线程。
    private final ExecutorService qualityWorker = Executors.newFixedThreadPool(2);
    // 这两个集合只在主线程使用。同一轮里共享相同出口的摘要，避免按站点重复查询。
    private final Map<String, JSONObject> qualityByIp = new LinkedHashMap<>();
    private final Set<String> pendingQuality = new HashSet<>();
    private int scanGeneration;
    // 只有站点和路由对照阶段都结束，且出口质量任务清空时，才能完成本轮。
    private boolean routesFinished;
    private JSONObject routeReferences = new JSONObject();
    private NetworkProbe.NetworkInfo info;
    private TextView status;
    private TextView summary;
    private ScrollView page;
    private Button scan;
    private TextView scanComplete;
    private Spinner filter;
    private LinearLayout list;
    private LinearLayout columnHeader;
    private TextView headerAddress;
    private int completed;
    private int total;

    /** 创建界面并读取 Python 提供的中外站点清单。 */
    @Override
    public void onCreate(Bundle saved) {
        super.onCreate(saved);
        buildUi();
        try {
            if (!Python.isStarted()) Python.start(new AndroidPlatform(this));
            var python = Python.getInstance().getModule("android_core");
            network = new NetworkProbe(python);
            JSONArray array = new JSONArray(python.callAttr("site_list").toString());
            for (int i = 0; i < array.length(); i++) sites.add(NetworkProbe.Target.fromJson(array.getJSONObject(i)));
            info = NetworkProbe.networkInfo(this);
            populate();
            updateSummary();
        } catch (Exception error) {
            status.setText("无法初始化检测模块。");
            scan.setEnabled(false);
        }
    }

    /** 创建原生控件，使用 dp 适配手机尺寸与字体缩放。 */
    private void buildUi() {
        // 所有内容都能垂直滚动，横屏或大字体下也留得出空间给网站列表。
        page = new ScrollView(this);
        page.setFillViewport(true);
        page.setBackgroundColor(BACKGROUND);
        setContentView(page);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(12), dp(8), dp(12), dp(12));
        page.addView(root, new ScrollView.LayoutParams(-1, -2));

        TextView title = text("网络分流测试", 25, NAVY);
        title.setTypeface(null, Typeface.BOLD);
        root.addView(title);
        summary = text("网络详情  ›", 13, TEAL);
        summary.setId(R.id.network_summary);
        summary.setSingleLine(true);
        summary.setEllipsize(TextUtils.TruncateAt.END);
        summary.setGravity(Gravity.CENTER_VERTICAL);
        summary.setMinHeight(dp(48));
        summary.setOnClickListener(view -> showNetworkDetails());
        root.addView(summary);

        LinearLayout controls = new LinearLayout(this);
        controls.setGravity(Gravity.CENTER_VERTICAL);
        root.addView(controls);
        filter = new Spinner(this);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, FILTERS) {
            @Override public View getView(int position, View convertView, android.view.ViewGroup parent) {
                TextView item = (TextView) super.getView(position, convertView, parent);
                item.setSingleLine(true);
                item.setEllipsize(TextUtils.TruncateAt.END);
                return item;
            }
        };
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        filter.setAdapter(adapter);
        filter.setContentDescription("网站分类");
        controls.addView(filter, new LinearLayout.LayoutParams(0, dp(48), 1));
        scanComplete = text("检测完成", 12, TEAL);
        scanComplete.setPadding(dp(3), 0, dp(3), 0);
        scanComplete.setVisibility(View.GONE);
        controls.addView(scanComplete);
        scan = new Button(this);
        scan.setText("开始检测");
        scan.setAllCaps(false);
        scan.setOnClickListener(view -> startScan());
        controls.addView(scan);

        status = text("选择分类后开始检测。", 13, MUTED);
        root.addView(status);
        TextView legend = text("● 绿：正常　● 黄：较慢或受限　● 红：异常\n人机比按人／机显示，≈ 表示同代理出口对照，耗时为毫秒。", 12, MUTED);
        var colorized = new android.text.SpannableString(legend.getText());
        int[] dotColors = {0xff168346, 0xffba7900, 0xffc52f38};
        int from = 0;
        for (int color : dotColors) {
            int at = colorized.toString().indexOf("●", from);
            colorized.setSpan(new android.text.style.ForegroundColorSpan(color), at, at + 1, 0);
            from = at + 1;
        }
        legend.setText(colorized);
        legend.setPadding(0, dp(3), 0, dp(7));
        root.addView(legend);

        columnHeader = new LinearLayout(this);
        columnHeader.setId(R.id.site_columns);
        columnHeader.setGravity(Gravity.CENTER_VERTICAL);
        columnHeader.setPadding(dp(28), dp(4), dp(10), dp(4));
        columnHeader.setBackgroundColor(0xffd8e6ed);
        addColumn(columnHeader, "服务", 1, NAVY, Gravity.START);
        headerAddress = addColumn(columnHeader, "出口 IP", .82f, NAVY, Gravity.START);
        addColumn(columnHeader, "人机比", .92f, NAVY, Gravity.CENTER);
        addColumn(columnHeader, "纯净度", .48f, NAVY, Gravity.CENTER);
        addColumn(columnHeader, "耗时", .49f, NAVY, Gravity.END);
        for (int index = 0; index < columnHeader.getChildCount(); index++) {
            TextView columnTitle = (TextView) columnHeader.getChildAt(index);
            columnTitle.setTextSize(9);
            columnTitle.setSingleLine(false);
            columnTitle.setMaxLines(2);
            columnTitle.setEllipsize(null);
        }
        columnHeader.addView(new View(this), new LinearLayout.LayoutParams(dp(12), 1));
        root.addView(columnHeader, new LinearLayout.LayoutParams(-1, -2));

        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        root.addView(list, new LinearLayout.LayoutParams(-1, -2));
        // 窗口旋转或尺寸变化后更新列表中可显示的字段，不丢失正在进行的检测。
        page.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if (right - left != oldRight - oldLeft) {
                headerAddress.setVisibility(showIpColumn() ? View.VISIBLE : View.GONE);
                rows.values().forEach(Row::adaptAddress);
            }
        });
        filter.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View row, int position, long id) {
                if (network != null) {
                    populate();
                    page.scrollTo(0, 0);
                }
            }
            @Override public void onNothingSelected(AdapterView<?> parent) {}
        });
    }

    /** 依据当前分类返回站点；清单已按国内、谷歌、其他国外类别排列。 */
    private List<NetworkProbe.Target> selectedSites() {
        int position = filter.getSelectedItemPosition();
        return sites.stream().filter(site -> switch (position) {
            case 1 -> site.group().equals("国内");
            case 2 -> !site.group().equals("国内");
            case 3 -> site.group().equals("谷歌");
            case 4 -> site.group().equals("人工智能");
            case 5 -> site.group().equals("媒体社交");
            case 6 -> site.group().equals("开发");
            case 7 -> site.group().equals("国际");
            default -> true;
        }).collect(java.util.stream.Collectors.toList());
    }

    /** 绘制当前站点，并保留已有的检测结果以支持筛选。 */
    private void populate() {
        list.removeAllViews();
        rows.clear();
        String region = "";
        String group = "";
        for (var site : selectedSites()) {
            String siteRegion = site.group().equals("国内") ? "国内" : "国外";
            if (!siteRegion.equals(region)) {
                addHeading(siteRegion, 18);
                region = siteRegion;
            }
            if (!site.group().equals(group) && region.equals("国外")) {
                addHeading(site.group().equals("国际") ? "其他国际网站" : site.group(), 14);
            }
            group = site.group();
            Row row = new Row(site);
            rows.put(site.host(), row);
            row.update(rowResult(site.host()));
        }
    }

    /** 启动后台请求；网络工作完成后才在主线程更新控件。 */
    private void startScan() {
        info = NetworkProbe.networkInfo(this);
        List<NetworkProbe.Target> targets = selectedSites();
        results.clear();
        routeReferences = new JSONObject();
        qualityByIp.clear();
        pendingQuality.clear();
        routesFinished = false;
        scanGeneration++;
        completed = 0;
        total = targets.size();
        scanComplete.setVisibility(View.GONE);
        scan.setText("检测中");
        scan.setEnabled(false);
        filter.setEnabled(false);
        status.setText("正在检测 0／" + total);
        populate();
        updateSummary();
        for (var site : targets) workers.execute(() -> {
            NetworkProbe.Result result = network.check(site);
            runOnUiThread(() -> {
                if (isDestroyed()) return;
                results.put(site.host(), result);
                Row row = rows.get(site.host());
                if (row != null) row.update(result);
                loadRowQuality(result);
                if (++completed == total) {
                    finishScan(targets);
                } else {
                    status.setText("正在检测 " + completed + "／" + total);
                }
            });
        });
    }

    /** 缺少回显时请求本机 ADB 桥。直接回显始终拥有优先级。 */
    private void finishScan(List<NetworkProbe.Target> targets) {
        ArrayList<String> missing = new ArrayList<>();
        for (var target : targets) {
            var result = results.get(target.host());
            if (result != null && result.millis() >= 0 && result.ip().isEmpty()) missing.add(target.host());
        }
        var manager = (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        var proxy = manager == null ? null : manager.getDefaultProxy();
        if (missing.isEmpty() || proxy == null || proxy.getHost() == null || proxy.getPort() <= 0) {
            finishRoutes();
            return;
        }
        status.setText("网站请求完成，正在补充同代理出口对照…");
        String proxyAddress = proxy.getHost() + ":" + proxy.getPort();
        int generation = scanGeneration;
        workers.execute(() -> {
            JSONObject references = new JSONObject();
            try {
                var core = Python.getInstance().getModule("android_core");
                references = new JSONObject(core.callAttr("route_references", String.join(",", missing), proxyAddress).toString());
            } catch (Exception ignored) {
                // 没连接 Windows 对照服务时，仍显示安卓本轮的实测结果。
            }
            JSONObject completedReferences = references;
            runOnUiThread(() -> {
                if (isDestroyed() || generation != scanGeneration) return;
                routeReferences = completedReferences;
                for (String host : missing) {
                    NetworkProbe.Result result = rowResult(host);
                    if (rows.containsKey(host)) rows.get(host).update(result);
                    loadRowQuality(result);
                }
                finishRoutes();
            });
        });
    }

    /** 对照结束后等待所有已排队的出口 IP 质量查询。 */
    private void finishRoutes() {
        routesFinished = true;
        updateSummary();
        if (!pendingQuality.isEmpty()) status.setText("正在查询出口 IP 的人机比与纯净度…");
        completeScanIfReady();
    }

    /** 两个后台阶段全部结算后，在主线程一次性更新按钮和状态。 */
    private void completeScanIfReady() {
        if (!routesFinished || !pendingQuality.isEmpty()) return;
        routesFinished = false;
        int count = routeReferences.length();
        status.setText("已检测 " + total + " 个网站。" +
                (count > 0 ? "同代理对照 " + count + " 项。" : ""));
        scan.setText("开始检测");
        scanComplete.setVisibility(View.VISIBLE);
        scan.setEnabled(true);
        filter.setEnabled(true);
    }

    /** 生成供列表使用的对照行，原始 Android 结果继续保存用于回显汇总。 */
    private NetworkProbe.Result rowResult(String host) {
        var result = results.get(host);
        JSONObject reference = routeReferences.optJSONObject(host);
        if (result == null || reference == null || !result.ip().isEmpty()) return result;
        return new NetworkProbe.Result(result.status(), result.millis(), result.quality(),
                reference.optString("ip"), reference.optString("location"), reference.optString("country"));
    }

    /** 汇总本轮回显出口，同一个公网 IP 只列一次。 */
    private LinkedHashMap<String, NetworkProbe.Result> detectedExits() {
        LinkedHashMap<String, NetworkProbe.Result> exits = new LinkedHashMap<>();
        for (NetworkProbe.Result result : results.values()) {
            if (!result.ip().isEmpty()) {
                NetworkProbe.Result previous = exits.get(result.ip());
                if (previous == null || (previous.location().isEmpty() && !result.location().isEmpty())) {
                    exits.put(result.ip(), result);
                }
            }
        }
        return exits;
    }

    /** 首页只显示数量，完整地址集中在可滚动的网络详情里。 */
    private void updateSummary() {
        summary.setText("网络详情  ·  回显出口 " + detectedExits().size() + " 个  ›");
    }

    /** 展示系统网络和完整回显出口。此文本可长按选择复制。 */
    private void showNetworkDetails() {
        if (info == null) return;
        SpannableStringBuilder message = new SpannableStringBuilder()
                .append("本机网络地址\n").append(info.local())
                .append("\n\n系统 DNS 配置\n").append(info.dns())
                .append("\n\n回显公网出口\n");
        var exits = detectedExits();
        if (exits.isEmpty()) message.append("本轮暂无站点回显。");
        for (NetworkProbe.Result result : exits.values()) {
            appendFlag(message, result.country());
            message.append(result.ip());
            if (!result.location().isEmpty()) message.append("\n").append(result.location());
            message.append("\n\n");
        }
        TextView details = text("", 15, NAVY);
        details.setId(R.id.network_details);
        details.setText(message);
        details.setTextIsSelectable(true);
        details.setPadding(dp(24), dp(10), dp(24), dp(10));
        ScrollView content = new ScrollView(this);
        content.addView(details, new ScrollView.LayoutParams(-1, -2));
        new AlertDialog.Builder(this).setTitle("网络详情").setView(content)
                .setPositiveButton("关闭", null).show();
    }

    /** 后台按唯一出口加载列表指标，旧一轮回包不覆盖新一轮列表。 */
    private void loadRowQuality(NetworkProbe.Result result) {
        String ip = result.ip();
        if (ip.isEmpty() || qualityByIp.containsKey(ip) || !pendingQuality.add(ip)) return;
        int generation = scanGeneration;
        qualityWorker.execute(() -> {
            JSONObject report = new JSONObject();
            try {
                var core = Python.getInstance().getModule("android_core");
                report = new JSONObject(core.callAttr("quality_lookup", ip, result.country(), "").toString());
            } catch (Exception ignored) {
                // 允许列表继续使用，用户可在质量详情里重新查询。
            }
            JSONObject completedReport = report;
            runOnUiThread(() -> {
                if (isDestroyed() || generation != scanGeneration) return;
                pendingQuality.remove(ip);
                qualityByIp.put(ip, completedReport);
                for (Row row : rows.values()) {
                    if (row.shownIp.equals(ip)) row.adaptAddress();
                }
                completeScanIfReady();
            });
        });
    }

    /** 打开可滚动的原生详情。目标市场由用户输入，仅影响 TikTok 和 Meta。 */
    private void showIpQuality(String ip, String country) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(8), dp(20), dp(12));
        TextView address = text(ip, 15, NAVY);
        address.setTextIsSelectable(true);
        content.addView(address, new LinearLayout.LayoutParams(-1, -2));
        EditText market = new EditText(this);
        market.setSingleLine(true);
        market.setHint("目标市场，如 JP（可选）");
        market.setTextSize(15);
        market.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(2)});
        content.addView(market, new LinearLayout.LayoutParams(-1, -2));
        Button refresh = new Button(this);
        refresh.setText("查询 IP 质量");
        content.addView(refresh, new LinearLayout.LayoutParams(-1, -2));
        TextView detail = text("", 14, NAVY);
        detail.setTextIsSelectable(true);
        content.addView(detail, new LinearLayout.LayoutParams(-1, -2));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content, new ScrollView.LayoutParams(-1, -2));
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("IP 质量详情").setView(scroll)
                .setPositiveButton("关闭", null).show();
        refresh.setOnClickListener(view -> {
            String target = market.getText().toString().trim().toUpperCase(Locale.ROOT);
            if (!target.isEmpty() && !target.matches("[A-Z]{2}")) {
                market.setError("请输入两位地区代码");
                return;
            }
            JSONObject cached = target.isEmpty() ? qualityByIp.get(ip) : null;
            if (cached != null && cached.optBoolean("available") && cached.optJSONObject("traffic") != null) {
                try {
                    detail.setText(formatQuality(cached));
                    return;
                } catch (org.json.JSONException ignored) {
                    // 缓存结构异常时，重新从数据源查询。
                }
            }
            refresh.setEnabled(false);
            detail.setText("正在查询人机流量和场景评分…");
            qualityWorker.execute(() -> {
                String output;
                try {
                    var core = Python.getInstance().getModule("android_core");
                    output = formatQuality(new JSONObject(core.callAttr("quality_lookup", ip, country, target).toString()));
                } catch (Exception error) {
                    output = "暂时无法读取 IP 质量数据，请重试。";
                }
                String result = output;
                runOnUiThread(() -> {
                    if (isDestroyed() || !dialog.isShowing()) return;
                    detail.setText(result);
                    refresh.setEnabled(true);
                });
            });
        });
        content.setFocusableInTouchMode(true);
        content.requestFocus();
        refresh.performClick();
    }

    /** 把共用 Python 评分转换为可换行的中文摘要和逐项依据。 */
    private String formatQuality(JSONObject data) throws org.json.JSONException {
        StringBuilder text = new StringBuilder("人机流量比");
        JSONObject traffic = data.optJSONObject("traffic");
        if (traffic != null) {
            JSONArray ratio = traffic.getJSONArray("ratio");
            text.append(String.format(Locale.ROOT, "  人类 %.2f%% ／ 机器 %.2f%%", ratio.getDouble(0), ratio.getDouble(1)));
            text.append("\nAS").append(data.optLong("asn")).append(" · ").append(traffic.optString("source"));
            if (traffic.optBoolean("stale")) text.append(" · 缓存");
            if (!traffic.optString("period").isEmpty()) text.append("\n").append(traffic.optString("period"));
        } else {
            text.append("  暂无实测");
        }
        text.append("\nIP 纯净度  ");
        if (data.isNull("score")) text.append("暂无评分");
        else text.append(data.optString("score")).append("/100 ").append(data.optString("risk")).append(" · IPNET");
        JSONArray scenes = data.getJSONArray("scenes");
        text.append("\n\n场景评估");
        String previousCategory = "";
        for (int i = 0; i < scenes.length(); i++) {
            JSONObject scene = scenes.getJSONObject(i);
            String category = scene.getString("category");
            if (category.equals("AI 应用") && !category.equals(previousCategory)) text.append("\nAI 应用");
            previousCategory = category;
            text.append(category.equals("AI 应用") ? "\n  " : "\n").append(scene.getString("name")).append("  ");
            if (!scene.isNull("score")) text.append(scene.getInt("score")).append("/10  ");
            text.append(scene.getString("status"));
        }
        text.append("\n\n评分依据");
        for (int i = 0; i < scenes.length(); i++) {
            JSONObject scene = scenes.getJSONObject(i);
            text.append("\n\n").append(scene.getString("name"));
            JSONArray reasons = scene.getJSONArray("reasons");
            for (int j = 0; j < reasons.length(); j++) text.append("\n").append(reasons.getString(j));
        }
        return text.toString();
    }

    /** 同一屏宽下整张表统一展示或收起 IP 列。 */
    private boolean showIpColumn() {
        int width = page.getWidth() > 0 ? page.getWidth() : dp(getResources().getConfiguration().screenWidthDp);
        return width >= dp(Math.round(332 * getResources().getConfiguration().fontScale));
    }

    /** 表头与站点行使用相同权重，空值也保留列宽。 */
    private TextView addColumn(LinearLayout parent, String value, float weight, int color, int gravity) {
        TextView cell = singleLine(value, 11, color);
        cell.setGravity(gravity);
        cell.setPadding(dp(2), 0, dp(2), 0);
        parent.addView(cell, new LinearLayout.LayoutParams(0, -2, weight));
        return cell;
    }

    /** 站点卡片。用户手动展开时显示 DNS 配置及证据说明。 */
    private final class Row {
        private final NetworkProbe.Target site;
        private final View dot;
        private final LinearLayout line;
        private final TextView heading;
        private final TextView address;
        private final TextView metrics;
        private final TextView purity;
        private final TextView timing;
        private final TextView details;
        private final Button quality;
        private String shownIp = "";
        private String shownCountry = "";

        Row(NetworkProbe.Target site) {
            this.site = site;
            LinearLayout card = new LinearLayout(MainActivity.this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(dp(10), 0, dp(10), 0);
            GradientDrawable background = new GradientDrawable();
            background.setColor(Color.WHITE);
            background.setCornerRadius(dp(9));
            card.setBackground(background);
            var params = new LinearLayout.LayoutParams(-1, -2);
            params.bottomMargin = dp(5);
            list.addView(card, params);

            line = new LinearLayout(MainActivity.this);
            line.setId(R.id.site_row);
            line.setGravity(Gravity.CENTER_VERTICAL);
            line.setMinimumHeight(dp(48));
            card.addView(line, new LinearLayout.LayoutParams(-1, -2));
            dot = new View(MainActivity.this);
            var dotParams = new LinearLayout.LayoutParams(dp(9), dp(9));
            dotParams.rightMargin = dp(9);
            line.addView(dot, dotParams);
            heading = addColumn(line, "", 1, NAVY, Gravity.START);
            heading.setTextSize(13);
            heading.setId(R.id.site_name);
            // 截断长名称的中段，保留末尾的地区旗帜。
            heading.setEllipsize(TextUtils.TruncateAt.MIDDLE);
            address = addColumn(line, "", .82f, MUTED, Gravity.START);
            address.setId(R.id.site_address);
            metrics = addColumn(line, "", .92f, TEAL, Gravity.CENTER);
            metrics.setId(R.id.site_metrics);
            purity = addColumn(line, "", .48f, TEAL, Gravity.CENTER);
            purity.setId(R.id.site_purity);
            timing = addColumn(line, "", .49f, MUTED, Gravity.END);
            timing.setId(R.id.site_timing);
            TextView open = singleLine("⌄", 14, TEAL);
            open.setGravity(Gravity.END);
            open.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            line.addView(open, new LinearLayout.LayoutParams(dp(12), -2));
            details = text("", 13, MUTED);
            details.setId(R.id.site_details);
            details.setTextIsSelectable(true);
            details.setPadding(dp(18), 0, 0, dp(10));
            details.setVisibility(View.GONE);
            quality = new Button(MainActivity.this);
            quality.setText("查看 IP 质量");
            quality.setVisibility(View.GONE);
            quality.setOnClickListener(view -> showIpQuality(shownIp, shownCountry));
            card.addView(quality, new LinearLayout.LayoutParams(-1, -2));
            card.addView(details);
            line.setFocusable(true);
            line.setOnClickListener(view -> {
                boolean collapsed = details.getVisibility() == View.GONE;
                details.setVisibility(collapsed ? View.VISIBLE : View.GONE);
                quality.setVisibility(collapsed && !shownIp.isEmpty() ? View.VISIBLE : View.GONE);
                open.setText(collapsed ? "⌃" : "⌄");
            });
        }

        /** 用检测结果同步圆点、出口、耗时及展开内容。 */
        void update(NetworkProbe.Result result) {
            String state = result == null ? "pending" : result.quality();
            int color = switch (state) {
                case "green" -> 0xff168346;
                case "yellow" -> 0xffba7900;
                case "red" -> 0xffc52f38;
                default -> 0xff8a98a1;
            };
            GradientDrawable bg = new GradientDrawable();
            bg.setShape(GradientDrawable.OVAL);
            bg.setColor(color);
            dot.setBackground(bg);
            String shortStatus = result == null ? "待检测" : result.millis() >= 0
                    ? Long.toString(result.millis()) : result.status().contains("超时") ? "超时" : "失败";
            shownIp = result == null ? "" : result.ip();
            shownCountry = result == null ? "" : result.country();
            quality.setVisibility(!shownIp.isEmpty() && details.getVisibility() == View.VISIBLE ? View.VISIBLE : View.GONE);
            SpannableStringBuilder title = new SpannableStringBuilder(site.name());
            if (!shownCountry.isEmpty()) {
                title.append(" ");
                appendFlag(title, shownCountry);
            }
            heading.setText(title);
            timing.setText(shortStatus);
            adaptAddress();
            String egress = result == null ? "待检测" : shownIp.isEmpty()
                    ? "当前站点响应中没有公网出口 IP" : shownIp;
            SpannableStringBuilder expanded = new SpannableStringBuilder(site.name() + "\n" + site.host() + "\n出口 IP  " + egress);
            if (result != null && !result.location().isEmpty()) {
                expanded.append("\n归属地  ");
                appendFlag(expanded, result.country());
                expanded.append(result.location());
            }
            if (result != null && shownIp.isEmpty()) {
                expanded.append("\n人机比和纯净度需要已确认的公网出口 IP。");
            }
            JSONObject reference = routeReferences.optJSONObject(site.host());
            if (reference != null && !shownIp.isEmpty()) {
                expanded.append("\n出口来源  Windows ").append(reference.optString("source"))
                        .append("（同一 Mihomo 代理入口）");
                var alternatives = reference.optJSONArray("candidates");
                if (alternatives != null && alternatives.length() > 1) {
                    expanded.append("\n同路由候选");
                    for (int i = 0; i < alternatives.length(); i++) expanded.append("\n").append(alternatives.optString(i));
                }
            }
            details.setText(expanded.append((result == null ? "" : "\n状态  " + result.status())
                    + "\n系统 DNS 配置  " + (info == null ? "尚未读取" : info.dns())
                    + "\n该域名的实际 DNS 上游未观测。"));
        }

        /** 优先同一行展示人机比和纯净分，剩余空间够用时再放出口预览。 */
        void adaptAddress() {
            int width = line.getWidth() > 0 ? line.getWidth()
                    : dp(getResources().getConfiguration().screenWidthDp - 44);
            float fontScale = getResources().getConfiguration().fontScale;
            boolean compact = width < dp(440) || fontScale > 1.2f;
            JSONObject report = qualityByIp.get(shownIp);
            JSONObject traffic = report == null ? null : report.optJSONObject("traffic");
            JSONArray ratio = traffic == null ? null : traffic.optJSONArray("ratio");
            String score = report == null || report.isNull("score") ? "—"
                    : String.format(Locale.ROOT, "%.0f", report.optDouble("score"));
            String ratios = ratio == null ? "—/—" : compact
                    ? String.format(Locale.ROOT, "%.0f%%/%.0f%%", ratio.optDouble(0), ratio.optDouble(1))
                    : String.format(Locale.ROOT, "%.2f%%/%.2f%%", ratio.optDouble(0), ratio.optDouble(1));
            boolean loading = !shownIp.isEmpty() && report == null;
            metrics.setText(loading ? "查询中" : ratio == null ? "—" : ratios);
            metrics.setContentDescription(loading ? "正在查询人机比" : "人机比（人／机） " + ratios);
            purity.setText(score);
            purity.setContentDescription("IP 纯净度（满分 100） " + score);
            String preview = shownIp.contains(":") ? "IPv6" : shownIp;
            boolean reference = routeReferences.has(site.host());
            address.setText(preview.isEmpty() ? "—" : reference ? "≈" + preview : preview);
            address.setContentDescription(shownIp.isEmpty() ? "未取得站点出口 IP" : "出口 IP " + shownIp);
            address.setVisibility(showIpColumn() ? View.VISIBLE : View.GONE);
        }
    }

    /** 根据两字母代码读取本地 PNG，并将旗帜插入归属地旁边。 */
    private void appendFlag(SpannableStringBuilder text, String country) {
        if (!country.matches("[A-Za-z]{2}")) return;
        String key = country.toLowerCase(Locale.ROOT);
        if (!flags.containsKey(key)) {
            Bitmap bitmap = null;
            try (InputStream image = getAssets().open(key + ".png")) {
                bitmap = BitmapFactory.decodeStream(image);
            } catch (IOException ignored) {
                // 未收录的地区继续显示文字。
            }
            flags.put(key, bitmap);
        }
        Bitmap bitmap = flags.get(key);
        if (bitmap == null) return;
        float scale = Math.min(dp(20) / (float) bitmap.getWidth(), dp(14) / (float) bitmap.getHeight());
        BitmapDrawable drawable = new BitmapDrawable(getResources(), bitmap);
        drawable.setBounds(0, 0, Math.round(bitmap.getWidth() * scale),
                Math.round(bitmap.getHeight() * scale));
        int start = text.length();
        text.append("\uFFFC ");
        text.setSpan(new ImageSpan(drawable, ImageSpan.ALIGN_BOTTOM), start, start + 1,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    /** 统一创建带主题颜色的文字控件。 */
    private TextView text(String title, int sp, int color) {
        TextView result = new TextView(this);
        result.setText(title);
        result.setTextSize(sp);
        result.setTextColor(color);
        return result;
    }

    /** 列表列始终只占一行，让放大的字体保持可读，同时避免挤出耗时。 */
    private TextView singleLine(String title, int sp, int color) {
        TextView label = text(title, sp, color);
        label.setSingleLine(true);
        label.setEllipsize(TextUtils.TruncateAt.END);
        return label;
    }

    /** 加入地区或国外子分类标题。 */
    private void addHeading(String title, int size) {
        TextView item = text(title, size, NAVY);
        item.setTypeface(null, Typeface.BOLD);
        item.setPadding(0, dp(7), 0, dp(4));
        list.addView(item);
    }

    /** 将密度无关像素转换为设备像素。 */
    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    @Override
    protected void onDestroy() {
        workers.shutdownNow();
        qualityWorker.shutdownNow();
        super.onDestroy();
    }
}
