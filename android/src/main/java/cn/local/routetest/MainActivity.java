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
    private final ExecutorService qualityWorker = Executors.newSingleThreadExecutor();
    private NetworkProbe.NetworkInfo info;
    private TextView status;
    private TextView summary;
    private ScrollView page;
    private Button scan;
    private Spinner filter;
    private LinearLayout list;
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
        scan = new Button(this);
        scan.setText("开始检测");
        scan.setAllCaps(false);
        scan.setOnClickListener(view -> startScan());
        controls.addView(scan);

        status = text("选择分类后开始检测。", 13, MUTED);
        root.addView(status);
        TextView legend = text("● 绿：正常　● 黄：较慢或受限　● 红：异常\n点网站查看完整 IP、归属地和 DNS。", 12, MUTED);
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

        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        root.addView(list, new LinearLayout.LayoutParams(-1, -2));
        // 窗口旋转或尺寸变化后更新列表中可显示的字段，不丢失正在进行的检测。
        page.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if (right - left != oldRight - oldLeft) {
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
            row.update(results.get(site.host()));
        }
    }

    /** 启动后台请求；网络工作完成后才在主线程更新控件。 */
    private void startScan() {
        info = NetworkProbe.networkInfo(this);
        List<NetworkProbe.Target> targets = selectedSites();
        results.clear();
        completed = 0;
        total = targets.size();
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
                if (++completed == total) {
                    status.setText("已检测 " + total + " 个网站。");
                    scan.setEnabled(true);
                    filter.setEnabled(true);
                    updateSummary();
                } else {
                    status.setText("正在检测 " + completed + "／" + total);
                }
            });
        });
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
        for (int i = 0; i < scenes.length(); i++) {
            JSONObject scene = scenes.getJSONObject(i);
            text.append("\n").append(scene.getString("name")).append("  ");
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

    /** 站点卡片。用户手动展开时显示 DNS 配置及证据说明。 */
    private final class Row {
        private final NetworkProbe.Target site;
        private final View dot;
        private final LinearLayout line;
        private final TextView heading;
        private final TextView address;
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
            heading = singleLine("", 14, NAVY);
            heading.setId(R.id.site_name);
            line.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
            address = singleLine("", 12, MUTED);
            address.setId(R.id.site_address);
            address.setMaxWidth(dp(112));
            address.setPadding(dp(4), 0, dp(4), 0);
            line.addView(address);
            timing = singleLine("", 12, MUTED);
            timing.setId(R.id.site_timing);
            timing.setPadding(dp(4), 0, dp(6), 0);
            line.addView(timing);
            TextView open = singleLine("⌄", 16, TEAL);
            open.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            line.addView(open);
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
                    ? result.millis() + " 毫秒" : result.status().contains("超时") ? "超时" : "失败";
            shownIp = result == null ? "" : result.ip();
            shownCountry = result == null ? "" : result.country();
            quality.setVisibility(!shownIp.isEmpty() && details.getVisibility() == View.VISIBLE ? View.VISIBLE : View.GONE);
            SpannableStringBuilder title = new SpannableStringBuilder();
            if (result != null) appendFlag(title, result.country());
            heading.setText(title.append(site.name()));
            timing.setText(shortStatus);
            adaptAddress();
            String egress = result == null ? "待检测" : shownIp.isEmpty() ? "本轮无站点回显" : shownIp;
            SpannableStringBuilder expanded = new SpannableStringBuilder(site.host() + "\n出口 IP  " + egress);
            if (result != null && !result.location().isEmpty()) {
                expanded.append("\n归属地  ");
                appendFlag(expanded, result.country());
                expanded.append(result.location());
            }
            details.setText(expanded.append((result == null ? "" : "\n状态  " + result.status())
                    + "\n系统 DNS 配置  " + (info == null ? "尚未读取" : info.dns())
                    + "\n该域名的实际 DNS 上游未观测。"));
        }

        /** 空间宽裕时显示 IPv4 或 IPv6 标识，完整地址始终可在详情复制。 */
        void adaptAddress() {
            int width = page.getWidth() > 0 ? page.getWidth()
                    : dp(getResources().getConfiguration().screenWidthDp);
            boolean hasSpace = width >= dp(380)
                    && getResources().getConfiguration().fontScale <= 1.2f;
            address.setText(shownIp.contains(":") ? "IPv6" : shownIp);
            address.setVisibility(hasSpace && !shownIp.isEmpty() ? View.VISIBLE : View.GONE);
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
