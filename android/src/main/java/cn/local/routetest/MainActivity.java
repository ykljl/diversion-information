package cn.local.routetest;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.GradientDrawable;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ImageSpan;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;
import org.json.JSONArray;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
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
    private NetworkProbe.NetworkInfo info;
    private TextView status;
    private TextView summary;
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
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BACKGROUND);
        root.setPadding(dp(15), dp(10), dp(15), dp(8));
        setContentView(root);

        TextView title = text("网络分流测试", 25, NAVY);
        title.setTypeface(null, Typeface.BOLD);
        root.addView(title);
        summary = text("", 13, MUTED);
        summary.setPadding(0, dp(5), 0, dp(6));
        root.addView(summary);

        LinearLayout controls = new LinearLayout(this);
        controls.setGravity(Gravity.CENTER_VERTICAL);
        root.addView(controls);
        filter = new Spinner(this);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, FILTERS);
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
        TextView legend = text("● 绿：正常　● 黄：较慢或受限　● 红：异常\n点网站可查看 DNS 与检测详情。", 12, MUTED);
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

        ScrollView scroll = new ScrollView(this);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(list, new ScrollView.LayoutParams(-1, -2));
        filter.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View row, int position, long id) {
                if (network != null) populate();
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

    /** 汇总当前网络接口地址和本轮由目标网站回显的公网出口。 */
    private void updateSummary() {
        if (info == null) return;
        LinkedHashSet<String> exits = new LinkedHashSet<>();
        results.values().forEach(result -> {
            if (!result.ip().isEmpty()) exits.add(result.ip());
        });
        summary.setText("本机网络地址  " + info.local() + "\n回显出口  "
                + (exits.isEmpty() ? "暂无" : android.text.TextUtils.join("、", exits)));
    }

    /** 站点卡片。用户手动展开时显示 DNS 配置及证据说明。 */
    private final class Row {
        private final NetworkProbe.Target site;
        private final View dot;
        private final TextView heading;
        private final TextView details;

        Row(NetworkProbe.Target site) {
            this.site = site;
            LinearLayout card = new LinearLayout(MainActivity.this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(dp(11), dp(8), dp(11), dp(8));
            GradientDrawable background = new GradientDrawable();
            background.setColor(Color.WHITE);
            background.setCornerRadius(dp(9));
            card.setBackground(background);
            var params = new LinearLayout.LayoutParams(-1, -2);
            params.bottomMargin = dp(5);
            list.addView(card, params);

            LinearLayout line = new LinearLayout(MainActivity.this);
            line.setGravity(Gravity.CENTER_VERTICAL);
            card.addView(line, new LinearLayout.LayoutParams(-1, -2));
            dot = new View(MainActivity.this);
            var dotParams = new LinearLayout.LayoutParams(dp(9), dp(9));
            dotParams.rightMargin = dp(9);
            line.addView(dot, dotParams);
            heading = text("", 14, NAVY);
            line.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
            TextView open = text("⌄", 16, TEAL);
            line.addView(open);
            details = text("", 13, MUTED);
            details.setPadding(dp(18), dp(7), 0, dp(2));
            details.setVisibility(View.GONE);
            card.addView(details);
            line.setFocusable(true);
            line.setOnClickListener(view -> {
                boolean collapsed = details.getVisibility() == View.GONE;
                details.setVisibility(collapsed ? View.VISIBLE : View.GONE);
                open.setText(collapsed ? "⌃" : "⌄");
            });
        }

        /** 用检测结果同步圆点、出口、耗时及展开内容。 */
        void update(NetworkProbe.Result result) {
            String quality = result == null ? "pending" : result.quality();
            int color = switch (quality) {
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
                    ? result.millis() + " 毫秒" : result.status();
            String ip = result == null || result.ip().isEmpty() ? "" : " · " + result.ip();
            SpannableStringBuilder title = new SpannableStringBuilder(site.name());
            if (result != null && !ip.isEmpty()) {
                title.append("  ");
                appendFlag(title, result.country());
            }
            heading.setText(title.append(ip).append("  ·  ").append(shortStatus));
            String egress = result == null ? "待检测" : result.ip().isEmpty()
                    ? "本轮无站点回显" : result.ip() + (result.location().isEmpty() ? "" : " · " + result.location());
            SpannableStringBuilder expanded = new SpannableStringBuilder(site.host() + "\n出口  ");
            if (result != null) appendFlag(expanded, result.country());
            details.setText(expanded.append(egress).append(
                    (result == null ? "" : "\n状态  " + result.status())
                    + "\n系统 DNS 配置  " + (info == null ? "尚未读取" : info.dns())
                    + "\n该域名的实际 DNS 上游未观测。"));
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
        super.onDestroy();
    }
}
