package com.musegrok.localnode;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.KeyguardManager;
import android.app.NotificationManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.ContentValues;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.database.Cursor;
import android.graphics.Color;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.provider.AlarmClock;
import android.provider.CalendarContract;
import android.provider.MediaStore;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.speech.tts.TextToSpeech;
import android.util.Log;
import android.view.View;
import android.view.Window;
import android.view.WindowInsetsController;
import android.webkit.DownloadListener;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class MainActivity extends Activity {
    private static final String TAG = "XiaolingMainV7";
    private static final int REQ_NOTIF_PERMS = 902;
    private static final int REQ_AUDIO_PERM = 903;
    private static final int REQ_FILE_CHOOSER = 904;
    private static final int REQ_CALENDAR_PERM = 905;
    private static final int REQ_CONFIRM_CREDENTIAL = 906;

    private static final long MAX_SHARE_BYTES = 50L * 1024L * 1024L; // 50 MB hard cap (UX-02 / CHAT-03)
    private static final long STAGED_SHARE_TTL_MS = 30L * 60L * 1000L; // 30 minutes max staging retention
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    private FrameLayout rootLayout;
    private WebView webView;
    private volatile boolean pageLoaded = false;
    private SherpaVoiceEngine voiceEngine;
    private volatile TextToSpeech tts;
    private volatile boolean ttsReady = false;

    private volatile String pendingShareJson = null;
    private volatile String pendingDeepLinkJson = null;
    private volatile boolean pendingAssistVoice = false;

    private boolean pendingVoiceAutoSend = false;
    private boolean pendingVoiceAutoVad = true;
    private String pendingCalendarCallbackId = null;
    private String pendingCredentialCallbackId = null;
    private ValueCallback<Uri[]> filePathCallback;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService ioExec = Executors.newCachedThreadPool();
    private Object backCallback = null;

    // Ephemeral in-memory AES-256-GCM key for private encrypted staging of shared files (UX-02)
    private SecretKey shareStagingKey;
    private final Map<String, List<StagedShareFile>> stagedShares = new ConcurrentHashMap<>();

    private static final class StagedShareFile {
        final File encryptedFile;
        final String displayName;
        final String mimeType;
        final long plainSize;
        final String sha256;
        final long createdAtMs;

        StagedShareFile(File encryptedFile, String displayName, String mimeType, long plainSize, String sha256) {
            this.encryptedFile = encryptedFile;
            this.displayName = displayName;
            this.mimeType = mimeType;
            this.plainSize = plainSize;
            this.sha256 = sha256;
            this.createdAtMs = System.currentTimeMillis();
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        initEphemeralShareKey();
        cleanupExpiredStagedFilesAsync();
        MuseGrokDaemonService.importExternalBootstrapIfPresent(this);
        voiceEngine = new SherpaVoiceEngine(this);
        requestInitialPermissions();

        if (isRemoteMode()) {
            MuseGrokDaemonService.cancelAllLocalSchedules(this);
            try {
                stopService(new Intent(this, MuseGrokDaemonService.class));
            } catch (Throwable ignored) {
            }
        } else {
            startDaemonIntent(null, null);
        }

        tts = new TextToSpeech(getApplicationContext(), status -> mainHandler.post(() -> {
            if (status == TextToSpeech.SUCCESS && tts != null) {
                int r = tts.setLanguage(Locale.CHINA);
                ttsReady = (r != TextToSpeech.LANG_MISSING_DATA && r != TextToSpeech.LANG_NOT_SUPPORTED);
            }
        }));

        boolean initialLight = isSystemLightMode();
        int initialBg = Color.parseColor(initialLight ? "#F5F7FB" : "#0B0F19");

        webView = new WebView(this);
        webView.setBackgroundColor(initialBg);
        WebSettings ws = webView.getSettings();
        float fontScale = getResources().getConfiguration().fontScale;
        ws.setTextZoom(Math.round(Math.min(fontScale, 1.15f) * 100));
        if (Build.VERSION.SDK_INT >= 33) {
            ws.setAlgorithmicDarkeningAllowed(false);
        }
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        // Strictly disable file:// and content:// access inside WebView
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(false);
        ws.setAllowFileAccessFromFileURLs(false);
        ws.setAllowUniversalAccessFromFileURLs(false);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);

        NativeBridge bridge = new NativeBridge();
        webView.addJavascriptInterface(bridge, "JavaBridge");
        webView.addJavascriptInterface(bridge, "XiaolingNative");
        webView.addJavascriptInterface(bridge, "NovaNative");
        webView.addJavascriptInterface(bridge, "GrokBotNative");

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                mainHandler.post(() -> {
                    Uri origin = request.getOrigin();
                    if (isAllowedActiveOrigin(origin)) {
                        request.grant(request.getResources());
                    } else {
                        request.deny();
                    }
                });
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                try {
                    Intent intent = params.createIntent();
                    startActivityForResult(intent, REQ_FILE_CHOOSER);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    Toast.makeText(MainActivity.this, "无法打开文件选择器", Toast.LENGTH_SHORT).show();
                    return false;
                }
            }
        });

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                if (url != null && url.startsWith("https://xiaoling-recovery.local")) {
                    return;
                }
                pageLoaded = true;
                flushPendingIntentActions();
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                super.onReceivedError(view, request, error);
                if (request != null && request.isForMainFrame() && isRemoteMode()) {
                    Uri failingUri = request.getUrl();
                    if (failingUri != null && "xiaoling-recovery.local".equalsIgnoreCase(failingUri.getHost())) {
                        return;
                    }
                    String errDesc = "";
                    if (error != null && error.getDescription() != null) {
                        errDesc = error.getDescription().toString();
                    }
                    pageLoaded = false;
                    renderRemoteRecoveryPage(view, getNormalizedRemoteBaseUrl(), errDesc);
                }
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (uri == null) return false;
                String scheme = uri.getScheme();
                if (scheme == null) return true;
                if ("file".equalsIgnoreCase(scheme)
                        || "content".equalsIgnoreCase(scheme)
                        || "javascript".equalsIgnoreCase(scheme)
                        || "data".equalsIgnoreCase(scheme)) {
                    return true;
                }
                if ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) {
                    if ("xiaoling-recovery.local".equalsIgnoreCase(uri.getHost()) || isAllowedActiveOrigin(uri)) {
                        return false;
                    }
                    try {
                        Intent browser = new Intent(Intent.ACTION_VIEW, uri);
                        browser.addCategory(Intent.CATEGORY_BROWSABLE);
                        browser.setComponent(null);
                        browser.setSelector(null);
                        startActivity(browser);
                    } catch (Exception e) {
                        Toast.makeText(MainActivity.this, "无法在外部浏览器打开链接", Toast.LENGTH_SHORT).show();
                    }
                    return true;
                }
                try {
                    if ("intent".equalsIgnoreCase(scheme)) {
                        Intent parsed = Intent.parseUri(uri.toString(), Intent.URI_INTENT_SCHEME);
                        parsed.addCategory(Intent.CATEGORY_BROWSABLE);
                        parsed.setComponent(null);
                        parsed.setSelector(null);
                        parsed.removeFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                                | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
                                | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
                        startActivity(parsed);
                        return true;
                    }
                    Intent safeView = new Intent(Intent.ACTION_VIEW, uri);
                    safeView.addCategory(Intent.CATEGORY_BROWSABLE);
                    safeView.setComponent(null);
                    safeView.setSelector(null);
                    startActivity(safeView);
                    return true;
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "无法打开目标应用", Toast.LENGTH_SHORT).show();
                    return true;
                }
            }
        });

        webView.setDownloadListener((url, userAgent, contentDisposition, mimetype, contentLength) -> {
            String guessed = URLUtil.guessFileName(url, contentDisposition, mimetype);
            performDaemonFileDownload(url, guessed, mimetype, false);
        });

        setContentView(buildInsetAwareRoot(webView, initialBg));
        applySystemBarTheme(initialLight);
        registerPredictiveBackDispatcher(true);
        handleIncomingIntent(getIntent());
        waitAndLoadApp(0);
    }

    private boolean isSystemLightMode() {
        int mask = getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        return mask == Configuration.UI_MODE_NIGHT_NO;
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        boolean light = (newConfig.uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_NO;
        applySystemBarTheme(light);
    }

    private void initEphemeralShareKey() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(256, new SecureRandom());
            shareStagingKey = kg.generateKey();
        } catch (Exception e) {
            Log.w(TAG, "AES keygen error", e);
        }
    }

    private SharedPreferences getConnPrefs() {
        return getSharedPreferences(MuseGrokDaemonService.CONN_PREFS_NAME, MODE_PRIVATE);
    }

    private static String normalizeRemoteBaseUrl(String raw) {
        if (raw == null) return "";
        String s = raw.trim();
        while (s.endsWith("/")) {
            s = s.substring(0, s.length() - 1);
        }
        if (s.isEmpty()) return "";
        try {
            URL u = new URL(s);
            String proto = u.getProtocol();
            String host = u.getHost();
            if (!"http".equalsIgnoreCase(proto) && !"https".equalsIgnoreCase(proto)) {
                return "";
            }
            if (host == null || host.trim().isEmpty()) {
                return "";
            }
            int port = u.getPort();
            String path = u.getPath() != null ? u.getPath() : "";
            if ("/index.html".equalsIgnoreCase(path) || "/".equals(path)) {
                path = "";
            }
            while (path.endsWith("/")) {
                path = path.substring(0, path.length() - 1);
            }
            StringBuilder sb = new StringBuilder();
            sb.append(proto.toLowerCase(Locale.US)).append("://").append(host);
            if (port > 0 && !((port == 80 && "http".equalsIgnoreCase(proto)) || (port == 443 && "https".equalsIgnoreCase(proto)))) {
                sb.append(":").append(port);
            }
            if (!path.isEmpty()) {
                sb.append(path);
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private String getSavedRawRemoteUrl() {
        String raw = getConnPrefs().getString(MuseGrokDaemonService.PREF_REMOTE_URL, "");
        return raw != null ? raw.trim() : "";
    }

    private String getNormalizedRemoteBaseUrl() {
        return normalizeRemoteBaseUrl(getSavedRawRemoteUrl());
    }

    private String getConnMode() {
        String mode = getConnPrefs().getString(MuseGrokDaemonService.PREF_CONN_MODE, "local");
        if ("remote".equalsIgnoreCase(mode) && !getNormalizedRemoteBaseUrl().isEmpty()) {
            return "remote";
        }
        return "local";
    }

    private boolean isRemoteMode() {
        return "remote".equals(getConnMode());
    }

    private String getActiveBaseUrl() {
        if (isRemoteMode()) {
            String rem = getNormalizedRemoteBaseUrl();
            if (!rem.isEmpty()) return rem;
        }
        return MuseGrokDaemonService.DAEMON_BASE_URL;
    }

    private String getActiveAuthToken() {
        String cloudTok = getConnPrefs().getString(MuseGrokDaemonService.PREF_CLOUD_AUTH_TOKEN, "");
        cloudTok = cloudTok != null ? cloudTok.trim() : "";
        if (isRemoteMode()) {
            return cloudTok;
        }
        String localTok = MuseGrokDaemonService.readLocalAuthToken(this);
        if (localTok != null && !localTok.trim().isEmpty()) {
            return localTok.trim();
        }
        return cloudTok;
    }

    private static int effectivePort(String scheme, int port) {
        if (port > 0) return port;
        if ("https".equalsIgnoreCase(scheme)) return 443;
        if ("http".equalsIgnoreCase(scheme)) return 80;
        return -1;
    }

    private boolean isAllowedActiveOrigin(Uri uri) {
        if (uri == null) return false;
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null) return false;
        if (!isRemoteMode()) {
            return "http".equalsIgnoreCase(scheme)
                    && "127.0.0.1".equals(host)
                    && (uri.getPort() == 18765 || uri.getPort() == -1);
        }
        String remoteBase = getNormalizedRemoteBaseUrl();
        if (remoteBase.isEmpty()) return false;
        Uri remUri = Uri.parse(remoteBase);
        return scheme.equalsIgnoreCase(remUri.getScheme())
                && host.equalsIgnoreCase(remUri.getHost())
                && effectivePort(scheme, uri.getPort()) == effectivePort(remUri.getScheme(), remUri.getPort());
    }

    private boolean isAllowedActiveOriginUrl(URL u) {
        if (u == null) return false;
        String proto = u.getProtocol();
        String host = u.getHost();
        if (proto == null || host == null) return false;
        if (!isRemoteMode()) {
            return "http".equalsIgnoreCase(proto)
                    && "127.0.0.1".equals(host)
                    && u.getPort() == 18765;
        }
        try {
            URL rem = new URL(getNormalizedRemoteBaseUrl());
            return proto.equalsIgnoreCase(rem.getProtocol())
                    && host.equalsIgnoreCase(rem.getHost())
                    && effectivePort(proto, u.getPort()) == effectivePort(rem.getProtocol(), rem.getPort());
        } catch (Exception e) {
            return false;
        }
    }

    private HttpURLConnection openActiveHttpConnection(URL u, int connectMs, int readMs) throws Exception {
        String host = u.getHost();
        boolean isLoopback = "127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host);
        HttpURLConnection conn = (HttpURLConnection) (isLoopback ? u.openConnection(Proxy.NO_PROXY) : u.openConnection());
        conn.setConnectTimeout(connectMs);
        conn.setReadTimeout(readMs);
        String tok = getActiveAuthToken();
        if (!tok.isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + tok);
        }
        return conn;
    }

    private boolean isStepOSDevice() {
        try {
            getPackageManager().getPackageInfo("com.stepos.ailauncher", 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean isIgnoringBatteryOptimizationsInternal() {
        try {
            PowerManager pm = getSystemService(PowerManager.class);
            return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressLint("BatteryLife")
    private boolean requestIgnoreBatteryOptimizationsInternal() {
        mainHandler.post(() -> {
            try {
                PowerManager pm = getSystemService(PowerManager.class);
                if (pm != null && pm.isIgnoringBatteryOptimizations(getPackageName())) {
                    Toast.makeText(MainActivity.this, "已处于无限制后台保活白名单", Toast.LENGTH_SHORT).show();
                    return;
                }
            } catch (Throwable ignored) {
            }
            try {
                Intent direct = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                direct.setData(Uri.parse("package:" + getPackageName()));
                startActivity(direct);
                return;
            } catch (Throwable ignored) {
            }
            try {
                Intent listIntent = new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS);
                startActivity(listIntent);
                return;
            } catch (Throwable ignored) {
            }
            try {
                Intent appDetails = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                appDetails.setData(Uri.parse("package:" + getPackageName()));
                startActivity(appDetails);
            } catch (Throwable e) {
                Toast.makeText(MainActivity.this, "请在系统设置 -> 电池中将小灵助理设为无限制", Toast.LENGTH_LONG).show();
            }
        });
        return true;
    }

    private static String escapeHtmlText(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private void renderRemoteRecoveryPage(WebView view, String remoteUrl, String errDesc) {
        if (view == null) return;
        String safeUrlJs = JSONObject.quote(remoteUrl != null ? remoteUrl : "");
        String safeUrlHtml = escapeHtmlText(remoteUrl != null && !remoteUrl.isEmpty() ? remoteUrl : "未配置地址");
        String safeErrHtml = escapeHtmlText(errDesc != null && !errDesc.isEmpty() ? errDesc : "网络连接超时或远端服务暂不可达");
        String html = "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'/>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no'/>"
                + "<title>小灵助理 · 连接恢复</title>"
                + "<style>"
                + "*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}"
                + "body{min-height:100vh;background:#090D16;color:#F4F7FD;font-family:-apple-system,'PingFang SC','HarmonyOS Sans SC','MiSans',sans-serif;display:flex;align-items:center;justify-content:center;padding:20px}"
                + ".box{width:100%;max-width:420px;background:#121A2D;border:1px solid rgba(56,189,248,.35);border-radius:20px;padding:24px 20px;box-shadow:0 16px 44px rgba(0,0,0,.55)}"
                + ".badge{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:rgba(245,158,11,.18);border:1px solid rgba(245,158,11,.45);color:#FBBF24;font-size:12px;font-weight:800;margin-bottom:14px}"
                + "h1{font-size:19px;font-weight:800;line-height:1.35;margin-bottom:10px}"
                + "p{font-size:13.5px;color:#C2CCE0;line-height:1.6;margin-bottom:12px}"
                + ".meta{background:#090D16;border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:10px 12px;font-size:12px;color:#8090AE;line-height:1.55;word-break:break-all;margin-bottom:18px}"
                + ".btn{width:100%;min-height:46px;border-radius:13px;border:1px solid transparent;font-size:14px;font-weight:800;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:6px;margin-bottom:10px}"
                + ".btn-pri{background:linear-gradient(135deg,#2563EB,#06B6D4);color:#fff}"
                + ".btn-sec{background:#19243D;border-color:rgba(255,255,255,.15);color:#F4F7FD;margin-bottom:0}"
                + "</style></head><body>"
                + "<div class='box'>"
                + "<div class='badge'>☁️ 远端云服务暂不可达</div>"
                + "<h1>无法连接到小灵远端服务器</h1>"
                + "<p>当前处于「远端云端同步模式」，请检查手机网络或云服务器状态；您也可以随时一键切回手机本机离线独立模式，绝不卡死。</p>"
                + "<div class='meta'>远端地址：" + safeUrlHtml + "<br/>诊断信息：" + safeErrHtml + "</div>"
                + "<button class='btn btn-pri' id='btnRetry'>↻ 重新连接远端服务器</button>"
                + "<button class='btn btn-sec' id='btnLocal'>📱 一键切回本机离线独立模式</button>"
                + "</div>"
                + "<script>"
                + "var B=window.JavaBridge||window.XiaolingNative;"
                + "document.getElementById('btnRetry').addEventListener('click',function(){"
                + "  if(B&&B.switchConnectionMode){B.switchConnectionMode('remote'," + safeUrlJs + ",'');}else{location.reload();}"
                + "});"
                + "document.getElementById('btnLocal').addEventListener('click',function(){"
                + "  if(B&&B.switchConnectionMode){B.switchConnectionMode('local','','');}"
                + "});"
                + "</script></body></html>";
        view.loadDataWithBaseURL("https://xiaoling-recovery.local/", html, "text/html", "UTF-8", null);
    }

    private void startDaemonIntent(String action, Bundle extras) {
        if (isRemoteMode()) {
            return;
        }
        try {
            Intent svc = new Intent(this, MuseGrokDaemonService.class);
            if (action != null) svc.setAction(action);
            if (extras != null) svc.putExtras(extras);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        cleanupExpiredStagedFilesAsync();
        if (!isRemoteMode()) {
            startDaemonIntent(MuseGrokDaemonService.ACTION_RUN_DUE_TRACKERS, null);
        }
    }

    private void applySystemBarTheme(boolean lightTheme) {
        Window w = getWindow();
        if (w == null) return;
        int bg = Color.parseColor(lightTheme ? "#F5F7FB" : "#0B0F19");
        w.setStatusBarColor(bg);
        w.setNavigationBarColor(bg);
        View decor = w.peekDecorView();
        if (decor != null) {
            decor.setBackgroundColor(bg);
        }
        if (rootLayout != null) {
            rootLayout.setBackgroundColor(bg);
        }
        if (webView != null) {
            webView.setBackgroundColor(bg);
        }
        if (Build.VERSION.SDK_INT >= 30) {
            w.setDecorFitsSystemWindows(false);
            try {
                WindowInsetsController ic = decor != null ? decor.getWindowInsetsController() : null;
                if (ic != null) {
                    int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                            | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                    ic.setSystemBarsAppearance(lightTheme ? mask : 0, mask);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private View buildInsetAwareRoot(WebView content, int initialBg) {
        rootLayout = new FrameLayout(this);
        rootLayout.setBackgroundColor(initialBg);
        rootLayout.addView(content, new FrameLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.MATCH_PARENT));
        rootLayout.setOnApplyWindowInsetsListener((v, insets) -> {
            int top, bottom, left, right;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars()
                        | android.view.WindowInsets.Type.displayCutout());
                android.graphics.Insets ime = insets.getInsets(android.view.WindowInsets.Type.ime());
                top = bars.top;
                left = bars.left;
                right = bars.right;
                bottom = Math.max(bars.bottom, ime.bottom);
            } else {
                top = insets.getSystemWindowInsetTop();
                left = insets.getSystemWindowInsetLeft();
                right = insets.getSystemWindowInsetRight();
                bottom = insets.getSystemWindowInsetBottom();
            }
            v.setPadding(left, top, right, bottom);
            return insets;
        });
        return rootLayout;
    }

    private void registerPredictiveBackDispatcher(boolean enabled) {
        if (Build.VERSION.SDK_INT >= 33) {
            if (enabled && backCallback == null) {
                android.window.OnBackInvokedCallback cb = this::dispatchWebBackOrMinimize;
                getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                        android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb);
                backCallback = cb;
            } else if (!enabled && backCallback != null) {
                getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(
                        (android.window.OnBackInvokedCallback) backCallback);
                backCallback = null;
            }
        }
    }

    private void dispatchWebBackOrMinimize() {
        if (webView == null) {
            moveTaskToBack(true);
            return;
        }
        String js = "(function(){ try { "
                + "if (typeof window.__xiaolingHandleBack === 'function' && window.__xiaolingHandleBack()) return '1';"
                + "if (typeof window.handleAppBack === 'function' && window.handleAppBack()) return '1';"
                + "} catch(e){} return '0'; })()";
        webView.evaluateJavascript(js, val -> {
            if (!"\"1\"".equals(val)) {
                if (webView.canGoBack()) {
                    webView.goBack();
                } else {
                    moveTaskToBack(true);
                }
            }
        });
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
        if (pageLoaded) {
            flushPendingIntentActions();
        }
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        int holdSec = intent.getIntExtra("hold_wake_sec", 0);
        if (holdSec > 0) {
            Bundle b = new Bundle();
            b.putInt("seconds", Math.min(holdSec, 95));
            startDaemonIntent(MuseGrokDaemonService.ACTION_HOLD_SHORT_WAKE, b);
        }

        // Check deep-link extras from notification tap or explicit intent
        String runId = firstNonEmpty(
                intent.getStringExtra(MuseGrokDaemonService.EXTRA_RUN_ID),
                intent.getStringExtra("run_id")
        );
        String approvalId = firstNonEmpty(
                intent.getStringExtra(MuseGrokDaemonService.EXTRA_APPROVAL_ID),
                intent.getStringExtra("approval_id")
        );
        String takeoverId = firstNonEmpty(
                intent.getStringExtra(MuseGrokDaemonService.EXTRA_TAKEOVER_ID),
                intent.getStringExtra("takeover_id")
        );
        String goalId = firstNonEmpty(
                intent.getStringExtra(MuseGrokDaemonService.EXTRA_GOAL_ID),
                intent.getStringExtra("goal_id")
        );
        String category = firstNonEmpty(
                intent.getStringExtra(MuseGrokDaemonService.EXTRA_CATEGORY),
                intent.getStringExtra("tab")
        );
        if (!runId.isEmpty() || !approvalId.isEmpty() || !takeoverId.isEmpty() || !goalId.isEmpty()
                || MuseGrokDaemonService.ACTION_DEEP_LINK.equals(intent.getAction())) {
            try {
                JSONObject dl = new JSONObject();
                dl.put("runId", runId);
                dl.put("run_id", runId);
                dl.put("approvalId", approvalId);
                dl.put("approval_id", approvalId);
                dl.put("takeoverId", takeoverId);
                dl.put("takeover_id", takeoverId);
                dl.put("goalId", goalId);
                dl.put("goal_id", goalId);
                dl.put("category", category);
                dl.put("tab", !approvalId.isEmpty() ? "today" : (!runId.isEmpty() ? "tasks" : category));
                pendingDeepLinkJson = dl.toString();
            } catch (Exception ignored) {
            }
        }

        String act = intent.getAction();
        if (Intent.ACTION_SEND.equals(act) || Intent.ACTION_SEND_MULTIPLE.equals(act)) {
            stageIncomingShareAsync(intent);
        } else if (Intent.ACTION_ASSIST.equals(act)
                || Intent.ACTION_VOICE_COMMAND.equals(act)
                || Intent.ACTION_SEARCH_LONG_PRESS.equals(act)) {
            pendingAssistVoice = true;
        } else if ("com.musegrok.localnode.ACTION_SELF_TEST_ASR".equals(act)) {
            ioExec.execute(() -> {
                for (int i = 0; i < 40 && !voiceEngine.isReady(); i++) {
                    try {
                        Thread.sleep(200);
                    } catch (InterruptedException ignored) {
                    }
                }
                String asset = intent.getStringExtra("asset");
                if (asset == null || asset.isEmpty()) asset = "asr/test_zh_en.wav";
                String res = voiceEngine.testRecognizeAssetWav(asset);
                byte[] payload = res.getBytes(StandardCharsets.UTF_8);
                try {
                    File out = new File(getFilesDir(), "asr_selftest.json");
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        fos.write(payload);
                    }
                } catch (Exception ignored) {
                }
                try {
                    File extDir = getExternalFilesDir(null);
                    if (extDir != null) {
                        File extOut = new File(extDir, "asr_selftest.json");
                        try (FileOutputStream fos = new FileOutputStream(extOut)) {
                            fos.write(payload);
                        }
                    }
                } catch (Exception ignored) {
                }
            });
        }
    }

    /**
     * UX-02: Stages incoming shared text/URLs/files into encrypted private temp cache (<= 50MB)
     * without auto-executing, then invokes window.onNativeShareReceived(payload) so the user
     * chooses Summarize / Save for Later / Create Task (or Cancel with zero side-effects).
     */
    private void stageIncomingShareAsync(final Intent shareIntent) {
        final String action = shareIntent.getAction();
        final String mimeType = shareIntent.getType() != null ? shareIntent.getType() : "text/plain";
        final String subject = firstNonEmpty(
                shareIntent.getStringExtra(Intent.EXTRA_SUBJECT),
                shareIntent.getStringExtra(Intent.EXTRA_TITLE)
        );
        final String sharedText = shareIntent.getStringExtra(Intent.EXTRA_TEXT);
        final List<Uri> uris = extractSharedUris(shareIntent, action);

        ioExec.execute(() -> {
            String shareId = "shr_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
            List<StagedShareFile> stagedList = new ArrayList<>();
            JSONArray filesArr = new JSONArray();
            long totalBytes = 0L;
            boolean overLimit = false;
            String errorMsg = "";

            File stagingDir = getPrivateShareStagingDir();
            for (int idx = 0; idx < uris.size(); idx++) {
                Uri u = uris.get(idx);
                if (u == null) continue;
                try {
                    if (isBlockedSelfDataUri(u)) {
                        errorMsg = "已拦截指向应用私有目录的非法 URI";
                        continue;
                    }
                    ShareMeta meta = queryUriMeta(u, idx, mimeType);
                    if (meta.declaredSize > MAX_SHARE_BYTES) {
                        overLimit = true;
                        errorMsg = "文件「" + meta.displayName + "」超过 50MB 上限";
                        break;
                    }
                    if (totalBytes + Math.max(0L, meta.declaredSize) > MAX_SHARE_BYTES) {
                        overLimit = true;
                        errorMsg = "分享附件总大小超过 50MB 上限";
                        break;
                    }
                    File encOut = new File(stagingDir, shareId + "_" + idx + ".enc");
                    StagedCopyResult copied = copyAndEncryptUriStream(u, encOut, MAX_SHARE_BYTES - totalBytes);
                    if (copied.exceededLimit) {
                        //noinspection ResultOfMethodCallIgnored
                        encOut.delete();
                        overLimit = true;
                        errorMsg = "文件「" + meta.displayName + "」超过 50MB 上限";
                        break;
                    }
                    totalBytes += copied.plainBytes;
                    StagedShareFile ssf = new StagedShareFile(encOut, meta.displayName, meta.mimeType, copied.plainBytes, copied.sha256);
                    stagedList.add(ssf);

                    JSONObject fj = new JSONObject();
                    fj.put("index", idx);
                    fj.put("filename", meta.displayName);
                    fj.put("name", meta.displayName);
                    fj.put("mimeType", meta.mimeType);
                    fj.put("sizeBytes", copied.plainBytes);
                    fj.put("size", copied.plainBytes);
                    fj.put("sizeHuman", formatHumanBytes(copied.plainBytes));
                    fj.put("sha256", copied.sha256);
                    if (!copied.textPreview.isEmpty()) {
                        fj.put("textPreview", copied.textPreview);
                    }
                    filesArr.put(fj);
                } catch (Exception e) {
                    Log.w(TAG, "Failed staging shared URI: " + e.getMessage());
                    errorMsg = "读取分享文件失败: " + e.getMessage();
                }
            }

            if (overLimit) {
                for (StagedShareFile f : stagedList) {
                    //noinspection ResultOfMethodCallIgnored
                    f.encryptedFile.delete();
                }
                stagedList.clear();
                final String toastErr = errorMsg;
                mainHandler.post(() -> Toast.makeText(MainActivity.this, toastErr, Toast.LENGTH_LONG).show());
            } else if (!stagedList.isEmpty()) {
                stagedShares.put(shareId, stagedList);
            }

            try {
                JSONObject payload = new JSONObject();
                payload.put("shareId", shareId);
                payload.put("mimeType", mimeType);
                payload.put("title", subject);
                payload.put("text", sharedText != null ? sharedText : "");
                payload.put("files", filesArr);
                payload.put("fileCount", filesArr.length());
                payload.put("totalBytes", totalBytes);
                payload.put("totalSizeHuman", formatHumanBytes(totalBytes));
                payload.put("maxBytes", MAX_SHARE_BYTES);
                payload.put("overLimit", overLimit);
                if (!errorMsg.isEmpty()) {
                    payload.put("error", errorMsg);
                }
                pendingShareJson = payload.toString();
                if (pageLoaded) {
                    flushPendingIntentActions();
                }
            } catch (Exception ignored) {
            }
        });
    }

    @SuppressWarnings("deprecation")
    private List<Uri> extractSharedUris(Intent intent, String action) {
        List<Uri> out = new ArrayList<>();
        try {
            if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
                ArrayList<Uri> multi = Build.VERSION.SDK_INT >= 33
                        ? intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri.class)
                        : intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
                if (multi != null) {
                    for (Uri u : multi) {
                        if (u != null && !out.contains(u)) out.add(u);
                    }
                }
            } else {
                Uri single = Build.VERSION.SDK_INT >= 33
                        ? intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri.class)
                        : intent.getParcelableExtra(Intent.EXTRA_STREAM);
                if (single != null) out.add(single);
            }
            if (out.isEmpty() && intent.getClipData() != null) {
                ClipData cd = intent.getClipData();
                for (int i = 0; i < cd.getItemCount(); i++) {
                    Uri cu = cd.getItemAt(i).getUri();
                    if (cu != null && !out.contains(cu)) out.add(cu);
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private boolean isBlockedSelfDataUri(Uri uri) {
        if (uri == null) return true;
        if ("file".equalsIgnoreCase(uri.getScheme())) {
            try {
                String path = uri.getPath();
                if (path == null) return true;
                String canon = new File(path).getCanonicalPath();
                String appDataCanon = new File(getApplicationInfo().dataDir).getCanonicalPath();
                if (canon.equals(appDataCanon) || canon.startsWith(appDataCanon + File.separator)) {
                    return true;
                }
            } catch (Exception e) {
                return true;
            }
        }
        if (ArtifactFileProvider.AUTHORITY.equalsIgnoreCase(uri.getAuthority())) {
            return false;
        }
        return false;
    }

    private static final class ShareMeta {
        String displayName;
        String mimeType;
        long declaredSize;
    }

    private ShareMeta queryUriMeta(Uri uri, int idx, String fallbackMime) {
        ShareMeta m = new ShareMeta();
        ContentResolver cr = getContentResolver();
        String resolvedMime = cr.getType(uri);
        m.mimeType = (resolvedMime != null && !resolvedMime.isEmpty()) ? resolvedMime : fallbackMime;
        m.declaredSize = -1L;
        m.displayName = "";

        try (Cursor c = cr.query(uri, new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (nameIdx >= 0 && !c.isNull(nameIdx)) {
                    m.displayName = c.getString(nameIdx);
                }
                int sizeIdx = c.getColumnIndex(OpenableColumns.SIZE);
                if (sizeIdx >= 0 && !c.isNull(sizeIdx)) {
                    m.declaredSize = c.getLong(sizeIdx);
                }
            }
        } catch (Exception ignored) {
        }

        if (m.displayName == null || m.displayName.trim().isEmpty()) {
            String last = uri.getLastPathSegment();
            m.displayName = (last != null && !last.isEmpty()) ? last : ("shared_file_" + (idx + 1));
        }
        m.displayName = sanitizeFileName(m.displayName);
        if ("application/octet-stream".equalsIgnoreCase(m.mimeType) || "*/*".equals(m.mimeType)) {
            m.mimeType = ArtifactFileProvider.guessMimeType(m.displayName);
        }
        return m;
    }

    private static final class StagedCopyResult {
        long plainBytes;
        boolean exceededLimit;
        String sha256 = "";
        String textPreview = "";
    }

    private StagedCopyResult copyAndEncryptUriStream(Uri uri, File dstEncFile, long maxAllowedBytes) throws Exception {
        StagedCopyResult res = new StagedCopyResult();
        if (shareStagingKey == null) {
            initEphemeralShareKey();
        }
        byte[] iv = new byte[GCM_IV_LEN];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, shareStagingKey, new GCMParameterSpec(GCM_TAG_BITS, iv));

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] previewBuf = new byte[4096];
        int previewLen = 0;

        try (InputStream is = getContentResolver().openInputStream(uri);
             FileOutputStream fos = new FileOutputStream(dstEncFile)) {
            if (is == null) {
                throw new IllegalStateException("无法读取分享数据流");
            }
            fos.write(iv);
            try (CipherOutputStream cos = new CipherOutputStream(fos, cipher)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) != -1) {
                    res.plainBytes += n;
                    if (res.plainBytes > maxAllowedBytes) {
                        res.exceededLimit = true;
                        return res;
                    }
                    md.update(buf, 0, n);
                    cos.write(buf, 0, n);
                    if (previewLen < previewBuf.length) {
                        int take = Math.min(n, previewBuf.length - previewLen);
                        System.arraycopy(buf, 0, previewBuf, previewLen, take);
                        previewLen += take;
                    }
                }
            }
        }
        // Restrict staged file strictly to app owner (0600)
        //noinspection ResultOfMethodCallIgnored
        dstEncFile.setReadable(false, false);
        //noinspection ResultOfMethodCallIgnored
        dstEncFile.setReadable(true, true);
        //noinspection ResultOfMethodCallIgnored
        dstEncFile.setWritable(false, false);
        //noinspection ResultOfMethodCallIgnored
        dstEncFile.setWritable(true, true);

        res.sha256 = bytesToHex(md.digest());
        String nameLower = dstEncFile.getName().toLowerCase(Locale.US);
        if (previewLen > 0 && isLikelyPlainText(previewBuf, previewLen) && !nameLower.endsWith(".pdf")) {
            res.textPreview = new String(previewBuf, 0, previewLen, StandardCharsets.UTF_8);
        }
        return res;
    }

    private File getPrivateShareStagingDir() {
        File dir = new File(getCacheDir(), "shared_staging");
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            //noinspection ResultOfMethodCallIgnored
            dir.setReadable(false, false);
            //noinspection ResultOfMethodCallIgnored
            dir.setReadable(true, true);
            //noinspection ResultOfMethodCallIgnored
            dir.setWritable(false, false);
            //noinspection ResultOfMethodCallIgnored
            dir.setWritable(true, true);
            //noinspection ResultOfMethodCallIgnored
            dir.setExecutable(false, false);
            //noinspection ResultOfMethodCallIgnored
            dir.setExecutable(true, true);
        }
        return dir;
    }

    private void cleanupExpiredStagedFilesAsync() {
        ioExec.execute(() -> {
            long now = System.currentTimeMillis();
            for (Map.Entry<String, List<StagedShareFile>> entry : stagedShares.entrySet()) {
                List<StagedShareFile> files = entry.getValue();
                if (files == null || files.isEmpty() || (now - files.get(0).createdAtMs > STAGED_SHARE_TTL_MS)) {
                    discardShareByIdInternal(entry.getKey());
                }
            }
            File dir = new File(getCacheDir(), "shared_staging");
            File[] list = dir.listFiles();
            if (list != null) {
                for (File f : list) {
                    if (now - f.lastModified() > STAGED_SHARE_TTL_MS) {
                        //noinspection ResultOfMethodCallIgnored
                        f.delete();
                    }
                }
            }
        });
    }

    private int discardShareByIdInternal(String shareId) {
        if (shareId == null || shareId.isEmpty()) return 0;
        int deleted = 0;
        List<StagedShareFile> list = stagedShares.remove(shareId);
        if (list != null) {
            for (StagedShareFile f : list) {
                if (f.encryptedFile != null && f.encryptedFile.exists() && f.encryptedFile.delete()) {
                    deleted++;
                }
            }
        }
        File dir = new File(getCacheDir(), "shared_staging");
        File[] raw = dir.listFiles();
        if (raw != null) {
            String prefix = sanitizeFileName(shareId) + "_";
            for (File f : raw) {
                if (f.getName().startsWith(prefix) && f.delete()) {
                    deleted++;
                }
            }
        }
        return deleted;
    }

    private void flushPendingIntentActions() {
        if (!pageLoaded || webView == null) return;

        if (pendingDeepLinkJson != null) {
            final String dlRaw = pendingDeepLinkJson;
            pendingDeepLinkJson = null;
            mainHandler.postDelayed(() -> evalJs(
                    "(function(p){ if (typeof window.onNativeDeepLink === 'function') { window.onNativeDeepLink(p); } })("
                            + dlRaw + ");"
            ), 220);
        }

        if (pendingShareJson != null) {
            final String shareRaw = pendingShareJson;
            pendingShareJson = null;
            mainHandler.postDelayed(() -> evalJs(
                    "(function(p){ if (typeof window.onNativeShareReceived === 'function') { window.onNativeShareReceived(p); } })("
                            + shareRaw + ");"
            ), 280);
        }

        if (pendingAssistVoice) {
            pendingAssistVoice = false;
            mainHandler.postDelayed(() -> evalJs(
                    "(function(){ "
                            + "if (typeof window.onNativeAssistLaunch === 'function') { window.onNativeAssistLaunch({mode:'voice'}); return; } "
                            + "if (typeof window.openVoiceFromAssist === 'function') { window.openVoiceFromAssist(); return; } "
                            + "if (typeof window.onNativeDeepLink === 'function') { window.onNativeDeepLink({tab:'delegate', voice:true, focusInput:true}); } "
                            + "})();"
            ), 260);
        }
    }

    private void requestInitialPermissions() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF_PERMS);
            }
        }
    }

    private void waitAndLoadApp(int attempt) {
        if (isRemoteMode()) {
            final String remoteTarget = getNormalizedRemoteBaseUrl() + "/";
            mainHandler.post(() -> {
                if (webView != null) {
                    pageLoaded = false;
                    webView.loadUrl(remoteTarget);
                }
            });
            return;
        }
        ioExec.execute(() -> {
            boolean ready = false;
            try {
                URL u = new URL("http://127.0.0.1:18765/healthz");
                HttpURLConnection c = (HttpURLConnection) u.openConnection(Proxy.NO_PROXY);
                c.setConnectTimeout(600);
                c.setReadTimeout(600);
                ready = (c.getResponseCode() == 200);
                c.disconnect();
            } catch (Exception ignored) {
            }
            if (ready || attempt >= 12) {
                mainHandler.post(() -> {
                    if (webView != null) {
                        pageLoaded = false;
                        webView.loadUrl("http://127.0.0.1:18765/");
                    }
                });
            } else {
                mainHandler.postDelayed(() -> waitAndLoadApp(attempt + 1), 280);
            }
        });
    }

    private void evalJs(final String script) {
        mainHandler.post(() -> {
            if (webView != null) {
                webView.evaluateJavascript(script, null);
            }
        });
    }

    private void dispatchJsCallback(String callbackId, String globalHandlerName, JSONObject resultObj) {
        final String jsonLiteral = resultObj.toString();
        final String cbQuoted = JSONObject.quote(callbackId != null ? callbackId : "");
        evalJs("(function(cbId, res){ try { "
                + "if (typeof window." + globalHandlerName + " === 'function') { window." + globalHandlerName + "(res); } "
                + "if (cbId && window.__xiaolingCallbacks && typeof window.__xiaolingCallbacks[cbId] === 'function') { "
                + "  var fn = window.__xiaolingCallbacks[cbId]; delete window.__xiaolingCallbacks[cbId]; fn(res); "
                + "} else if (cbId && typeof window[cbId] === 'function') { window[cbId](res); } "
                + "} catch(e){} })(" + cbQuoted + "," + jsonLiteral + ");");
    }

    private void startSherpaRecordingInternal(boolean autoSend, boolean autoVad) {
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            pendingVoiceAutoSend = autoSend;
            pendingVoiceAutoVad = autoVad;
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQ_AUDIO_PERM);
            return;
        }
        vibrateShort();
        voiceEngine.startRecording(autoSend, autoVad, new SherpaVoiceEngine.Listener() {
            @Override
            public void onState(String state, String message) {
                evalJs("window.onNativeVoiceState && window.onNativeVoiceState("
                        + JSONObject.quote(state) + "," + JSONObject.quote(message) + ");");
            }

            @Override
            public void onVolume(int level) {
                evalJs("window.onNativeVoiceVolume && window.onNativeVoiceVolume(" + level + ");");
            }

            @Override
            public void onPartial(String partialText) {
                evalJs("window.onNativeVoicePartial && window.onNativeVoicePartial("
                        + JSONObject.quote(partialText) + ");");
            }

            @Override
            public void onFinal(String finalText, boolean sendNow) {
                vibrateShort();
                evalJs("window.onNativeVoiceResult && window.onNativeVoiceResult("
                        + JSONObject.quote(finalText) + "," + (sendNow ? "true" : "false") + ");");
            }

            @Override
            public void onError(String errorMessage) {
                evalJs("window.onNativeVoiceError && window.onNativeVoiceError("
                        + JSONObject.quote(errorMessage) + ");");
            }
        });
    }

    @SuppressWarnings("deprecation")
    private void requestDeviceCredentialInternal(String title, String subtitle, String callbackId) {
        final String safeTitle = (title != null && !title.trim().isEmpty()) ? title.trim() : "小灵助理 · 高风险操作确认";
        final String safeSubtitle = (subtitle != null && !subtitle.trim().isEmpty())
                ? subtitle.trim()
                : "请验证机主锁屏凭据或生物识别以继续";

        KeyguardManager km = getSystemService(KeyguardManager.class);
        if (km == null || !km.isDeviceSecure()) {
            // UX-05: Device has no screen lock configured -> gracefully return verified=true with explicit UI fallback marker
            try {
                JSONObject res = new JSONObject();
                res.put("callbackId", callbackId != null ? callbackId : "");
                res.put("verified", true);
                res.put("noScreenLock", true);
                res.put("requiresExplicitUiConfirm", true);
                res.put("method", "ui_fallback_no_lock");
                res.put("message", "当前设备未设置锁屏密码，已使用界面显式确认模式");
                dispatchJsCallback(callbackId, "onNativeCredentialResult", res);
            } catch (Exception ignored) {
            }
            return;
        }

        if (Build.VERSION.SDK_INT >= 30) {
            try {
                BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                        .setTitle(safeTitle)
                        .setSubtitle(safeSubtitle)
                        .setAllowedAuthenticators(
                                BiometricManager.Authenticators.BIOMETRIC_STRONG
                                        | BiometricManager.Authenticators.BIOMETRIC_WEAK
                                        | BiometricManager.Authenticators.DEVICE_CREDENTIAL
                        )
                        .build();
                prompt.authenticate(new CancellationSignal(), getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        vibrateShort();
                        emitCredentialResult(callbackId, true, "biometric_or_credential", "");
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, CharSequence errString) {
                        emitCredentialResult(callbackId, false, "biometric_error",
                                errString != null ? errString.toString() : ("验证取消 (" + errorCode + ")"));
                    }

                    @Override
                    public void onAuthenticationFailed() {
                        // BiometricPrompt stays open for retry until user cancels or succeeds
                    }
                });
                return;
            } catch (Throwable t) {
                Log.w(TAG, "BiometricPrompt fallback to ConfirmDeviceCredential: " + t.getMessage());
            }
        }

        try {
            Intent confirmIntent = km.createConfirmDeviceCredentialIntent(safeTitle, safeSubtitle);
            if (confirmIntent != null) {
                pendingCredentialCallbackId = callbackId;
                startActivityForResult(confirmIntent, REQ_CONFIRM_CREDENTIAL);
                return;
            }
        } catch (Throwable t) {
            Log.w(TAG, "ConfirmDeviceCredential failed: " + t.getMessage());
        }
        emitCredentialResult(callbackId, true, "ui_fallback_no_lock", "系统凭据页不可用，回退显式确认");
    }

    private void emitCredentialResult(String callbackId, boolean verified, String method, String message) {
        try {
            JSONObject res = new JSONObject();
            res.put("callbackId", callbackId != null ? callbackId : "");
            res.put("verified", verified);
            res.put("noScreenLock", "ui_fallback_no_lock".equals(method));
            res.put("method", method);
            res.put("message", message != null ? message : "");
            dispatchJsCallback(callbackId, "onNativeCredentialResult", res);
        } catch (Exception ignored) {
        }
    }

    private void vibrateShort() {
        try {
            Vibrator vib = getSystemService(Vibrator.class);
            if (vib != null && vib.hasVibrator()) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    vib.vibrate(VibrationEffect.createOneShot(18, VibrationEffect.DEFAULT_AMPLITUDE));
                } else {
                    vib.vibrate(18);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_AUDIO_PERM) {
            if (grantResults != null && grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startSherpaRecordingInternal(pendingVoiceAutoSend, pendingVoiceAutoVad);
            } else {
                evalJs("window.onNativeVoiceError && window.onNativeVoiceError('请在系统提示中允许麦克风权限以使用语音输入');");
            }
        } else if (requestCode == REQ_CALENDAR_PERM) {
            boolean readOk = checkSelfPermission(Manifest.permission.READ_CALENDAR) == PackageManager.PERMISSION_GRANTED;
            boolean writeOk = checkSelfPermission(Manifest.permission.WRITE_CALENDAR) == PackageManager.PERMISSION_GRANTED;
            try {
                JSONObject res = new JSONObject();
                res.put("callbackId", pendingCalendarCallbackId != null ? pendingCalendarCallbackId : "");
                res.put("readGranted", readOk);
                res.put("writeGranted", writeOk);
                res.put("granted", readOk && writeOk);
                dispatchJsCallback(pendingCalendarCallbackId, "onNativeCalendarPermissionResult", res);
            } catch (Exception ignored) {
            }
            pendingCalendarCallbackId = null;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER) {
            if (filePathCallback != null) {
                Uri[] results = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
                filePathCallback.onReceiveValue(results);
                filePathCallback = null;
            }
        } else if (requestCode == REQ_CONFIRM_CREDENTIAL) {
            String cbId = pendingCredentialCallbackId;
            pendingCredentialCallbackId = null;
            boolean ok = (resultCode == Activity.RESULT_OK);
            emitCredentialResult(cbId, ok, "device_credential", ok ? "" : "机主取消了凭据验证");
        }
    }

    // =========================================================================
    // Calendar & Artifact Helpers (ACT-03 & S07)
    // =========================================================================

    private static long parseFlexibleTimeMs(String raw, long defaultMs) {
        if (raw == null || raw.trim().isEmpty()) return defaultMs;
        String s = raw.trim();
        if (s.matches("^\\d{10,13}$")) {
            try {
                long v = Long.parseLong(s);
                return s.length() == 10 ? v * 1000L : v;
            } catch (NumberFormatException ignored) {
            }
        }
        try {
            return OffsetDateTime.parse(s).toInstant().toEpochMilli();
        } catch (Exception ignored) {
        }
        try {
            return Instant.parse(s).toEpochMilli();
        } catch (Exception ignored) {
        }
        try {
            if (s.contains("T")) {
                String norm = s.length() == 16 ? (s + ":00") : s;
                return LocalDateTime.parse(norm).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
            }
            if (s.contains(" ")) {
                SimpleDateFormat fmt = new SimpleDateFormat(s.length() > 16 ? "yyyy-MM-dd HH:mm:ss" : "yyyy-MM-dd HH:mm", Locale.US);
                Date d = fmt.parse(s);
                if (d != null) return d.getTime();
            }
            return LocalDate.parse(s).atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli();
        } catch (Exception ignored) {
        }
        return defaultMs;
    }

    private static String formatIsoOffset(long epochMs) {
        return Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()).format(DateTimeFormatter.ISO_OFFSET_DATE_TIME);
    }

    private JSONArray queryCalendarEventsArray(long startMs, long endMs) {
        JSONArray arr = new JSONArray();
        if (checkSelfPermission(Manifest.permission.READ_CALENDAR) != PackageManager.PERMISSION_GRANTED) {
            return arr;
        }
        String[] proj = new String[]{
                CalendarContract.Instances.EVENT_ID,
                CalendarContract.Instances.TITLE,
                CalendarContract.Instances.BEGIN,
                CalendarContract.Instances.END,
                CalendarContract.Instances.ALL_DAY,
                CalendarContract.Instances.EVENT_LOCATION,
                CalendarContract.Instances.AVAILABILITY,
                CalendarContract.Instances.STATUS
        };
        try (Cursor c = CalendarContract.Instances.query(getContentResolver(), proj, startMs, endMs)) {
            if (c != null) {
                while (c.moveToNext()) {
                    int status = c.isNull(7) ? CalendarContract.Instances.STATUS_CONFIRMED : c.getInt(7);
                    if (status == CalendarContract.Instances.STATUS_CANCELED) continue;
                    long evId = c.getLong(0);
                    String title = c.isNull(1) ? "" : c.getString(1);
                    long begin = c.getLong(2);
                    long end = c.getLong(3);
                    boolean allDay = c.getInt(4) == 1;
                    String loc = c.isNull(5) ? "" : c.getString(5);
                    int avail = c.isNull(6) ? CalendarContract.Instances.AVAILABILITY_BUSY : c.getInt(6);

                    JSONObject ev = new JSONObject();
                    ev.put("event_id", String.valueOf(evId));
                    ev.put("title", title);
                    ev.put("beginMs", begin);
                    ev.put("endMs", end);
                    ev.put("startIso", formatIsoOffset(begin));
                    ev.put("endIso", formatIsoOffset(end));
                    ev.put("allDay", allDay);
                    ev.put("location", loc);
                    ev.put("busy", avail == CalendarContract.Instances.AVAILABILITY_BUSY);
                    arr.put(ev);
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "queryCalendarEventsArray error: " + e.getMessage());
        }
        return arr;
    }

    private long resolveOrCreateWritableCalendarId() {
        ContentResolver cr = getContentResolver();
        String[] proj = new String[]{
                CalendarContract.Calendars._ID,
                CalendarContract.Calendars.IS_PRIMARY,
                CalendarContract.Calendars.CALENDAR_ACCESS_LEVEL,
                CalendarContract.Calendars.VISIBLE
        };
        long fallbackId = -1L;
        try (Cursor c = cr.query(CalendarContract.Calendars.CONTENT_URI, proj, null, null, null)) {
            if (c != null) {
                while (c.moveToNext()) {
                    long id = c.getLong(0);
                    int primary = c.isNull(1) ? 0 : c.getInt(1);
                    int access = c.isNull(2) ? 0 : c.getInt(2);
                    int visible = c.isNull(3) ? 1 : c.getInt(3);
                    if (access >= CalendarContract.Calendars.CAL_ACCESS_CONTRIBUTOR) {
                        if (primary == 1) return id;
                        if (fallbackId < 0 && visible == 1) fallbackId = id;
                        if (fallbackId < 0) fallbackId = id;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        if (fallbackId > 0) return fallbackId;

        // Provision a local on-device calendar if no cloud calendar exists (e.g. StepOS non-GMS phone)
        try {
            Uri calUri = CalendarContract.Calendars.CONTENT_URI.buildUpon()
                    .appendQueryParameter(CalendarContract.CALLER_IS_SYNCADAPTER, "true")
                    .appendQueryParameter(CalendarContract.Calendars.ACCOUNT_NAME, "XiaolingLocal")
                    .appendQueryParameter(CalendarContract.Calendars.ACCOUNT_TYPE, CalendarContract.ACCOUNT_TYPE_LOCAL)
                    .build();
            ContentValues cv = new ContentValues();
            cv.put(CalendarContract.Calendars.ACCOUNT_NAME, "XiaolingLocal");
            cv.put(CalendarContract.Calendars.ACCOUNT_TYPE, CalendarContract.ACCOUNT_TYPE_LOCAL);
            cv.put(CalendarContract.Calendars.NAME, "xiaoling_assistant");
            cv.put(CalendarContract.Calendars.CALENDAR_DISPLAY_NAME, "小灵助理日程");
            cv.put(CalendarContract.Calendars.CALENDAR_COLOR, 0xFF3B82F6);
            cv.put(CalendarContract.Calendars.CALENDAR_ACCESS_LEVEL, CalendarContract.Calendars.CAL_ACCESS_OWNER);
            cv.put(CalendarContract.Calendars.OWNER_ACCOUNT, "XiaolingLocal");
            cv.put(CalendarContract.Calendars.VISIBLE, 1);
            cv.put(CalendarContract.Calendars.SYNC_EVENTS, 1);
            cv.put(CalendarContract.Calendars.CALENDAR_TIME_ZONE, TimeZone.getDefault().getID());
            Uri inserted = cr.insert(calUri, cv);
            if (inserted != null) {
                return ContentUris.parseId(inserted);
            }
        } catch (Exception e) {
            Log.w(TAG, "Local calendar provision warning: " + e.getMessage());
        }
        return -1L;
    }

    private void launchCalendarInsertIntent(String title, String description, String location, long beginMs, long endMs) {
        mainHandler.post(() -> {
            try {
                Intent intent = new Intent(Intent.ACTION_INSERT)
                        .setData(CalendarContract.Events.CONTENT_URI)
                        .putExtra(CalendarContract.EXTRA_EVENT_BEGIN_TIME, beginMs)
                        .putExtra(CalendarContract.EXTRA_EVENT_END_TIME, endMs)
                        .putExtra(CalendarContract.Events.TITLE, title != null && !title.isEmpty() ? title : "小灵助理日程")
                        .putExtra(CalendarContract.Events.DESCRIPTION, description != null ? description : "");
                if (location != null && !location.trim().isEmpty()) {
                    intent.putExtra(CalendarContract.Events.EVENT_LOCATION, location.trim());
                }
                startActivity(intent);
            } catch (Exception e) {
                Toast.makeText(MainActivity.this, "无法拉起系统日历: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            }
        });
    }

    private JSONObject uploadSingleStagedFileToDaemon(StagedShareFile ssf) throws Exception {
        if (shareStagingKey == null || ssf.encryptedFile == null || !ssf.encryptedFile.exists()) {
            throw new IllegalStateException("暂存文件已过期或已被清理");
        }
        String boundary = "----XiaolingShareBoundary" + UUID.randomUUID().toString().replace("-", "");
        URL url = new URL(getActiveBaseUrl() + "/api/v1/attachments");
        HttpURLConnection conn = openActiveHttpConnection(url, 4000, 45_000);
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setChunkedStreamingMode(16384);
        conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);

        try (FileInputStream fis = new FileInputStream(ssf.encryptedFile);
             OutputStream os = conn.getOutputStream()) {
            byte[] iv = new byte[GCM_IV_LEN];
            int ivRead = 0;
            while (ivRead < GCM_IV_LEN) {
                int r = fis.read(iv, ivRead, GCM_IV_LEN - ivRead);
                if (r < 0) throw new IllegalStateException("暂存加密头损坏");
                ivRead += r;
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, shareStagingKey, new GCMParameterSpec(GCM_TAG_BITS, iv));

            String header = "--" + boundary + "\r\n"
                    + "Content-Disposition: form-data; name=\"file\"; filename=\""
                    + ssf.displayName.replace("\"", "_") + "\"\r\n"
                    + "Content-Type: " + ssf.mimeType + "\r\n\r\n";
            os.write(header.getBytes(StandardCharsets.UTF_8));

            try (CipherInputStream cis = new CipherInputStream(fis, cipher)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = cis.read(buf)) != -1) {
                    os.write(buf, 0, n);
                }
            }
            String footer = "\r\n--" + boundary + "--\r\n";
            os.write(footer.getBytes(StandardCharsets.UTF_8));
            os.flush();
        }

        int code = conn.getResponseCode();
        InputStream respStream = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
        StringBuilder sb = new StringBuilder();
        if (respStream != null) {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(respStream, StandardCharsets.UTF_8))) {
                String ln;
                while ((ln = br.readLine()) != null) sb.append(ln);
            }
        }
        conn.disconnect();
        if (code < 200 || code >= 300) {
            throw new IllegalStateException("附件上传失败 HTTP " + code + ": " + sb);
        }
        try {
            return new JSONObject(sb.toString());
        } catch (Exception e) {
            JSONObject fallback = new JSONObject();
            fallback.put("filename", ssf.displayName);
            fallback.put("sizeBytes", ssf.plainSize);
            fallback.put("sha256", ssf.sha256);
            return fallback;
        }
    }

    // =========================================================================
    // JavaBridge / XiaolingNative Interface
    // =========================================================================

    public class NativeBridge {
        @JavascriptInterface
        public String getShellInfo() {
            try {
                JSONObject o = new JSONObject();
                o.put("platform", "android");
                o.put("versionName", "7.1.0");
                o.put("versionCode", 710);
                o.put("sdkInt", Build.VERSION.SDK_INT);
                o.put("connMode", getConnMode());
                o.put("isStepOS", isStepOSDevice());
                o.put("brand", Build.BRAND != null ? Build.BRAND : "");
                o.put("model", Build.MODEL != null ? Build.MODEL : "");
                o.put("deviceSecure", isDeviceSecure());
                o.put("batteryOptimizationIgnored", isIgnoringBatteryOptimizationsInternal());
                o.put("calendarReadGranted", checkSelfPermission(Manifest.permission.READ_CALENDAR) == PackageManager.PERMISSION_GRANTED);
                o.put("calendarWriteGranted", checkSelfPermission(Manifest.permission.WRITE_CALENDAR) == PackageManager.PERMISSION_GRANTED);
                return o.toString();
            } catch (Exception e) {
                return "{\"platform\":\"android\",\"versionName\":\"7.1.0\"}";
            }
        }

        @JavascriptInterface
        public String getConnectionConfig() {
            try {
                SharedPreferences sp = getConnPrefs();
                String savedTok = sp.getString(MuseGrokDaemonService.PREF_CLOUD_AUTH_TOKEN, "");
                JSONObject o = new JSONObject();
                o.put("mode", getConnMode());
                o.put("remoteUrl", getSavedRawRemoteUrl());
                o.put("hasAuthToken", savedTok != null && !savedTok.trim().isEmpty());
                o.put("isStepOS", isStepOSDevice());
                o.put("manufacturer", Build.MANUFACTURER != null ? Build.MANUFACTURER : "");
                o.put("brand", Build.BRAND != null ? Build.BRAND : "");
                o.put("model", Build.MODEL != null ? Build.MODEL : "");
                o.put("batteryOptimizationIgnored", isIgnoringBatteryOptimizationsInternal());
                return o.toString();
            } catch (Exception e) {
                return "{\"mode\":\"local\",\"remoteUrl\":\"\",\"hasAuthToken\":false,\"isStepOS\":false,\"manufacturer\":\"\",\"brand\":\"\",\"model\":\"\",\"batteryOptimizationIgnored\":false}";
            }
        }

        @JavascriptInterface
        public String switchConnectionMode(String mode, String remoteUrl, String authToken) {
            JSONObject out = new JSONObject();
            try {
                String targetMode = (mode != null && "remote".equalsIgnoreCase(mode.trim())) ? "remote" : "local";
                SharedPreferences sp = getConnPrefs();
                String prevUrl = normalizeRemoteBaseUrl(sp.getString(MuseGrokDaemonService.PREF_REMOTE_URL, ""));
                if ("remote".equals(targetMode)) {
                    String normUrl = normalizeRemoteBaseUrl(remoteUrl);
                    if (normUrl.isEmpty()) {
                        out.put("ok", false);
                        out.put("error", "请输入有效的远端服务器地址（需以 http:// 或 https:// 开头）");
                        return out.toString();
                    }
                    SharedPreferences.Editor ed = sp.edit();
                    ed.putString(MuseGrokDaemonService.PREF_CONN_MODE, "remote");
                    ed.putString(MuseGrokDaemonService.PREF_REMOTE_URL, normUrl);
                    if (authToken != null && !authToken.trim().isEmpty()) {
                        ed.putString(MuseGrokDaemonService.PREF_CLOUD_AUTH_TOKEN, authToken.trim());
                    } else if (!normUrl.equalsIgnoreCase(prevUrl)) {
                        ed.putString(MuseGrokDaemonService.PREF_CLOUD_AUTH_TOKEN, "");
                    }
                    ed.commit();

                    MuseGrokDaemonService.cancelAllLocalSchedules(MainActivity.this);
                    try {
                        stopService(new Intent(MainActivity.this, MuseGrokDaemonService.class));
                    } catch (Throwable ignored) {
                    }

                    final String loadTarget = normUrl + "/";
                    mainHandler.post(() -> {
                        pageLoaded = false;
                        if (webView != null) {
                            webView.stopLoading();
                            webView.loadUrl(loadTarget);
                        }
                    });
                    out.put("ok", true);
                    out.put("mode", "remote");
                    out.put("remoteUrl", normUrl);
                    return out.toString();
                } else {
                    SharedPreferences.Editor ed = sp.edit();
                    ed.putString(MuseGrokDaemonService.PREF_CONN_MODE, "local");
                    if (remoteUrl != null && !remoteUrl.trim().isEmpty()) {
                        String normOptional = normalizeRemoteBaseUrl(remoteUrl);
                        if (!normOptional.isEmpty()) {
                            ed.putString(MuseGrokDaemonService.PREF_REMOTE_URL, normOptional);
                        }
                    }
                    ed.commit();

                    mainHandler.post(() -> {
                        pageLoaded = false;
                        if (webView != null) {
                            webView.stopLoading();
                        }
                        startDaemonIntent(null, null);
                        waitAndLoadApp(0);
                    });
                    out.put("ok", true);
                    out.put("mode", "local");
                    out.put("remoteUrl", getSavedRawRemoteUrl());
                    return out.toString();
                }
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("error", String.valueOf(e.getMessage()));
                } catch (Exception ignored) {
                }
                return out.toString();
            }
        }

        @JavascriptInterface
        public void syncCloudAuthToken(String authToken) {
            try {
                String clean = authToken != null ? authToken.trim() : "";
                getConnPrefs().edit().putString(MuseGrokDaemonService.PREF_CLOUD_AUTH_TOKEN, clean).apply();
            } catch (Throwable ignored) {
            }
        }

        @JavascriptInterface
        public boolean isIgnoringBatteryOptimizations() {
            return isIgnoringBatteryOptimizationsInternal();
        }

        @JavascriptInterface
        public boolean requestIgnoreBatteryOptimizations() {
            return requestIgnoreBatteryOptimizationsInternal();
        }

        @JavascriptInterface
        public void copy(String text) {
            mainHandler.post(() -> {
                ClipboardManager cm = getSystemService(ClipboardManager.class);
                if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("小灵助理", text != null ? text : ""));
            });
        }

        @JavascriptInterface
        public void haptic() {
            mainHandler.post(MainActivity.this::vibrateShort);
        }

        @JavascriptInterface
        public void setThemeMode(boolean lightMode) {
            mainHandler.post(() -> applySystemBarTheme(lightMode));
        }

        /**
         * V7 Run-Scoped WakeLock Bridge: forwards active run count to MuseGrokDaemonService
         * so background runs survive MainActivity closing without ever leaking idle WakeLocks.
         */
        @JavascriptInterface
        public void notifyRunState(int activeRuns) {
            Bundle b = new Bundle();
            b.putInt("active_runs", Math.max(0, activeRuns));
            b.putBoolean("emergency_stop", false);
            startDaemonIntent(MuseGrokDaemonService.ACTION_NOTIFY_RUN_STATE, b);
        }

        @JavascriptInterface
        public void notifyEmergencyStop() {
            startDaemonIntent(MuseGrokDaemonService.ACTION_EMERGENCY_STOP, null);
        }

        @JavascriptInterface
        public void acquireTaskWake(int seconds) {
            Bundle b = new Bundle();
            b.putInt("seconds", Math.max(15, Math.min(seconds, 95)));
            startDaemonIntent(MuseGrokDaemonService.ACTION_HOLD_SHORT_WAKE, b);
        }

        @JavascriptInterface
        public void releaseTaskWake() {
            // Reconciles against actual /healthz active_runs in MuseGrokDaemonService
            Bundle b = new Bundle();
            b.putInt("active_runs", 0);
            b.putBoolean("emergency_stop", false);
            startDaemonIntent(MuseGrokDaemonService.ACTION_NOTIFY_RUN_STATE, b);
        }

        // --- UX-02 Share Staging Commit / Discard ---

        @JavascriptInterface
        public String consumePendingShare() {
            String s = pendingShareJson;
            pendingShareJson = null;
            return s != null ? s : "";
        }

        @JavascriptInterface
        public String consumePendingDeepLink() {
            String dl = pendingDeepLinkJson;
            pendingDeepLinkJson = null;
            return dl != null ? dl : "";
        }

        @JavascriptInterface
        public String commitSharedFiles(String shareId) {
            JSONObject out = new JSONObject();
            try {
                List<StagedShareFile> list = shareId != null ? stagedShares.remove(shareId) : null;
                JSONArray uploaded = new JSONArray();
                if (list != null) {
                    for (StagedShareFile ssf : list) {
                        try {
                            JSONObject item = uploadSingleStagedFileToDaemon(ssf);
                            uploaded.put(item);
                        } finally {
                            if (ssf.encryptedFile != null) {
                                //noinspection ResultOfMethodCallIgnored
                                ssf.encryptedFile.delete();
                            }
                        }
                    }
                }
                out.put("ok", true);
                out.put("shareId", shareId != null ? shareId : "");
                out.put("attachments", uploaded);
                return out.toString();
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("error", e.getMessage());
                } catch (Exception ignored) {
                }
                return out.toString();
            }
        }

        @JavascriptInterface
        public String discardSharedFiles(String shareId) {
            int count = discardShareByIdInternal(shareId);
            try {
                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("deletedFiles", count);
                return out.toString();
            } catch (Exception e) {
                return "{\"ok\":true}";
            }
        }

        // --- UX-05 Biometric / Device Credential High-Risk Confirmation ---

        @JavascriptInterface
        public boolean isDeviceSecure() {
            KeyguardManager km = getSystemService(KeyguardManager.class);
            return km != null && km.isDeviceSecure();
        }

        @JavascriptInterface
        public void requestDeviceCredential(String title, String subtitle, String callbackId) {
            mainHandler.post(() -> requestDeviceCredentialInternal(title, subtitle, callbackId));
        }

        @JavascriptInterface
        public void confirmBiometric(String title, String subtitle, String callbackId) {
            mainHandler.post(() -> requestDeviceCredentialInternal(title, subtitle, callbackId));
        }

        // --- UX-03 Local Categorized Notification Helper ---

        @JavascriptInterface
        public void postLocalNotification(String category, String title, String body, String runId, String approvalId) {
            ioExec.execute(() -> {
                NotificationManager nm = getSystemService(NotificationManager.class);
                MuseGrokDaemonService.ensureChannels(MainActivity.this);
                MuseGrokDaemonService.postSingleNotification(
                        MainActivity.this, nm, category, title, body, runId, approvalId, "", ""
                );
            });
        }

        // --- ACT-03 Native Local Calendar Bridge ---

        @JavascriptInterface
        public boolean hasCalendarPermissions() {
            return checkSelfPermission(Manifest.permission.READ_CALENDAR) == PackageManager.PERMISSION_GRANTED
                    && checkSelfPermission(Manifest.permission.WRITE_CALENDAR) == PackageManager.PERMISSION_GRANTED;
        }

        @JavascriptInterface
        public void requestCalendarPermissions(String callbackId) {
            mainHandler.post(() -> {
                if (hasCalendarPermissions()) {
                    try {
                        JSONObject res = new JSONObject();
                        res.put("callbackId", callbackId != null ? callbackId : "");
                        res.put("readGranted", true);
                        res.put("writeGranted", true);
                        res.put("granted", true);
                        dispatchJsCallback(callbackId, "onNativeCalendarPermissionResult", res);
                    } catch (Exception ignored) {
                    }
                    return;
                }
                pendingCalendarCallbackId = callbackId;
                requestPermissions(new String[]{
                        Manifest.permission.READ_CALENDAR,
                        Manifest.permission.WRITE_CALENDAR
                }, REQ_CALENDAR_PERM);
            });
        }

        @JavascriptInterface
        public String queryCalendarWindow(String startIso, String endIso) {
            JSONObject out = new JSONObject();
            try {
                long now = System.currentTimeMillis();
                long startMs = parseFlexibleTimeMs(startIso, now);
                long endMs = parseFlexibleTimeMs(endIso, startMs + 7L * 24L * 3600_000L);
                if (endMs <= startMs) {
                    endMs = startMs + 3600_000L;
                }
                if (checkSelfPermission(Manifest.permission.READ_CALENDAR) != PackageManager.PERMISSION_GRANTED) {
                    out.put("ok", false);
                    out.put("permissionRequired", true);
                    out.put("scope", "READ_CALENDAR");
                    out.put("events", new JSONArray());
                    out.put("conflicts", new JSONArray());
                    out.put("hasConflict", false);
                    out.put("message", "尚未授予本机日历读取权限");
                    return out.toString();
                }

                JSONArray events = queryCalendarEventsArray(startMs, endMs);
                JSONArray conflicts = new JSONArray();
                int busyCount = 0;
                for (int i = 0; i < events.length(); i++) {
                    JSONObject ev = events.getJSONObject(i);
                    if (ev.optBoolean("busy", true)) {
                        busyCount++;
                        conflicts.put(ev);
                    }
                }
                out.put("ok", true);
                out.put("startMs", startMs);
                out.put("endMs", endMs);
                out.put("timezone", TimeZone.getDefault().getID());
                out.put("events", events);
                out.put("busyCount", busyCount);
                out.put("hasConflict", busyCount > 0);
                out.put("conflicts", conflicts);
                return out.toString();
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("error", e.getMessage());
                } catch (Exception ignored) {
                }
                return out.toString();
            }
        }

        @JavascriptInterface
        public String insertCalendarEvent(String payloadJson) {
            JSONObject out = new JSONObject();
            try {
                String title = "小灵助理日程";
                String description = "";
                String location = "";
                String timezone = TimeZone.getDefault().getID();
                long defaultStart = System.currentTimeMillis() + 3600_000L;
                long beginMs = defaultStart;
                long endMs = defaultStart + 3600_000L;

                if (payloadJson != null && payloadJson.trim().startsWith("{")) {
                    JSONObject req = new JSONObject(payloadJson);
                    title = firstNonEmpty(req.optString("title", ""), title);
                    description = req.optString("description", req.optString("notes", ""));
                    location = req.optString("location", "");
                    timezone = firstNonEmpty(req.optString("timezone", ""), timezone);
                    String startRaw = firstNonEmpty(req.optString("startIso", ""), req.optString("start_at", req.optString("start", "")));
                    String endRaw = firstNonEmpty(req.optString("endIso", ""), req.optString("end_at", req.optString("end", "")));
                    beginMs = parseFlexibleTimeMs(startRaw, defaultStart);
                    int durMin = req.optInt("durationMin", req.optInt("duration_min", 60));
                    endMs = !endRaw.isEmpty()
                            ? parseFlexibleTimeMs(endRaw, beginMs + Math.max(15, durMin) * 60_000L)
                            : (beginMs + Math.max(15, durMin) * 60_000L);
                } else if (payloadJson != null && !payloadJson.trim().isEmpty()) {
                    title = payloadJson.trim();
                }
                if (endMs <= beginMs) {
                    endMs = beginMs + 1800_000L;
                }

                JSONArray conflicts = queryCalendarEventsArray(beginMs, endMs);

                if (checkSelfPermission(Manifest.permission.WRITE_CALENDAR) == PackageManager.PERMISSION_GRANTED) {
                    long calId = resolveOrCreateWritableCalendarId();
                    if (calId > 0) {
                        ContentValues cv = new ContentValues();
                        cv.put(CalendarContract.Events.CALENDAR_ID, calId);
                        cv.put(CalendarContract.Events.TITLE, title);
                        cv.put(CalendarContract.Events.DESCRIPTION, description);
                        if (!location.isEmpty()) {
                            cv.put(CalendarContract.Events.EVENT_LOCATION, location);
                        }
                        cv.put(CalendarContract.Events.DTSTART, beginMs);
                        cv.put(CalendarContract.Events.DTEND, endMs);
                        cv.put(CalendarContract.Events.EVENT_TIMEZONE, timezone);
                        cv.put(CalendarContract.Events.AVAILABILITY, CalendarContract.Events.AVAILABILITY_BUSY);

                        Uri uri = getContentResolver().insert(CalendarContract.Events.CONTENT_URI, cv);
                        if (uri != null) {
                            long eventId = ContentUris.parseId(uri);
                            boolean verified = false;
                            if (checkSelfPermission(Manifest.permission.READ_CALENDAR) == PackageManager.PERMISSION_GRANTED) {
                                Uri singleUri = ContentUris.withAppendedId(CalendarContract.Events.CONTENT_URI, eventId);
                                try (Cursor vc = getContentResolver().query(singleUri, new String[]{CalendarContract.Events._ID}, null, null, null)) {
                                    verified = (vc != null && vc.moveToFirst());
                                }
                            } else {
                                verified = eventId > 0;
                            }
                            out.put("ok", true);
                            out.put("mode", "provider");
                            out.put("event_id", String.valueOf(eventId));
                            out.put("eventId", String.valueOf(eventId));
                            out.put("verified", verified);
                            out.put("beginMs", beginMs);
                            out.put("endMs", endMs);
                            out.put("conflicts", conflicts);
                            return out.toString();
                        }
                    }
                }

                // Fallback: prefilled CalendarContract Intent when WRITE_CALENDAR is not granted
                launchCalendarInsertIntent(title, description, location, beginMs, endMs);
                out.put("ok", true);
                out.put("mode", "intent_fallback");
                out.put("event_id", "");
                out.put("verified", false);
                out.put("permissionRequired", true);
                out.put("conflicts", conflicts);
                out.put("message", "已打开系统日历预填页（开启日历权限后可自动写入并核验 event_id）");
                return out.toString();
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("error", e.getMessage());
                } catch (Exception ignored) {
                }
                return out.toString();
            }
        }

        // --- S07 Artifact FileProvider System Share Bridge ---

        @JavascriptInterface
        public void shareArtifactJson(String payloadJson) {
            shareArtifactFile(payloadJson, "");
        }

        @JavascriptInterface
        public void shareArtifactFile(String pathOrPayloadJson, String filenameHint) {
            ioExec.execute(() -> {
                try {
                    String filename = (filenameHint != null && !filenameHint.trim().isEmpty())
                            ? filenameHint.trim()
                            : "deliverable.md";
                    String relPath = "";
                    String downloadUrl = "";
                    String mimeType = "";
                    String chooserTitle = "分享小灵助理交付物";

                    if (pathOrPayloadJson != null && pathOrPayloadJson.trim().startsWith("{")) {
                        JSONObject j = new JSONObject(pathOrPayloadJson);
                        filename = firstNonEmpty(j.optString("filename", ""), j.optString("name", filename));
                        relPath = firstNonEmpty(j.optString("relPath", ""), j.optString("path", ""));
                        downloadUrl = firstNonEmpty(j.optString("downloadUrl", ""), j.optString("url", ""));
                        String artifactId = firstNonEmpty(j.optString("artifactId", ""), j.optString("artifact_id", j.optString("id", "")));
                        if (downloadUrl.isEmpty() && !artifactId.isEmpty()) {
                            downloadUrl = "/api/v1/artifacts/" + Uri.encode(artifactId) + "/download";
                        }
                        mimeType = j.optString("mimeType", j.optString("mime_type", ""));
                        chooserTitle = firstNonEmpty(j.optString("title", ""), chooserTitle);
                    } else if (pathOrPayloadJson != null) {
                        String raw = pathOrPayloadJson.trim();
                        if (raw.startsWith("/api/") || raw.startsWith("http://") || raw.startsWith("https://")) {
                            downloadUrl = raw;
                        } else if (raw.startsWith("art_") || (!raw.contains("/") && !raw.contains("."))) {
                            downloadUrl = "/api/v1/artifacts/" + Uri.encode(raw) + "/download";
                        } else {
                            relPath = raw;
                        }
                    }

                    File exportDir = new File(getCacheDir(), "artifact_exports");
                    if (!exportDir.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        exportDir.mkdirs();
                    }

                    File srcLocal = isRemoteMode() ? null : resolveAllowedLocalArtifact(relPath);
                    if (srcLocal != null && filename.equals("deliverable.md")) {
                        filename = srcLocal.getName();
                    }
                    String safeName = sanitizeFileName(filename);
                    File dstExport = new File(exportDir, safeName);

                    if (srcLocal != null && srcLocal.exists()) {
                        try (FileInputStream fis = new FileInputStream(srcLocal);
                             FileOutputStream fos = new FileOutputStream(dstExport)) {
                            byte[] buf = new byte[16384];
                            int n;
                            while ((n = fis.read(buf)) != -1) fos.write(buf, 0, n);
                        }
                    } else if (!downloadUrl.isEmpty()) {
                        String activeBase = getActiveBaseUrl();
                        String fullUrl = (downloadUrl.startsWith("http://") || downloadUrl.startsWith("https://"))
                                ? downloadUrl
                                : (activeBase + (downloadUrl.startsWith("/") ? "" : "/") + downloadUrl);
                        URL u = new URL(fullUrl);
                        if (!isAllowedActiveOriginUrl(u)) {
                            throw new SecurityException("仅允许分享当前配置的小灵服务生成的交付物");
                        }
                        HttpURLConnection conn = openActiveHttpConnection(u, 4000, 25_000);
                        if (conn.getResponseCode() != 200) {
                            conn.disconnect();
                            throw new IllegalStateException("下载交付物失败 HTTP " + conn.getResponseCode());
                        }
                        try (InputStream is = conn.getInputStream();
                             FileOutputStream fos = new FileOutputStream(dstExport)) {
                            byte[] buf = new byte[16384];
                            int n;
                            while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                        }
                        conn.disconnect();
                    } else {
                        throw new IllegalArgumentException("未找到可分享的交付文件路径");
                    }

                    final String finalMime = (mimeType != null && !mimeType.isEmpty())
                            ? mimeType
                            : ArtifactFileProvider.guessMimeType(safeName);
                    final Uri contentUri = ArtifactFileProvider.buildUriForExportFile(dstExport);
                    final String finalTitle = chooserTitle;

                    mainHandler.post(() -> {
                        try {
                            Intent send = new Intent(Intent.ACTION_SEND);
                            send.setType(finalMime);
                            send.putExtra(Intent.EXTRA_STREAM, contentUri);
                            send.setClipData(ClipData.newRawUri(safeName, contentUri));
                            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                            startActivity(Intent.createChooser(send, finalTitle));
                        } catch (Exception e) {
                            Toast.makeText(MainActivity.this, "系统分享失败: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                        }
                    });
                } catch (Exception e) {
                    mainHandler.post(() -> Toast.makeText(MainActivity.this, "无法分享文件: " + e.getMessage(), Toast.LENGTH_SHORT).show());
                }
            });
        }

        @JavascriptInterface
        public void downloadFromDaemon(String urlOrPath, String filenameHint, boolean openAfterSave) {
            performDaemonFileDownload(urlOrPath, filenameHint, "", openAfterSave);
        }

        // --- Offline Paraformer Voice & Native TTS (UI-thread marshaled) ---

        @JavascriptInterface
        public void startVoiceInput() {
            mainHandler.post(() -> startSherpaRecordingInternal(false, true));
        }

        @JavascriptInterface
        public void startVoiceRecording(boolean autoSend, boolean autoVad) {
            mainHandler.post(() -> startSherpaRecordingInternal(autoSend, autoVad));
        }

        @JavascriptInterface
        public void stopVoiceRecording(boolean autoSend) {
            mainHandler.post(() -> voiceEngine.stopRecording(autoSend));
        }

        @JavascriptInterface
        public void cancelVoiceRecording() {
            mainHandler.post(() -> voiceEngine.cancelRecording());
        }

        @JavascriptInterface
        public String getVoiceStatus() {
            return voiceEngine.getStatusJson();
        }

        @JavascriptInterface
        public String testVoiceAsset(String assetPath) {
            return voiceEngine.testRecognizeAssetWav(
                    (assetPath == null || assetPath.isEmpty()) ? "asr/test_zh_en.wav" : assetPath);
        }

        @JavascriptInterface
        public boolean hasNativeTts() {
            return tts != null && ttsReady;
        }

        @JavascriptInterface
        public void speak(final String text, final float pitch, final float rate) {
            mainHandler.post(() -> {
                TextToSpeech engine = tts;
                if (engine != null && ttsReady && text != null && !text.isEmpty()) {
                    engine.setPitch(pitch > 0 ? pitch : 1.0f);
                    engine.setSpeechRate(rate > 0 ? rate : 1.05f);
                    engine.speak(text, TextToSpeech.QUEUE_FLUSH, null, "xiaoling_utt");
                }
            });
        }

        @JavascriptInterface
        public void speakText(final String text) {
            speak(text, 1.0f, 1.05f);
        }

        @JavascriptInterface
        public void stopSpeak() {
            mainHandler.post(() -> {
                TextToSpeech engine = tts;
                if (engine != null && ttsReady) {
                    engine.stop();
                }
            });
        }

        // --- System Alarm, Timer, Legacy Calendar Intent, AMap & Amoo Bridge ---

        @JavascriptInterface
        public void setAlarm(int hour, int minute, String label) {
            mainHandler.post(() -> {
                try {
                    Intent i = new Intent(AlarmClock.ACTION_SET_ALARM);
                    i.putExtra(AlarmClock.EXTRA_HOUR, hour);
                    i.putExtra(AlarmClock.EXTRA_MINUTES, minute);
                    i.putExtra(AlarmClock.EXTRA_MESSAGE, label != null ? label : "小灵助理提醒");
                    i.putExtra(AlarmClock.EXTRA_SKIP_UI, false);
                    startActivity(i);
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "无法拉起系统时钟: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void setTimer(int seconds, String label) {
            mainHandler.post(() -> {
                try {
                    Intent i = new Intent(AlarmClock.ACTION_SET_TIMER);
                    i.putExtra(AlarmClock.EXTRA_LENGTH, Math.max(10, seconds));
                    i.putExtra(AlarmClock.EXTRA_MESSAGE, label != null ? label : "小灵助理倒计时");
                    i.putExtra(AlarmClock.EXTRA_SKIP_UI, false);
                    startActivity(i);
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "无法拉起系统倒计时: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void addCalendarEvent(String title, String description, String location, String startIso, int durationMin) {
            long beginMs = parseFlexibleTimeMs(startIso, System.currentTimeMillis() + 3600_000L);
            long endMs = beginMs + Math.max(30, durationMin > 0 ? durationMin : 60) * 60_000L;
            launchCalendarInsertIntent(title, description, location, beginMs, endMs);
        }

        @JavascriptInterface
        public void triggerBackgroundCheckNow() {
            mainHandler.post(() -> startDaemonIntent(MuseGrokDaemonService.ACTION_RUN_DUE_TRACKERS, null));
        }

        @JavascriptInterface
        public void openMap(String destination) {
            mainHandler.post(() -> {
                try {
                    Uri amapUri = Uri.parse("androidamap://poi?sourceApplication=XiaolingAssistant&keywords=" + Uri.encode(destination));
                    Intent amap = new Intent(Intent.ACTION_VIEW, amapUri);
                    amap.setPackage("com.autonavi.minimap");
                    startActivity(amap);
                } catch (Exception ignored) {
                    try {
                        Uri geo = Uri.parse("geo:0,0?q=" + Uri.encode(destination));
                        startActivity(new Intent(Intent.ACTION_VIEW, geo));
                    } catch (Exception e2) {
                        Uri web = Uri.parse("https://uri.amap.com/search?keyword=" + Uri.encode(destination));
                        startActivity(new Intent(Intent.ACTION_VIEW, web));
                    }
                }
            });
        }

        @JavascriptInterface
        public void delegateToAmoo(String prompt) {
            mainHandler.post(() -> {
                ClipboardManager cm = getSystemService(ClipboardManager.class);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("XiaolingTask", prompt));
                }
                String[] actions = new String[]{
                        "com.stepos.ailauncher.action.OPEN_CHAT_SHEET",
                        "com.stepos.ailauncher.action.STEP_ASSISTANT"
                };
                for (String act : actions) {
                    try {
                        Intent intent = new Intent(act);
                        intent.setPackage("com.stepos.ailauncher");
                        intent.putExtra(Intent.EXTRA_TEXT, prompt);
                        intent.putExtra("query", prompt);
                        intent.putExtra("prompt", prompt);
                        startActivity(intent);
                        return;
                    } catch (Exception ignored) {
                    }
                }
                try {
                    Intent share = new Intent(Intent.ACTION_SEND);
                    share.setClassName("com.stepos.ailauncher", "com.stepos.ailauncher.chat.activity.ShareActivity");
                    share.setType("text/plain");
                    share.putExtra(Intent.EXTRA_TEXT, prompt);
                    startActivity(share);
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this, "已复制指令到剪贴板", Toast.LENGTH_LONG).show();
                }
            });
        }

        @JavascriptInterface
        public void shareReport(String title, String content) {
            mainHandler.post(() -> {
                Intent send = new Intent(Intent.ACTION_SEND);
                send.setType("text/plain");
                send.putExtra(Intent.EXTRA_SUBJECT, title);
                send.putExtra(Intent.EXTRA_TEXT, content);
                startActivity(Intent.createChooser(send, "分享内容至…"));
            });
        }

        @JavascriptInterface
        public void setBackIntercept(boolean enabled) {
            // Keep predictive back registered so __xiaolingHandleBack / handleAppBack always gets first chance
            mainHandler.post(() -> registerPredictiveBackDispatcher(true));
        }

        @JavascriptInterface
        public void openAssistantSettings() {
            mainHandler.post(() -> {
                try {
                    startActivity(new Intent(Settings.ACTION_VOICE_INPUT_SETTINGS));
                } catch (Exception e) {
                    try {
                        startActivity(new Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS));
                    } catch (Exception ignored) {
                    }
                }
            });
        }
    }

    private File resolveAllowedLocalArtifact(String relPath) {
        if (relPath == null || relPath.trim().isEmpty()) return null;
        String clean = relPath.trim();
        if (clean.contains("..")) return null;
        File museRoot = new File(getFilesDir(), "musegrok");
        File[] allowedBases = new File[]{
                new File(museRoot, "workspace"),
                new File(museRoot, "artifacts"),
                new File(new File(museRoot, "data"), "artifacts")
        };
        for (File base : allowedBases) {
            try {
                if (!base.exists()) continue;
                String baseCanon = base.getCanonicalPath();
                File candidate = new File(base, clean).getCanonicalFile();
                if (candidate.getCanonicalPath().startsWith(baseCanon + File.separator)
                        && candidate.exists() && candidate.isFile()) {
                    return candidate;
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private static String firstNonEmpty(String a, String b) {
        if (a != null && !a.trim().isEmpty()) return a.trim();
        if (b != null && !b.trim().isEmpty()) return b.trim();
        return "";
    }

    private static String sanitizeFileName(String raw) {
        if (raw == null || raw.trim().isEmpty()) return "shared_file.bin";
        String s = raw.trim().replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_");
        while (s.contains("..")) {
            s = s.replace("..", "_");
        }
        if (s.length() > 120) {
            int dot = s.lastIndexOf('.');
            if (dot > 0 && s.length() - dot <= 10) {
                String ext = s.substring(dot);
                s = s.substring(0, 120 - ext.length()) + ext;
            } else {
                s = s.substring(0, 120);
            }
        }
        return s.isEmpty() ? "shared_file.bin" : s;
    }

    private static String formatHumanBytes(long bytes) {
        if (bytes <= 0) return "0 B";
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0));
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static boolean isLikelyPlainText(byte[] buf, int len) {
        int nulCount = 0;
        for (int i = 0; i < len; i++) {
            int b = buf[i] & 0xff;
            if (b == 0) nulCount++;
        }
        return nulCount == 0;
    }

    private void performDaemonFileDownload(String urlOrPath, String filenameHint, String mimeHint, boolean openAfterSave) {
        ioExec.execute(() -> {
            try {
                if (urlOrPath == null || urlOrPath.trim().isEmpty()) {
                    throw new IllegalArgumentException("下载链接为空");
                }
                String rawUrl = urlOrPath.trim();
                String activeBase = getActiveBaseUrl();
                String fullUrl = (rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))
                        ? rawUrl
                        : (activeBase + (rawUrl.startsWith("/") ? "" : "/") + rawUrl);
                URL u = new URL(fullUrl);
                if (!isAllowedActiveOriginUrl(u)) {
                    throw new SecurityException("仅允许从当前配置的小灵服务安全下载文件");
                }

                HttpURLConnection conn = openActiveHttpConnection(u, 4000, 30_000);

                int code = conn.getResponseCode();
                if (code != 200) {
                    conn.disconnect();
                    throw new IllegalStateException("下载失败 (HTTP " + code + ")");
                }

                String cd = conn.getHeaderField("Content-Disposition");
                String respMime = conn.getContentType();
                String resolvedName = (filenameHint != null && !filenameHint.trim().isEmpty()) ? filenameHint.trim() : "";
                if (resolvedName.isEmpty() && cd != null) {
                    int idxUtf = cd.indexOf("filename*=UTF-8''");
                    if (idxUtf >= 0) {
                        String enc = cd.substring(idxUtf + "filename*=UTF-8''".length()).split(";")[0].trim();
                        resolvedName = Uri.decode(enc);
                    } else {
                        resolvedName = URLUtil.guessFileName(fullUrl, cd, respMime);
                    }
                }
                if (resolvedName.isEmpty()) {
                    resolvedName = "xiaoling_deliverable.bin";
                }
                String safeName = sanitizeFileName(resolvedName);
                String finalMime = (mimeHint != null && !mimeHint.isEmpty())
                        ? mimeHint
                        : ((respMime != null && !respMime.isEmpty())
                        ? respMime.split(";")[0].trim()
                        : ArtifactFileProvider.guessMimeType(safeName));

                File exportDir = new File(getCacheDir(), "artifact_exports");
                if (!exportDir.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    exportDir.mkdirs();
                }
                File cacheCopy = new File(exportDir, safeName);
                long totalBytes = 0;
                try (InputStream is = conn.getInputStream();
                     FileOutputStream fos = new FileOutputStream(cacheCopy)) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = is.read(buf)) != -1) {
                        fos.write(buf, 0, n);
                        totalBytes += n;
                    }
                }
                conn.disconnect();

                // Save into Android public Downloads/XiaoLing folder via MediaStore (API 29+, zero permission required)
                String savedDisplayPath = "Download/XiaoLing/" + safeName;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        ContentResolver cr = getContentResolver();
                        ContentValues cv = new ContentValues();
                        cv.put(MediaStore.MediaColumns.DISPLAY_NAME, safeName);
                        cv.put(MediaStore.MediaColumns.MIME_TYPE, finalMime);
                        cv.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/XiaoLing");
                        cv.put(MediaStore.MediaColumns.IS_PENDING, 1);
                        Uri dlUri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                        if (dlUri != null) {
                            try (FileInputStream fis = new FileInputStream(cacheCopy);
                                 OutputStream os = cr.openOutputStream(dlUri)) {
                                if (os != null) {
                                    byte[] buf = new byte[16384];
                                    int n;
                                    while ((n = fis.read(buf)) != -1) os.write(buf, 0, n);
                                }
                            }
                            ContentValues doneCv = new ContentValues();
                            doneCv.put(MediaStore.MediaColumns.IS_PENDING, 0);
                            cr.update(dlUri, doneCv, null, null);
                        }
                    } catch (Exception e) {
                        Log.w(TAG, "MediaStore.Downloads write fallback: " + e.getMessage());
                    }
                } else {
                    File appDl = new File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), safeName);
                    try (FileInputStream fis = new FileInputStream(cacheCopy);
                         FileOutputStream fos = new FileOutputStream(appDl)) {
                        byte[] buf = new byte[16384];
                        int n;
                        while ((n = fis.read(buf)) != -1) fos.write(buf, 0, n);
                        savedDisplayPath = appDl.getAbsolutePath();
                    } catch (Exception ignored) {
                    }
                }

                final Uri providerUri = ArtifactFileProvider.buildUriForExportFile(cacheCopy);
                final String humanSize = formatHumanBytes(totalBytes);
                final String finalPath = savedDisplayPath;

                JSONObject evt = new JSONObject();
                evt.put("ok", true);
                evt.put("filename", safeName);
                evt.put("sizeHuman", humanSize);
                evt.put("savedPath", finalPath);
                evt.put("opened", openAfterSave);
                final String jsCall = "window.onNativeDownloadComplete && window.onNativeDownloadComplete(" + evt.toString() + ");";

                mainHandler.post(() -> {
                    if (webView != null && pageLoaded) {
                        webView.evaluateJavascript(jsCall, null);
                    } else {
                        Toast.makeText(MainActivity.this, "📥 已保存至 " + finalPath + " (" + humanSize + ")", Toast.LENGTH_SHORT).show();
                    }
                    if (openAfterSave) {
                        try {
                            Intent viewIntent = new Intent(Intent.ACTION_VIEW);
                            viewIntent.setDataAndType(providerUri, finalMime);
                            viewIntent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                            startActivity(viewIntent);
                        } catch (Exception noViewer) {
                            Intent send = new Intent(Intent.ACTION_SEND);
                            send.setType(finalMime);
                            send.putExtra(Intent.EXTRA_STREAM, providerUri);
                            send.setClipData(ClipData.newRawUri(safeName, providerUri));
                            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                            startActivity(Intent.createChooser(send, "打开或分享: " + safeName));
                        }
                    }
                });
            } catch (Exception e) {
                mainHandler.post(() -> {
                    Toast.makeText(MainActivity.this, "下载失败: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                    try {
                        JSONObject errObj = new JSONObject();
                        errObj.put("ok", false);
                        errObj.put("error", String.valueOf(e.getMessage()));
                        if (webView != null) {
                            webView.evaluateJavascript("window.onNativeDownloadComplete && window.onNativeDownloadComplete(" + errObj.toString() + ");", null);
                        }
                    } catch (Exception ignored) {
                    }
                });
            }
        });
    }

    @Override
    protected void onDestroy() {
        // NOTE: Never release active-run WakeLock here! MuseGrokDaemonService owns run-scoped WakeLocks
        // so closing MainActivity never causes StepOS powerelf to freeze background Runs (RUN-03 / AT-01).
        mainHandler.post(() -> registerPredictiveBackDispatcher(false));
        if (voiceEngine != null) {
            voiceEngine.shutdown();
        }
        TextToSpeech engine = tts;
        tts = null;
        ttsReady = false;
        if (engine != null) {
            try {
                engine.stop();
                engine.shutdown();
            } catch (Throwable ignored) {
            }
        }
        ioExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        dispatchWebBackOrMinimize();
    }
}
