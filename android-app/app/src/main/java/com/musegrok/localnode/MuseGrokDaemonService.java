package com.musegrok.localnode;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.os.SystemClock;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * V7.0.0 Run-Scoped Daemon Supervisor, Anti-Freeze WakeLock Lease Manager & Doze Scheduler.
 * - Binds embedded Go engine strictly to 127.0.0.1:18765
 * - Checks /healthz version & build_id on startup and cleanly terminates stale orphan libmusegrokd.so
 * - Calls startForegroundCompat() on every onStartCommand path for Android 16 (targetSdk 36)
 * - Dynamically holds bounded PARTIAL_WAKE_LOCK (max 32 min per run) ONLY while active_runs > 0,
 *   preventing StepOS powerelf background freeze when MainActivity closes while consuming zero
 *   WakeLock during idle standby, and releasing IMMEDIATELY when active_runs == 0 or Emergency Stop fires
 * - Syncs live IPv4 + IPv6 DNS servers dynamically via ConnectivityManager.NetworkCallback
 * - Routes notifications to categorized VISIBILITY_PRIVATE channels with deep-link PendingIntents
 */
public class MuseGrokDaemonService extends Service {
    public static final String TAG = "XiaolingDaemonV7";
    public static final String EXPECTED_VERSION = "7.0.0";
    public static final String DAEMON_LISTEN_ADDR = "127.0.0.1:18765";
    public static final String DAEMON_BASE_URL = "http://" + DAEMON_LISTEN_ADDR;

    public static final String CONN_PREFS_NAME = "xiaoling_conn_prefs";
    public static final String PREF_CONN_MODE = "conn_mode";
    public static final String PREF_REMOTE_URL = "remote_url";
    public static final String PREF_CLOUD_AUTH_TOKEN = "cloud_auth_token";

    public static final String ACTION_RUN_DUE_TRACKERS = "com.musegrok.localnode.ACTION_RUN_DUE_TRACKERS";
    public static final String ACTION_SYNC_NETWORK = "com.musegrok.localnode.ACTION_SYNC_NETWORK";
    public static final String ACTION_HOLD_SHORT_WAKE = "com.musegrok.localnode.ACTION_HOLD_SHORT_WAKE";
    public static final String ACTION_NOTIFY_RUN_STATE = "com.musegrok.localnode.ACTION_NOTIFY_RUN_STATE";
    public static final String ACTION_EMERGENCY_STOP = "com.musegrok.localnode.ACTION_EMERGENCY_STOP";
    public static final String ACTION_DEEP_LINK = "com.musegrok.localnode.ACTION_DEEP_LINK";

    public static final String EXTRA_RUN_ID = "extra_run_id";
    public static final String EXTRA_APPROVAL_ID = "extra_approval_id";
    public static final String EXTRA_TAKEOVER_ID = "extra_takeover_id";
    public static final String EXTRA_GOAL_ID = "extra_goal_id";
    public static final String EXTRA_CATEGORY = "extra_category";

    public static final String CH_DAEMON = "xiaoling_daemon_v7";
    public static final String CH_APPROVALS = "xiaoling_approvals";
    public static final String CH_RUNS = "xiaoling_runs";
    public static final String CH_GOALS = "xiaoling_goals";

    public static final int TRACKER_JOB_ID = 18766;
    public static final int ACTIVE_RUN_JOB_ID = 18768;
    private static final int ALARM_REQ_CODE = 18767;
    private static final int FOREGROUND_NOTIF_ID = 18765;
    private static final long MAX_LOG_BYTES = 2L * 1024L * 1024L;
    private static final long MAX_RUN_LEASE_MS = 32L * 60L * 1000L; // Bounded 32-min max lease per run

    private static final Object wakeLockMutex = new Object();
    private static PowerManager.WakeLock shortHoldWake = null;
    private static PowerManager.WakeLock activeRunWakeLock = null;
    private static long runStartGraceUntilElapsedMs = 0L;
    private static int lastKnownActiveRuns = 0;

    private static final Pattern AUTH_TOKEN_PATTERN = Pattern.compile("\"auth_token\"\\s*:\\s*\"([^\"]+)\"");
    private static final AtomicInteger alertIdSeq = new AtomicInteger(3100);

    private volatile boolean running = false;
    private volatile String spawnedBuildId = "";
    private volatile String lastSyncedDns = "";
    private Process childProcess;
    private Thread supervisorThread;
    private final ExecutorService workerExec = Executors.newSingleThreadExecutor();
    private ConnectivityManager.NetworkCallback netCallback;

    public static boolean isRemoteCloudMode(Context ctx) {
        if (ctx == null) return false;
        try {
            SharedPreferences sp = ctx.getSharedPreferences(CONN_PREFS_NAME, Context.MODE_PRIVATE);
            String mode = sp.getString(PREF_CONN_MODE, "local");
            String remoteUrl = sp.getString(PREF_REMOTE_URL, "");
            return "remote".equalsIgnoreCase(mode) && remoteUrl != null && !remoteUrl.trim().isEmpty();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static void cancelAllLocalSchedules(Context ctx) {
        reconcileActiveRunWakeLock(ctx, 0, true, true);
        if (ctx == null) return;
        try {
            JobScheduler js = ctx.getSystemService(JobScheduler.class);
            if (js != null) {
                js.cancel(TRACKER_JOB_ID);
                js.cancel(ACTIVE_RUN_JOB_ID);
            }
        } catch (Throwable ignored) {
        }
        try {
            AlarmManager am = ctx.getSystemService(AlarmManager.class);
            if (am != null) {
                Intent i = new Intent(ctx, TrackerAlarmReceiver.class);
                i.setAction(ACTION_RUN_DUE_TRACKERS);
                PendingIntent pi = PendingIntent.getBroadcast(
                        ctx, ALARM_REQ_CODE, i,
                        PendingIntent.FLAG_NO_CREATE | PendingIntent.FLAG_IMMUTABLE
                );
                if (pi != null) {
                    am.cancel(pi);
                    pi.cancel();
                }
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        ensureChannels(this);
        startForegroundCompat(lastKnownActiveRuns);
        if (isRemoteCloudMode(this)) {
            running = false;
            cancelAllLocalSchedules(this);
            stopForeground(true);
            stopSelf();
            return;
        }
        running = true;

        importExternalBootstrapIfPresent(this);
        schedulePeriodicJob(this);
        scheduleNextIdleAlarm(this, 15);
        registerNetworkWatcher();

        supervisorThread = new Thread(this::processSupervisorLoop, "xiaoling-proc-sup");
        supervisorThread.start();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // Strictly invoke startForegroundCompat() on EVERY onStartCommand path for Android 16 (targetSdk 36)
        ensureChannels(this);
        startForegroundCompat(lastKnownActiveRuns);
        if (isRemoteCloudMode(this)) {
            running = false;
            cancelAllLocalSchedules(this);
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        schedulePeriodicJob(this);

        final String act = intent != null ? intent.getAction() : null;
        if (ACTION_EMERGENCY_STOP.equals(act)) {
            reconcileActiveRunWakeLock(this, 0, true, true);
            startForegroundCompat(0);
            return START_STICKY;
        }

        if (ACTION_NOTIFY_RUN_STATE.equals(act) && intent != null) {
            boolean emergency = intent.getBooleanExtra("emergency_stop", false);
            int hintedActive = intent.getIntExtra("active_runs", 0);
            reconcileActiveRunWakeLock(this, hintedActive, emergency, true);
            startForegroundCompat(lastKnownActiveRuns);
            if (!emergency) {
                workerExec.execute(() -> {
                    HealthState hs = checkEngineHealth(this);
                    if (hs.healthy) {
                        reconcileActiveRunWakeLock(this, hs.activeRuns, hs.emergencyStopped, false);
                    }
                    popAndPostAlerts(this);
                });
            }
            return START_STICKY;
        }

        if (ACTION_HOLD_SHORT_WAKE.equals(act) && intent != null) {
            int sec = intent.getIntExtra("seconds", 60);
            long ms = Math.max(15_000L, Math.min(sec * 1000L, 95_000L));
            synchronized (wakeLockMutex) {
                releaseWakeLockQuietly(shortHoldWake);
                shortHoldWake = acquireShortWakeLock(this, ms, "Xiaoling::ShortTaskGuard");
            }
            reconcileActiveRunWakeLock(this, Math.max(1, lastKnownActiveRuns), false, true);
        }

        workerExec.execute(() -> {
            importExternalBootstrapIfPresent(this);
            if (ACTION_RUN_DUE_TRACKERS.equals(act)) {
                int nextMin = runDueTrackersSync(this, "alarm_or_resume");
                scheduleNextIdleAlarm(this, nextMin);
            } else if (ACTION_SYNC_NETWORK.equals(act) || ACTION_HOLD_SHORT_WAKE.equals(act)) {
                syncDnsAndDueToEngine(this, resolveActiveLinkDns(this), true);
            } else {
                HealthState hs = checkEngineHealth(this);
                if (hs.healthy) {
                    reconcileActiveRunWakeLock(this, hs.activeRuns, hs.emergencyStopped, false);
                }
                scheduleNextIdleAlarm(this, 15);
            }
        });
        return START_STICKY;
    }

    public static boolean isInStartupGraceWindow() {
        synchronized (wakeLockMutex) {
            return SystemClock.elapsedRealtime() < runStartGraceUntilElapsedMs;
        }
    }

    public static void scheduleActiveRunExpeditedJob(Context ctx) {
        if (ctx == null) return;
        try {
            JobScheduler js = ctx.getSystemService(JobScheduler.class);
            if (js == null || js.getPendingJob(ACTIVE_RUN_JOB_ID) != null) return;
            ComponentName cn = new ComponentName(ctx, TrackerJobService.class);
            JobInfo.Builder b = new JobInfo.Builder(ACTIVE_RUN_JOB_ID, cn);
            if (Build.VERSION.SDK_INT >= 31) {
                b.setExpedited(true);
            } else {
                b.setOverrideDeadline(0L);
            }
            js.schedule(b.build());
        } catch (Throwable t) {
            // Fallback to immediate override-deadline job if expedited quota is temporarily throttled
            try {
                JobScheduler js = ctx.getSystemService(JobScheduler.class);
                if (js != null) {
                    ComponentName cn = new ComponentName(ctx, TrackerJobService.class);
                    js.schedule(new JobInfo.Builder(ACTIVE_RUN_JOB_ID, cn).setOverrideDeadline(0L).build());
                }
            } catch (Throwable ignored) {
            }
        }
    }

    public static void cancelActiveRunExpeditedJob(Context ctx) {
        TrackerJobService.finishActiveRunJobImmediately();
        if (ctx == null) return;
        try {
            JobScheduler js = ctx.getSystemService(JobScheduler.class);
            if (js != null) {
                js.cancel(ACTIVE_RUN_JOB_ID);
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Dynamically manages the bounded PARTIAL_WAKE_LOCK + Expedited JobService binding for active background Runs.
     * - Held ONLY when active_runs > 0 (bounded to MAX_RUN_LEASE_MS = 32 minutes per run).
     * - Released IMMEDIATELY when active_runs == 0 (after brief startup grace) or Emergency Stop fires.
     */
    public static void reconcileActiveRunWakeLock(Context ctx, int reportedActiveRuns, boolean emergencyStop, boolean fromHint) {
        boolean triggerAlertPop = false;
        boolean needScheduleJob = false;
        boolean needCancelJob = false;
        synchronized (wakeLockMutex) {
            if (emergencyStop) {
                runStartGraceUntilElapsedMs = 0L;
                lastKnownActiveRuns = 0;
                if (activeRunWakeLock != null && activeRunWakeLock.isHeld()) {
                    Log.w(TAG, "Emergency Stop: immediately releasing ActiveRunLease WakeLock");
                }
                releaseWakeLockQuietly(activeRunWakeLock);
                activeRunWakeLock = null;
                releaseWakeLockQuietly(shortHoldWake);
                shortHoldWake = null;
                needCancelJob = true;
            } else if (reportedActiveRuns > 0) {
                if (fromHint) {
                    runStartGraceUntilElapsedMs = SystemClock.elapsedRealtime() + 10_000L;
                }
                boolean needAcquireOrRefresh = (activeRunWakeLock == null || !activeRunWakeLock.isHeld())
                        || (reportedActiveRuns > lastKnownActiveRuns);
                if (needAcquireOrRefresh && ctx != null) {
                    releaseWakeLockQuietly(activeRunWakeLock);
                    activeRunWakeLock = acquireShortWakeLock(ctx.getApplicationContext(), MAX_RUN_LEASE_MS, "Xiaoling::ActiveRunLease");
                    Log.i(TAG, "Acquired bounded ActiveRunLease WakeLock (32m max) for active_runs=" + reportedActiveRuns);
                }
                needScheduleJob = true;
                lastKnownActiveRuns = reportedActiveRuns;
            } else {
                long now = SystemClock.elapsedRealtime();
                if (!fromHint && now < runStartGraceUntilElapsedMs) {
                    // Preserve brief grace window right after UI submits a new turn/run
                    return;
                }
                runStartGraceUntilElapsedMs = 0L;
                if (lastKnownActiveRuns > 0) {
                    triggerAlertPop = true;
                    needCancelJob = true;
                }
                lastKnownActiveRuns = 0;
                if (activeRunWakeLock != null && activeRunWakeLock.isHeld()) {
                    releaseWakeLockQuietly(activeRunWakeLock);
                    needCancelJob = true;
                    Log.i(TAG, "Released ActiveRunLease WakeLock immediately (active_runs=0)");
                }
                activeRunWakeLock = null;
            }
        }
        if (needScheduleJob && ctx != null) {
            scheduleActiveRunExpeditedJob(ctx.getApplicationContext());
        }
        if (needCancelJob) {
            cancelActiveRunExpeditedJob(ctx != null ? ctx.getApplicationContext() : null);
        }
        if (triggerAlertPop && ctx != null) {
            final Context appCtx = ctx.getApplicationContext();
            new Thread(() -> popAndPostAlerts(appCtx), "xiaoling-run-finish-pop").start();
        }
    }

    public static boolean isActiveRunWakeLockHeld() {
        synchronized (wakeLockMutex) {
            return activeRunWakeLock != null && activeRunWakeLock.isHeld();
        }
    }

    public static void ensureChannels(Context ctx) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        if (nm == null) return;

        NotificationChannel daemonCh = new NotificationChannel(
                CH_DAEMON,
                "小灵助理 后台守护引擎",
                NotificationManager.IMPORTANCE_LOW
        );
        daemonCh.setDescription("零闲置耗电锁维持小灵助理任务调度与离线语音就绪");
        daemonCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        nm.createNotificationChannel(daemonCh);

        NotificationChannel approvalsCh = new NotificationChannel(
                CH_APPROVALS,
                "高敏审批与人工接管请求",
                NotificationManager.IMPORTANCE_HIGH
        );
        approvalsCh.setDescription("L3 外部动作逐次加密审批单及验证码/登录人工接管提醒");
        approvalsCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        nm.createNotificationChannel(approvalsCh);

        NotificationChannel runsCh = new NotificationChannel(
                CH_RUNS,
                "后台委托任务进度与交付",
                NotificationManager.IMPORTANCE_DEFAULT
        );
        runsCh.setDescription("后台异步任务完成、部分交付、异常与回执核验通知");
        runsCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        nm.createNotificationChannel(runsCh);

        NotificationChannel goalsCh = new NotificationChannel(
                CH_GOALS,
                "长期目标、每日简报与自动化建议",
                NotificationManager.IMPORTANCE_LOW
        );
        goalsCh.setDescription("长期目标复盘、多日随行提醒与低干扰主动服务建议");
        goalsCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        nm.createNotificationChannel(goalsCh);
    }

    private void startForegroundCompat(int activeRuns) {
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        String subtitle = activeRuns > 0
                ? ("正在后台推进 " + activeRuns + " 项委托任务 · 关屏防冻结保护中")
                : "待机零唤醒锁 · StepX 端侧模型与离线语音就绪";
        Notification notif = new Notification.Builder(this, CH_DAEMON)
                .setContentTitle("小灵助理 V7 · 个人 AI 托付平台在线")
                .setContentText(subtitle)
                .setSmallIcon(R.drawable.ic_launcher_fg)
                .setContentIntent(pi)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true)
                .build();

        try {
            if (Build.VERSION.SDK_INT >= 34) {
                int fgsTypes = ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE;
                if (activeRuns > 0) {
                    fgsTypes |= ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC;
                }
                startForeground(FOREGROUND_NOTIF_ID, notif, fgsTypes);
            } else {
                startForeground(FOREGROUND_NOTIF_ID, notif);
            }
        } catch (Throwable t) {
            Log.w(TAG, "startForeground warning: " + t.getMessage());
        }
    }

    /**
     * Imports one-time bootstrap_llm.json and migrate_state.json from getExternalFilesDir("bootstrap")
     * into internal 0600 app storage and immediately deletes the staging files.
     */
    public static synchronized void importExternalBootstrapIfPresent(Context ctx) {
        try {
            File extDir = ctx.getExternalFilesDir("bootstrap");
            if (extDir == null || !extDir.exists()) return;

            File dataDir = new File(new File(ctx.getFilesDir(), "musegrok"), "data");
            if (!dataDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dataDir.mkdirs();
            }

            File extBoot = new File(extDir, "bootstrap_llm.json");
            if (extBoot.exists() && extBoot.length() > 2) {
                File dstBoot = new File(dataDir, "bootstrap_llm.json");
                copySecureFile(extBoot, dstBoot);
                //noinspection ResultOfMethodCallIgnored
                extBoot.delete();
                Log.i(TAG, "Imported bootstrap_llm.json into secure internal storage");
            }

            File extState = new File(extDir, "migrate_state.json");
            if (extState.exists() && extState.length() > 10) {
                File dstState = new File(dataDir, "musegrok_state.json");
                copySecureFile(extState, dstState);
                //noinspection ResultOfMethodCallIgnored
                extState.delete();
                Log.i(TAG, "Imported migrate_state.json into secure internal storage");
            }
        } catch (Throwable t) {
            Log.w(TAG, "Bootstrap import check error", t);
        }
    }

    public static String readLocalAuthToken(Context ctx) {
        if (ctx == null) return "";
        try {
            File stateFile = new File(new File(new File(ctx.getFilesDir(), "musegrok"), "data"), "musegrok_state.json");
            if (!stateFile.exists() || !stateFile.isFile()) return "";
            // Read up to first 64KB + last 32KB to locate "auth_token" quickly without loading huge histories
            long len = stateFile.length();
            int headLen = (int) Math.min(len, 65536L);
            byte[] buf = new byte[headLen];
            try (FileInputStream fis = new FileInputStream(stateFile)) {
                int n = fis.read(buf);
                if (n > 0) {
                    String s = new String(buf, 0, n, StandardCharsets.UTF_8);
                    Matcher m = AUTH_TOKEN_PATTERN.matcher(s);
                    if (m.find()) return m.group(1);
                }
            }
            if (len > 65536L) {
                try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(stateFile, "r")) {
                    int tailLen = (int) Math.min(len, 65536L);
                    raf.seek(len - tailLen);
                    byte[] tail = new byte[tailLen];
                    int n = raf.read(tail);
                    if (n > 0) {
                        String s = new String(tail, 0, n, StandardCharsets.UTF_8);
                        Matcher m = AUTH_TOKEN_PATTERN.matcher(s);
                        if (m.find()) return m.group(1);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static HttpURLConnection openLoopbackConnection(Context ctx, String path, int connectMs, int readMs) throws Exception {
        URL url = new URL(DAEMON_BASE_URL + path);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        conn.setConnectTimeout(connectMs);
        conn.setReadTimeout(readMs);
        String tok = readLocalAuthToken(ctx);
        if (tok != null && !tok.isEmpty()) {
            conn.setRequestProperty("Authorization", "Bearer " + tok);
        }
        return conn;
    }

    private static void copySecureFile(File src, File dst) throws Exception {
        File tmp = new File(dst.getParentFile(), dst.getName() + ".import.tmp");
        try (FileInputStream fis = new FileInputStream(src);
             FileOutputStream fos = new FileOutputStream(tmp)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) != -1) {
                fos.write(buf, 0, n);
            }
            fos.getFD().sync();
        }
        //noinspection ResultOfMethodCallIgnored
        tmp.setReadable(false, false);
        //noinspection ResultOfMethodCallIgnored
        tmp.setReadable(true, true);
        //noinspection ResultOfMethodCallIgnored
        tmp.setWritable(false, false);
        //noinspection ResultOfMethodCallIgnored
        tmp.setWritable(true, true);
        if (!tmp.renameTo(dst)) {
            //noinspection ResultOfMethodCallIgnored
            dst.delete();
            //noinspection ResultOfMethodCallIgnored
            tmp.renameTo(dst);
        }
    }

    private void registerNetworkWatcher() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm == null) return;
            NetworkRequest req = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build();
            netCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    workerExec.execute(() -> {
                        String dns = resolveActiveLinkDns(MuseGrokDaemonService.this);
                        lastSyncedDns = dns;
                        syncDnsAndDueToEngine(MuseGrokDaemonService.this, dns, true);
                    });
                }

                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                    final String dns = extractDnsFromLink(lp);
                    if (dns.isEmpty() || dns.equals(lastSyncedDns)) return;
                    lastSyncedDns = dns;
                    workerExec.execute(() -> syncDnsAndDueToEngine(
                            MuseGrokDaemonService.this,
                            dns,
                            false
                    ));
                }

                @Override
                public void onLost(Network network) {
                    workerExec.execute(() -> {
                        String fallbackDns = resolveActiveLinkDns(MuseGrokDaemonService.this);
                        if (!fallbackDns.equals(lastSyncedDns)) {
                            lastSyncedDns = fallbackDns;
                            syncDnsAndDueToEngine(MuseGrokDaemonService.this, fallbackDns, false);
                        }
                    });
                }
            };
            cm.registerNetworkCallback(req, netCallback);
        } catch (Throwable t) {
            Log.w(TAG, "registerNetworkWatcher failed", t);
        }
    }

    private void processSupervisorLoop() {
        long backoffMs = 800L;
        while (running) {
            try {
                HealthState hs = checkEngineHealth(this);
                boolean childAlive = (childProcess != null && childProcess.isAlive());
                boolean versionMatch = hs.healthy && (EXPECTED_VERSION.equals(hs.version) || hs.version.startsWith("7."));
                boolean buildMatch = spawnedBuildId.isEmpty() || hs.buildId.isEmpty() || spawnedBuildId.equals(hs.buildId);

                if (childAlive && hs.healthy && versionMatch && buildMatch) {
                    backoffMs = 800L;
                    int prevActive = lastKnownActiveRuns;
                    reconcileActiveRunWakeLock(this, hs.activeRuns, hs.emergencyStopped, false);
                    if (prevActive != lastKnownActiveRuns) {
                        startForegroundCompat(lastKnownActiveRuns);
                    }
                    if (hs.activeRuns > 0 || prevActive > 0) {
                        popAndPostAlerts(this);
                    }
                    if (hs.nextDueMinutes > 0) {
                        scheduleNextIdleAlarm(this, hs.nextDueMinutes);
                    }
                    long pollWaitMs = (lastKnownActiveRuns > 0 || isActiveRunWakeLockHeld()) ? 2500L : 12_000L;
                    boolean exited = childProcess.waitFor(pollWaitMs, TimeUnit.MILLISECONDS);
                    if (exited && running) {
                        Log.w(TAG, "Embedded engine process exited; respawning immediately...");
                        childProcess = null;
                        spawnedBuildId = "";
                    }
                    continue;
                }

                // Either childProcess is not tracked/dead OR a stale orphan binary from an earlier APK install is bound to :18765
                if (hs.healthy || (childProcess != null && childProcess.isAlive())) {
                    Log.i(TAG, "Retiring stale/orphan daemon (version=" + hs.version
                            + ", build_id=" + hs.buildId + ", pid=" + hs.pid + ") before spawning fresh V7 binary");
                    terminateStaleOrphanDaemon(hs.pid);
                }

                long spawnStart = SystemClock.elapsedRealtime();
                spawnEmbeddedLinuxBinary();
                if (childProcess != null) {
                    // Wait up to 2.5s for /healthz readiness and record build_id
                    for (int i = 0; i < 10 && running && childProcess.isAlive(); i++) {
                        Thread.sleep(250L);
                        HealthState bootHs = checkEngineHealth(this);
                        if (bootHs.healthy) {
                            spawnedBuildId = bootHs.buildId;
                            reconcileActiveRunWakeLock(this, bootHs.activeRuns, bootHs.emergencyStopped, false);
                            break;
                        }
                    }
                    String dns = resolveActiveLinkDns(this);
                    lastSyncedDns = dns;
                    syncDnsAndDueToEngine(this, dns, true);
                    if (SystemClock.elapsedRealtime() - spawnStart > 1500L) {
                        continue;
                    }
                }
                if (!running) break;
                Thread.sleep(backoffMs);
                backoffMs = Math.min(8_000L, backoffMs * 2);
            } catch (InterruptedException e) {
                break;
            } catch (Throwable t) {
                Log.e(TAG, "Supervisor error", t);
                try {
                    Thread.sleep(2500L);
                } catch (InterruptedException ie) {
                    break;
                }
            }
        }
    }

    public static class HealthState {
        public boolean healthy;
        public String version = "";
        public String buildId = "";
        public int pid = 0;
        public int activeRuns = 0;
        public boolean emergencyStopped = false;
        public int nextDueMinutes = 15;
    }

    public static HealthState checkEngineHealth(Context ctx) {
        HealthState st = new HealthState();
        HttpURLConnection conn = null;
        try {
            conn = openLoopbackConnection(ctx, "/healthz", 1200, 1200);
            if (conn.getResponseCode() == 200) {
                StringBuilder sb = new StringBuilder();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    String ln;
                    while ((ln = br.readLine()) != null) sb.append(ln);
                }
                JSONObject o = new JSONObject(sb.toString());
                st.healthy = o.optBoolean("ok", true);
                st.version = o.optString("version", "");
                st.buildId = o.optString("build_id", "");
                st.pid = o.optInt("pid", 0);
                st.activeRuns = o.optInt("active_runs", 0);
                st.emergencyStopped = o.optBoolean("emergency_stopped", false) || o.optBoolean("emergency_stop", false);
                st.nextDueMinutes = o.optInt("next_due_minutes", 15);
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
        return st;
    }

    private void terminateStaleOrphanDaemon(int orphanPid) {
        if (childProcess != null) {
            try {
                childProcess.destroy();
                if (!childProcess.waitFor(600, TimeUnit.MILLISECONDS)) {
                    childProcess.destroyForcibly();
                }
            } catch (Throwable ignored) {
            }
            childProcess = null;
        }

        HttpURLConnection conn = null;
        try {
            conn = openLoopbackConnection(this, "/api/internal/shutdown", 900, 900);
            conn.setRequestMethod("POST");
            conn.getResponseCode();
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }

        for (int i = 0; i < 6; i++) {
            try {
                Thread.sleep(220L);
            } catch (InterruptedException ignored) {
                return;
            }
            if (!checkEngineHealth(this).healthy) {
                return;
            }
        }

        // Fallback hard-kill within our own Android app UID if stale orphan refused graceful HTTP shutdown
        if (orphanPid > 0 && orphanPid != android.os.Process.myPid()) {
            try {
                android.os.Process.killProcess(orphanPid);
            } catch (Throwable ignored) {
            }
        }
        try {
            Process p = new ProcessBuilder("pkill", "-9", "-f", "libmusegrokd.so").start();
            p.waitFor(500, TimeUnit.MILLISECONDS);
        } catch (Throwable ignored) {
        }
        try {
            Thread.sleep(250L);
        } catch (InterruptedException ignored) {
        }
    }

    private synchronized void spawnEmbeddedLinuxBinary() {
        if (childProcess != null && childProcess.isAlive()) {
            return;
        }
        PowerManager.WakeLock bootLock = acquireShortWakeLock(this, 15_000L, "Xiaoling::SpawnLock");
        try {
            importExternalBootstrapIfPresent(this);
            String nativeDir = getApplicationInfo().nativeLibraryDir;
            File bin = new File(nativeDir, "libmusegrokd.so");
            File rootDir = new File(getFilesDir(), "musegrok");
            if (!rootDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                rootDir.mkdirs();
            }
            File logFile = new File(rootDir, "daemon.log");
            if (logFile.exists() && logFile.length() > MAX_LOG_BYTES) {
                File oldLog = new File(rootDir, "daemon.log.1");
                //noinspection ResultOfMethodCallIgnored
                oldLog.delete();
                //noinspection ResultOfMethodCallIgnored
                logFile.renameTo(oldLog);
            }

            ProcessBuilder pb = new ProcessBuilder(
                    bin.getAbsolutePath(),
                    "--listen", DAEMON_LISTEN_ADDR,
                    "--root", rootDir.getAbsolutePath()
            );
            String activeDns = resolveActiveLinkDns(this);
            if (!activeDns.isEmpty()) {
                pb.environment().put("MUSEGROK_DNS", activeDns);
            }
            pb.directory(rootDir);
            pb.redirectErrorStream(true);
            pb.redirectOutput(ProcessBuilder.Redirect.appendTo(new File(rootDir, "daemon.log")));
            childProcess = pb.start();
            Log.i(TAG, "Spawned libmusegrokd.so V7 on " + DAEMON_LISTEN_ADDR);
        } catch (Exception e) {
            Log.e(TAG, "Failed to start embedded engine", e);
        } finally {
            releaseWakeLockQuietly(bootLock);
        }
    }

    public static String resolveActiveLinkDns(Context ctx) {
        try {
            ConnectivityManager cm = ctx.getSystemService(ConnectivityManager.class);
            if (cm == null) return "";
            Network net = cm.getActiveNetwork();
            if (net == null) return "";
            LinkProperties lp = cm.getLinkProperties(net);
            return extractDnsFromLink(lp);
        } catch (Exception ignored) {
            return "";
        }
    }

    private static String extractDnsFromLink(LinkProperties lp) {
        if (lp == null) return "";
        StringBuilder sb = new StringBuilder();
        for (InetAddress addr : lp.getDnsServers()) {
            String host = addr.getHostAddress();
            if (host == null || host.isEmpty()) continue;
            int pct = host.indexOf('%');
            if (pct > 0) host = host.substring(0, pct);
            if (sb.length() > 0) sb.append(",");
            sb.append(host);
        }
        return sb.toString();
    }

    public static void syncDnsAndDueToEngine(Context ctx, String dnsCsv, boolean triggerDue) {
        HttpURLConnection conn = null;
        try {
            JSONObject body = new JSONObject();
            body.put("dns", dnsCsv != null ? dnsCsv : "");
            body.put("reload_llm", true);
            body.put("trigger_due_scan", triggerDue);
            byte[] raw = body.toString().getBytes(StandardCharsets.UTF_8);

            conn = openLoopbackConnection(ctx, "/api/internal/net-sync", 2500, 25_000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(raw);
            }
            if (conn.getResponseCode() == 200) {
                popAndPostAlerts(ctx);
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /**
     * Executes due trackers & automations under a short bounded 60-second WakeLock, reconciles
     * active-run lease if a scheduled automation spawned a background Run, and dispatches
     * categorized VISIBILITY_PRIVATE notifications with deep-links.
     */
    public static int runDueTrackersSync(Context ctx, String triggerSource) {
        if (isRemoteCloudMode(ctx)) {
            cancelAllLocalSchedules(ctx);
            return 30;
        }
        PowerManager.WakeLock wl = acquireShortWakeLock(ctx, 60_000L, "Xiaoling::DueTrackerRun");
        int nextDue = 15;
        HttpURLConnection conn = null;
        try {
            ensureChannels(ctx);
            importExternalBootstrapIfPresent(ctx);
            HealthState hs = checkEngineHealth(ctx);
            if (!hs.healthy) {
                Intent svc = new Intent(ctx, MuseGrokDaemonService.class);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    ctx.startForegroundService(svc);
                } else {
                    ctx.startService(svc);
                }
                Thread.sleep(1200L);
            }

            syncDnsAndDueToEngine(ctx, resolveActiveLinkDns(ctx), false);

            conn = openLoopbackConnection(ctx, "/api/goals/run_due", 3000, 55_000);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (OutputStream os = conn.getOutputStream()) {
                os.write("{}".getBytes(StandardCharsets.UTF_8));
            }
            if (conn.getResponseCode() == 200) {
                StringBuilder sb = new StringBuilder();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    String ln;
                    while ((ln = br.readLine()) != null) sb.append(ln);
                }
                JSONObject res = new JSONObject(sb.toString());
                nextDue = res.optInt("next_due_minutes", 15);
                JSONArray notifs = res.optJSONArray("notifications");
                if (notifs != null && notifs.length() > 0) {
                    postNotificationArray(ctx, notifs);
                }
                Log.i(TAG, "runDueTrackersSync(" + triggerSource + "): ran=" + res.optInt("ran")
                        + " hits=" + res.optInt("hits") + " nextDue=" + nextDue + "m");
            }

            HealthState afterHs = checkEngineHealth(ctx);
            if (afterHs.healthy) {
                reconcileActiveRunWakeLock(ctx, afterHs.activeRuns, afterHs.emergencyStopped, false);
            }
            popAndPostAlerts(ctx);
        } catch (Throwable t) {
            Log.w(TAG, "runDueTrackersSync error (" + triggerSource + "): " + t.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
            releaseWakeLockQuietly(wl);
        }
        return clampMinutes(nextDue);
    }

    public static void popAndPostAlerts(Context ctx) {
        if (ctx == null) return;
        HttpURLConnection conn = null;
        try {
            conn = openLoopbackConnection(ctx, "/api/notifications/pop", 1500, 1500);
            if (conn.getResponseCode() != 200) return;

            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String ln;
                while ((ln = br.readLine()) != null) sb.append(ln);
            }
            JSONObject obj = new JSONObject(sb.toString());
            JSONArray items = obj.optJSONArray("items");
            if (items != null && items.length() > 0) {
                postNotificationArray(ctx, items);
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    public static void postNotificationArray(Context ctx, JSONArray items) {
        if (ctx == null || items == null) return;
        ensureChannels(ctx);
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        if (nm == null) return;

        for (int i = 0; i < items.length(); i++) {
            JSONObject it = items.optJSONObject(i);
            if (it == null) continue;
            String title = it.optString("title", "小灵助理通知");
            String body = it.optString("body", it.optString("message", ""));
            String runId = it.optString("run_id", it.optString("runId", ""));
            String approvalId = it.optString("approval_id", it.optString("approvalId", it.optString("ticket_id", "")));
            String takeoverId = it.optString("takeover_id", it.optString("takeoverId", ""));
            String goalId = it.optString("goal_id", it.optString("goalId", ""));
            String category = it.optString("category", it.optString("type", it.optString("kind", "")));
            postSingleNotification(ctx, nm, category, title, body, runId, approvalId, takeoverId, goalId);
        }
    }

    public static void postSingleNotification(
            Context ctx,
            NotificationManager nm,
            String category,
            String title,
            String body,
            String runId,
            String approvalId,
            String takeoverId,
            String goalId
    ) {
        if (nm == null) {
            nm = ctx.getSystemService(NotificationManager.class);
            if (nm == null) return;
        }
        String catLower = category != null ? category.toLowerCase() : "";
        String channelId;
        String publicSummary;
        if ((approvalId != null && !approvalId.isEmpty())
                || (takeoverId != null && !takeoverId.isEmpty())
                || catLower.contains("approval")
                || catLower.contains("takeover")
                || catLower.contains("sentinel")
                || catLower.contains("security")) {
            channelId = CH_APPROVALS;
            publicSummary = "您有一项待确认操作，解锁后查看详情";
        } else if ((goalId != null && !goalId.isEmpty())
                || catLower.contains("goal")
                || catLower.contains("journey")
                || catLower.contains("briefing")
                || catLower.contains("tracker")
                || catLower.contains("proactive")) {
            channelId = CH_GOALS;
            publicSummary = "小灵助理有一条新的主动建议或简报";
        } else {
            channelId = CH_RUNS;
            publicSummary = "后台委托任务状态已更新，解锁后查看";
        }

        int notifId = alertIdSeq.incrementAndGet();
        Intent openIntent = new Intent(ctx, MainActivity.class);
        openIntent.setAction(ACTION_DEEP_LINK);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        if (runId != null && !runId.isEmpty()) openIntent.putExtra(EXTRA_RUN_ID, runId);
        if (approvalId != null && !approvalId.isEmpty()) openIntent.putExtra(EXTRA_APPROVAL_ID, approvalId);
        if (takeoverId != null && !takeoverId.isEmpty()) openIntent.putExtra(EXTRA_TAKEOVER_ID, takeoverId);
        if (goalId != null && !goalId.isEmpty()) openIntent.putExtra(EXTRA_GOAL_ID, goalId);
        if (category != null && !category.isEmpty()) openIntent.putExtra(EXTRA_CATEGORY, category);

        PendingIntent pi = PendingIntent.getActivity(
                ctx, notifId, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification publicVersion = new Notification.Builder(ctx, channelId)
                .setContentTitle("小灵助理")
                .setContentText(publicSummary)
                .setSmallIcon(R.drawable.ic_launcher_fg)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .build();

        Notification alert = new Notification.Builder(ctx, channelId)
                .setContentTitle(title != null && !title.isEmpty() ? title : "小灵助理通知")
                .setContentText(body != null ? body : "")
                .setStyle(new Notification.BigTextStyle().bigText(body != null ? body : ""))
                .setSmallIcon(R.drawable.ic_launcher_fg)
                .setContentIntent(pi)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion)
                .setAutoCancel(true)
                .build();
        nm.notify(notifId, alert);
    }

    public static void scheduleNextIdleAlarm(Context ctx, int minutes) {
        if (isRemoteCloudMode(ctx)) return;
        try {
            AlarmManager am = ctx.getSystemService(AlarmManager.class);
            if (am == null) return;
            int mins = clampMinutes(minutes);
            Intent i = new Intent(ctx, TrackerAlarmReceiver.class);
            i.setAction(ACTION_RUN_DUE_TRACKERS);
            PendingIntent pi = PendingIntent.getBroadcast(
                    ctx, ALARM_REQ_CODE, i,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
            );
            long triggerAt = SystemClock.elapsedRealtime() + mins * 60_000L;
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi);
        } catch (Throwable t) {
            Log.w(TAG, "scheduleNextIdleAlarm error", t);
        }
    }

    public static void schedulePeriodicJob(Context ctx) {
        if (isRemoteCloudMode(ctx)) return;
        try {
            JobScheduler js = ctx.getSystemService(JobScheduler.class);
            if (js == null) return;
            if (js.getPendingJob(TRACKER_JOB_ID) != null) {
                return;
            }
            ComponentName cn = new ComponentName(ctx, TrackerJobService.class);
            // Non-persisted periodic job (StepOS SafeManager clears persisted 3rd-party jobs; BootReceiver re-registers on boot)
            JobInfo job = new JobInfo.Builder(TRACKER_JOB_ID, cn)
                    .setPeriodic(15L * 60L * 1000L)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(false)
                    .build();
            int r = js.schedule(job);
            Log.i(TAG, "Scheduled Doze-resilient TrackerJobService (15m, res=" + r + ")");
        } catch (Throwable t) {
            Log.w(TAG, "schedulePeriodicJob error", t);
        }
    }

    private static int clampMinutes(int m) {
        if (m < 5) return 5;
        if (m > 30) return 30;
        return m;
    }

    public static PowerManager.WakeLock acquireShortWakeLock(Context ctx, long timeoutMs, String tag) {
        try {
            PowerManager pm = ctx.getSystemService(PowerManager.class);
            if (pm != null) {
                PowerManager.WakeLock wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, tag);
                wl.setReferenceCounted(false);
                wl.acquire(timeoutMs);
                return wl;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public static void releaseWakeLockQuietly(PowerManager.WakeLock wl) {
        try {
            if (wl != null && wl.isHeld()) {
                wl.release();
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onDestroy() {
        running = false;
        reconcileActiveRunWakeLock(this, 0, true, true);
        try {
            if (netCallback != null) {
                ConnectivityManager cm = getSystemService(ConnectivityManager.class);
                if (cm != null) cm.unregisterNetworkCallback(netCallback);
            }
        } catch (Throwable ignored) {
        }
        if (supervisorThread != null) {
            supervisorThread.interrupt();
        }
        workerExec.shutdownNow();
        if (childProcess != null && childProcess.isAlive()) {
            childProcess.destroy();
        }
        if (isRemoteCloudMode(this)) {
            final Context appCtx = getApplicationContext();
            new Thread(() -> {
                HttpURLConnection conn = null;
                try {
                    conn = openLoopbackConnection(appCtx, "/api/internal/shutdown", 700, 700);
                    conn.setRequestMethod("POST");
                    conn.getResponseCode();
                } catch (Exception ignored) {
                } finally {
                    if (conn != null) conn.disconnect();
                }
            }, "xiaoling-remote-stop-local").start();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
