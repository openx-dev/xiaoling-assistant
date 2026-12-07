package com.musegrok.localnode;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.PowerManager;

/**
 * Receives Doze-aware AlarmManager.setAndAllowWhileIdle wakeups and triggers due tracker execution.
 */
public class TrackerAlarmReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null) return;
        final PendingResult pending = goAsync();
        final PowerManager.WakeLock wl = MuseGrokDaemonService.acquireShortWakeLock(
                context, 45_000L, "Xiaoling::AlarmWake"
        );
        new Thread(() -> {
            try {
                int nextMin = MuseGrokDaemonService.runDueTrackersSync(context, "idle_alarm");
                MuseGrokDaemonService.scheduleNextIdleAlarm(context, nextMin);
            } catch (Throwable ignored) {
                try {
                    Intent svc = new Intent(context, MuseGrokDaemonService.class);
                    svc.setAction(MuseGrokDaemonService.ACTION_RUN_DUE_TRACKERS);
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(svc);
                    } else {
                        context.startService(svc);
                    }
                } catch (Throwable ignored2) {
                }
            } finally {
                MuseGrokDaemonService.releaseWakeLockQuietly(wl);
                pending.finish();
            }
        }, "xiaoling-alarm-run").start();
    }
}
