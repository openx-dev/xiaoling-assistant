package com.musegrok.localnode;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) return;
        String act = intent.getAction();
        if (Intent.ACTION_BOOT_COMPLETED.equals(act) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(act)) {
            MuseGrokDaemonService.schedulePeriodicJob(context);
            MuseGrokDaemonService.scheduleNextIdleAlarm(context, 10);
            Intent svc = new Intent(context, MuseGrokDaemonService.class);
            svc.setAction(MuseGrokDaemonService.ACTION_RUN_DUE_TRACKERS);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svc);
            } else {
                context.startService(svc);
            }
        }
    }
}
