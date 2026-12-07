package com.musegrok.localnode;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.os.SystemClock;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Dual-role Doze & StepOSFreeze-resilient JobService:
 * 1. Periodic 15-minute job (TRACKER_JOB_ID = 18766): wakes daemon during prolonged Doze to run due automations.
 * 2. Active-Run Expedited job (ACTIVE_RUN_JOB_ID = 18768): scheduled ONLY while active_runs > 0.
 *    Because StepOSFreeze on PZ261A freezes background UIDs when recordFlag={} even if a PARTIAL_WAKE_LOCK
 *    is held, an active system_server BIND_JOB_SERVICE expedited job holds FLAG_USING_SERVICE + FLAG_USING_ADJ
 *    for the exact duration of active_runs > 0, and finishes IMMEDIATELY when active_runs == 0 or Emergency Stop fires!
 */
public class TrackerJobService extends JobService {
    private static final String TAG = "XiaolingJobSvcV7";
    private static final long MAX_EXPEDITED_HOLD_MS = 165_000L; // ~2.75m per expedited quota slice, re-chains if still active

    private final ExecutorService periodicExec = Executors.newSingleThreadExecutor();
    private final ExecutorService activeRunExec = Executors.newSingleThreadExecutor();
    private volatile JobParameters activeRunParams = null;
    private volatile boolean stopped = false;
    private static volatile TrackerJobService liveInstance = null;

    public static void finishActiveRunJobImmediately() {
        TrackerJobService inst = liveInstance;
        if (inst != null) {
            JobParameters p = inst.activeRunParams;
            inst.activeRunParams = null;
            if (p != null) {
                try {
                    inst.jobFinished(p, false);
                    Log.i(TAG, "Finished ActiveRun expedited job immediately (active_runs=0)");
                } catch (Throwable ignored) {
                }
            }
        }
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        liveInstance = this;
        stopped = false;
        final int jobId = params.getJobId();

        if (jobId == MuseGrokDaemonService.ACTIVE_RUN_JOB_ID) {
            activeRunParams = params;
            activeRunExec.execute(() -> holdWhileRunsActive(params));
            return true;
        }

        periodicExec.execute(() -> {
            int nextMin = MuseGrokDaemonService.runDueTrackersSync(getApplicationContext(), "job_scheduler");
            MuseGrokDaemonService.scheduleNextIdleAlarm(getApplicationContext(), nextMin);
            if (!stopped) {
                jobFinished(params, false);
            }
        });
        return true;
    }

    private void holdWhileRunsActive(final JobParameters params) {
        long startElapsed = SystemClock.elapsedRealtime();
        try {
            while (!stopped && activeRunParams == params) {
                long elapsed = SystemClock.elapsedRealtime() - startElapsed;
                MuseGrokDaemonService.HealthState hs = MuseGrokDaemonService.checkEngineHealth(getApplicationContext());
                if (hs.emergencyStopped) {
                    MuseGrokDaemonService.reconcileActiveRunWakeLock(getApplicationContext(), 0, true, true);
                    break;
                }
                if (hs.healthy && hs.activeRuns <= 0 && !MuseGrokDaemonService.isInStartupGraceWindow()) {
                    MuseGrokDaemonService.reconcileActiveRunWakeLock(getApplicationContext(), 0, false, false);
                    break;
                }
                if (elapsed >= MAX_EXPEDITED_HOLD_MS) {
                    // Yield before OS 3-minute expedited slice timeout and re-schedule if runs are still active
                    if (hs.healthy && hs.activeRuns > 0) {
                        activeRunParams = null;
                        jobFinished(params, false);
                        MuseGrokDaemonService.scheduleActiveRunExpeditedJob(getApplicationContext());
                        return;
                    }
                    break;
                }
                Thread.sleep(2000L);
            }
        } catch (InterruptedException ignored) {
        } finally {
            if (activeRunParams == params) {
                activeRunParams = null;
                try {
                    jobFinished(params, false);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        if (params != null && params.getJobId() == MuseGrokDaemonService.ACTIVE_RUN_JOB_ID) {
            activeRunParams = null;
            MuseGrokDaemonService.HealthState hs = MuseGrokDaemonService.checkEngineHealth(getApplicationContext());
            return hs.healthy && hs.activeRuns > 0 && !hs.emergencyStopped;
        }
        stopped = true;
        return true;
    }

    @Override
    public void onDestroy() {
        stopped = true;
        activeRunParams = null;
        if (liveInstance == this) {
            liveInstance = null;
        }
        periodicExec.shutdownNow();
        activeRunExec.shutdownNow();
        super.onDestroy();
    }
}
