#!/system/bin/sh
# MuseGrok × Amoo On-Device Linux Service Controller (for STEPX Neo / PZ261A)

ROOT_DIR="/data/local/tmp/musegrok"
BIN_PATH="$ROOT_DIR/bin/musegrokd"
PID_FILE="$ROOT_DIR/run/musegrokd.pid"
LOG_FILE="$ROOT_DIR/logs/musegrokd.log"
LISTEN_ADDR="${MUSEGROK_LISTEN:-127.0.0.1:18765}"

mkdir -p "$ROOT_DIR/bin" "$ROOT_DIR/run" "$ROOT_DIR/logs" "$ROOT_DIR/data" "$ROOT_DIR/workspace"

is_running() {
    if [ -f "$PID_FILE" ]; then
        PID=$(cat "$PID_FILE" 2>/dev/null)
        if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

start_service() {
    if is_running; then
        echo "[musegrokctl] already running (PID $(cat "$PID_FILE"))"
        return 0
    fi
    chmod 755 "$BIN_PATH"
    if command -v setsid >/dev/null 2>&1; then
        setsid "$BIN_PATH" --listen "$LISTEN_ADDR" --root "$ROOT_DIR" --pidfile "$PID_FILE" >> "$LOG_FILE" 2>&1 < /dev/null &
    else
        nohup "$BIN_PATH" --listen "$LISTEN_ADDR" --root "$ROOT_DIR" --pidfile "$PID_FILE" >> "$LOG_FILE" 2>&1 < /dev/null &
    fi
    sleep 1
    if is_running; then
        echo "[musegrokctl] started successfully (PID $(cat "$PID_FILE")) on $LISTEN_ADDR"
        return 0
    else
        echo "[musegrokctl] failed to start, recent logs:"
        tail -n 30 "$LOG_FILE"
        return 1
    fi
}

stop_service() {
    if is_running; then
        PID=$(cat "$PID_FILE")
        kill "$PID" 2>/dev/null
        sleep 1
        kill -9 "$PID" 2>/dev/null
        rm -f "$PID_FILE"
        echo "[musegrokctl] stopped PID $PID"
    else
        pkill -x musegrokd 2>/dev/null
        rm -f "$PID_FILE"
        echo "[musegrokctl] service was not running"
    fi
}

case "$1" in
    start)
        start_service
        ;;
    stop)
        stop_service
        ;;
    restart)
        stop_service
        start_service
        ;;
    status)
        if is_running; then
            echo "RUNNING (PID $(cat "$PID_FILE"))"
            /system/bin/curl -s --noproxy '*' "http://127.0.0.1:18765/healthz"
            echo ""
        else
            echo "STOPPED"
            exit 1
        fi
        ;;
    logs)
        tail -n 50 "$LOG_FILE"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|logs}"
        exit 1
        ;;
esac
