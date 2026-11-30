#!/usr/bin/env bash
# usage: guard.sh <command> [args...]
# Runs a heavy job (make check, pytest, a slot build) so that it cannot take the PC down:
# - at low CPU and IO priority (nice 10, ionice best-effort 7), so the editor and the shell
#   stay responsive under load;
# - only once there is room: it waits while MemAvailable is below GUARD_START_MB or the 1-min
#   load is above GUARD_START_LOAD (one job at a time does not need this, four do);
# - with a memory watchdog: below GUARD_PAUSE_MB it stops the job's processes (SIGSTOP) until
#   GUARD_RESUME_MB is free again; below GUARD_KILL_MB it ends the job (exit 137) instead of
#   letting the kernel's OOM killer pick a victim (it took the editor and the WSL session on
#   2026-11-11).
# A paused job may fail a timing test; merge.sh reruns those alone.
# - one guarded job at a time per repository (2026-11-13): a lock in the repository's common
#   git directory (git rev-parse --git-common-dir, from the caller's working directory), so
#   every worktree of one repository shares it; another clone has its own lock, and outside
#   a repository it is in TMPDIR (default /tmp). Parallel checks each passed the room test,
#   then grew together, paused each other while holding their memory, and the merge check was
#   ended after 15 min. The lock is the guard's own: the job gets the descriptor closed, so a
#   server it leaves behind never holds it.
# Linux only: it reads /proc/meminfo and /proc/loadavg and needs flock, setsid, ionice
# (util-linux) and pgrep (procps). Elsewhere, macOS included, it refuses to start (exit 2)
# rather than run a job without its watchdog.
set -u
for need in /proc/meminfo /proc/loadavg; do
  [ -r "$need" ] || { echo "guard: unsupported system: $need is missing (the guard needs Linux)" >&2; exit 2; }
done
for need in flock setsid ionice pgrep nice; do
  command -v "$need" >/dev/null || { echo "guard: unsupported system: $need is not on PATH (the guard needs Linux)" >&2; exit 2; }
done
START_MB=${GUARD_START_MB:-6000}; START_LOAD=${GUARD_START_LOAD:-40}
PAUSE_MB=${GUARD_PAUSE_MB:-3000}; RESUME_MB=${GUARD_RESUME_MB:-5000}; KILL_MB=${GUARD_KILL_MB:-1200}
avail() { awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo; }
load() { awk '{print int($1)}' /proc/loadavg; }
log() { echo "guard: $*" >&2; }

common=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || common=${TMPDIR:-/tmp}
exec 9>"$common/vibesoar-heavy.lock"
if ! flock -n 9; then log "waiting for the other guarded job to end (one at a time)"; flock 9; fi

waited=0
while [ "$(avail)" -lt "$START_MB" ] || [ "$(load)" -gt "$START_LOAD" ]; do
  [ $waited = 0 ] && log "waiting for room (available $(avail) MB, load $(load))"
  waited=1; sleep 20
done

# Its own process group, so the watchdog stops or ends the whole tree and nothing else.
setsid nice -n 10 ionice -c2 -n7 "$@" 9>&- &
job=$!
paused=0
tree() { pgrep -g "$job" 2>/dev/null; }
signal() { local p; for p in $(tree); do kill "-$1" "$p" 2>/dev/null; done; }
trap 'signal CONT; signal TERM; wait "$job"; exit 143' INT TERM
while kill -0 "$job" 2>/dev/null; do
  a=$(avail)
  if [ "$a" -lt "$KILL_MB" ]; then
    log "only $a MB available: ending the job"; signal CONT; signal KILL; wait "$job"; exit 137
  elif [ $paused = 0 ] && [ "$a" -lt "$PAUSE_MB" ]; then
    log "only $a MB available: pausing the job"; signal STOP; paused=1; since=$SECONDS
  elif [ $paused = 1 ] && [ "$a" -ge "$RESUME_MB" ]; then
    log "$a MB available: resuming the job"; signal CONT; paused=0
  elif [ $paused = 1 ] && [ $((SECONDS - since)) -gt "${GUARD_MAX_PAUSE_S:-900}" ]; then
    log "paused for 15 min without memory coming back: ending the job"
    signal CONT; signal KILL; wait "$job"; exit 137
  fi
  sleep 2
done
wait "$job"
