#!/bin/sh
# Runs inside the lab scanner container. Scans each misbehaving port on its
# own with a time limit, and records seconds and peak memory.
LIMIT=25
now() { awk '{print $1}' /proc/uptime; }   # busybox date has no sub-second clock
measure() {
  tool=$1; shift
  start=$(now); "$@" >/dev/null 2>&1 & pid=$!
  peak=0; result=finished
  while kill -0 $pid 2>/dev/null; do
    kb=$(awk '/VmHWM/{print $2}' /proc/$pid/status 2>/dev/null); [ "${kb:-0}" -gt $peak ] && peak=$kb
    if awk -v a="$start" -v b="$(now)" -v l=$LIMIT 'BEGIN{exit !(b-a>=l)}'; then kill -9 $pid; result="stopped at ${LIMIT}s limit"; break; fi
    sleep 0.05
  done
  awk -v t="$tool" -v p="$port" -v a="$start" -v b="$(now)" -v m=$peak -v r="$result" \
    'BEGIN{printf "{\"tool\":\"%s\",\"port\":%d,\"seconds\":%.1f,\"peak_mb\":%d,\"result\":\"%s\"}\n",t,p,b-a,m/1024,r}'
}
port=$1
measure "lanlord" lanlord scan 10.77.0.40 --ports $port --json --no-save
measure "nmap -sV" nmap -n -T4 -sV -p $port 10.77.0.40
