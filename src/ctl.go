package main

// Everything except the profile and immutable package files lives in tmpfs.
// The firmware invokes the short boot hook synchronously, so that script forks
// this launcher. A delay leaves time for PPP and manual cancellation on boot.
const ctlScript = `#!/bin/sh
umask 077
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
base=/var/config/ts4022-wg
grep -q ' /run tmpfs ' /proc/mounts || exit 1
case "$1" in
 boot)
  sleep 90
  [ -f /var/config/run_test.sh ] || exit 0
  [ -f "$base/wgsvc.gz" ] || exit 0
  ;;
 start|stop|restart|enable|disable|status|uninstall) ;;
 *) echo "usage: $base/ctl status|start|stop|restart|enable|disable|uninstall"; exit 2;;
esac
d=/run/tswgctl.$$
mkdir "$d" || exit 1
trap 'rm -r "$d"' EXIT
zcat "$base/wgsvc.gz" > "$d/wgsvc" && chmod 700 "$d/wgsvc" && "$d/wgsvc" "$1"
`
