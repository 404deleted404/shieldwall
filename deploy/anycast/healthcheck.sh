#!/usr/bin/env bash
# Announce the anycast prefix only while Shieldwall here is healthy.
# When the service dies, or you press "Drain" in the panel, /__shield/health
# fails and this server withdraws its route within ~10 seconds. The internet
# then sends its visitors to the next-nearest server.
#
# Install:  cp healthcheck.sh /usr/local/bin/sw-anycast-health && chmod +x it
#           add to cron:  * * * * * root for i in 1 2 3 4 5 6; do /usr/local/bin/sw-anycast-health; sleep 10; done
ANYCAST_IP="${ANYCAST_IP:-198.51.100.1}"   # one address from your anycast block

ip link show anycast0 >/dev/null 2>&1 || { ip link add anycast0 type dummy; ip link set anycast0 up; }

if curl -fsS --max-time 3 -H 'Host: health.local' http://127.0.0.1/__shield/health >/dev/null; then
  ip addr show dev anycast0 | grep -q "$ANYCAST_IP/32" || ip addr add "$ANYCAST_IP/32" dev anycast0
  birdc enable upstream >/dev/null
else
  birdc disable upstream >/dev/null      # withdraw: stop attracting traffic
fi
