#!/bin/zsh
# Continuous login attack that reports whether each attempt reaches the honeypot.
while true; do
  printf "%s  attack -> " "$(date +%T)"
  curl -s -o /dev/null -w "REACHED honeypot (HTTP %{http_code})\n" --max-time 3 \
       -X POST -d "username=admin&password=p$RANDOM" http://192.168.50.20/login \
    || echo "### BLOCKED at gateway - attack cannot reach honeypot ###"
  sleep 1
done
