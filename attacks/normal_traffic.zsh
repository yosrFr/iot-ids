#!/bin/zsh
# Benign traffic for N minutes (default 5): camera page view, sensor reading, ping.
# usage: ./normal_traffic.zsh [minutes]

TARGET=192.168.50.20
end=$(( $(date +%s) + ${1:-5} * 60 ))

while (( $(date +%s) < end )); do
	curl -s -o /dev/null --max-time 5 http://$TARGET/
	mosquitto_pub -h $TARGET -t home/sensor/temp -m "{\"temp\":$((RANDOM % 8 + 18))}"
	ping -c 1 -W 2 $TARGET > /dev/null
	echo "$(date +%H:%M:%S) normal round done"
	sleep $((RANDOM % 4 + 1))
done
