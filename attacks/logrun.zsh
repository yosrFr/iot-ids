#!/bin/zsh
 
 # usage: ./logrun.zsh ATTACK_TYPE TOOL "description without commas" command [args...]
 LOG=$HOME/attacks/attack_log.csv
 
 # create the log with its header the first time
 [[ -f $LOG ]] || echo "start_time,end_time,attack_type,tool,target,description,session" > $LOG
 
 atype=$1; tool=$2; desc=$3
 shift 3
 
 start=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
 "$@"
 end=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
 
 echo "$start,$end,$atype,$tool,192.168.50.20,$desc,${SESSION:-S1}" >> $LOG
 echo "logged: $astype $start -> $end"
