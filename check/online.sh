# Usage: sudo unshare -nm --propagation private --pid --fork --kill-child bash online.sh BINARY 
# 14 devices that all stay online
B=$1; mount -t tmpfs t /run; W=/run/w; mkdir -p $W /run/netns; ip netns add a; ip netns exec a ip link set lo up; ip -n a link add br0 type bridge; ip -n a link set br0 up; ip -n a addr add 192.0.2.1/24 dev br0
export ENTO_PASSPHRASE=lab ENTO_KEY=/run/w/a/admin.key
A="ip netns exec a $B -d $W/a"; $A init --address 192.0.2.1:7777 --ipv4 100.111.0.0/24 >/dev/null; $A up >$W/a.log 2>&1 & sleep 1
for i in $(seq 2 15); do ip netns add n$i; ip link add v$i netns a type veth peer name e netns n$i; ip -n a link set v$i master br0 up; ip -n n$i link set lo up; ip -n n$i link set e up; ip -n n$i addr add 192.0.2.$i/24 dev e; done; sleep .5
for i in $(seq 2 15); do U=$($A invite | grep -oE 'ento:[^ ]+'); s=$(date +%s%N)
o=$(ip netns exec n$i timeout 6 $B -d $W/$i join --name d$i "$U" 2>&1|tail -1); echo "d$i $((($(date +%s%N)-s)/1000000)) ms ${o:0:60}"; [ "$(grep -o '"device_id": *[0-9]*' $W/$i/identity.json 2>/dev/null|grep -o '[0-9]*$')" ] && { ip netns exec n$i $B -d $W/$i up >$W/$i.log 2>&1 & }; done
sleep 6; echo "pings to node:"; for i in $(seq 2 15); do ip netns exec n$i ping -c1 -W1 100.111.0.1 >/dev/null 2>&1 && echo -n "d$i ok, " || echo -n "d$i NO, "; done; echo
timeout 5 $A status; echo "status after policy change:"; $A invite >/dev/null; sleep 2; for i in $(seq 2 15); do echo -n "d$i $(timeout 2 ip netns exec n$i $B -d $W/$i status 2>/dev/null|head -1|grep -o 'height=[0-9]*'); "; done; echo; tail -3 $W/a.log
