
#!/usr/bin/env bash
set -euo pipefail

# Clean up any previous run
for ns in attacker client victim; do
  sudo ip netns del "$ns" 2>/dev/null || true
done
sudo ip link del br-lab 2>/dev/null || true

# Create bridge + 3 isolated namespaces
sudo ip link add br-lab type bridge
sudo ip link set br-lab up

for ns in attacker client victim; do
  sudo ip netns add "$ns"
  sudo ip netns exec "$ns" ip link set lo up
done

# Connect each namespace to br-lab via a veth cable
# attacker: 10.0.0.1 | victim: 10.0.0.2 | client: 10.0.0.3
setup_link() {
  local ns=$1 peer_ns=$2 peer_br=$3 ip=$4
  sudo ip link add "$peer_ns" type veth peer name "$peer_br"
  sudo ip link set "$peer_ns" netns "$ns"
  sudo ip link set "$peer_br" master br-lab
  sudo ip link set "$peer_br" up
  sudo ip netns exec "$ns" ip addr add "$ip/24" dev "$peer_ns"
  sudo ip netns exec "$ns" ip link set "$peer_ns" up
}

setup_link attacker veth-atk veth-atk-br 10.0.0.1
setup_link victim   veth-vic veth-vic-br 10.0.0.2
setup_link client   veth-cli veth-cli-br 10.0.0.3

echo "Lab ready: attacker=10.0.0.1, victim=10.0.0.2, client=10.0.0.3"

sudo ip netns exec victim sh -c 'echo 2 > /sys/class/net/veth-vic/queues/rx-0/rps_cpus'
