# T-Pot-Writeup
# Setting Up a T-Pot Honeypot on an Oracle Cloud VPS

I set up T-Pot on a free Oracle Cloud VPS to see how bots and attackers behave on the public internet. This writeup covers how I installed it, how I kept the management ports private, and what I saw in the first few hours.

<img width="1902" height="987" alt="TPot_Map" src="https://github.com/user-attachments/assets/ac950d64-06b1-4e35-9b77-c189e2a46419" />


**Why T-Pot:** it runs on arm64, combines more than 20 honeypots, and includes Kibana dashboards and a live attack map.

## My setup

| Component | Details |
|---|---|
| VPS | Oracle Cloud Always Free, Ampere A1 |
| CPU and RAM | 2 OCPU, 12 GB |
| Disk | 200 GB |
| OS | Ubuntu 24.04.5 LTS (aarch64) |
| T-Pot edition | Hive (standard install) |

My VPS is below the 16 GB RAM and 256 GB storage that T-Pot lists for Hive, so I'm keeping an eye on memory and disk usage. If it can't keep up, I can switch to the smaller Mini edition.

## Network layout

| Port | Purpose | Access |
|---|---|---|
| `64295/tcp` | Real SSH server | Public, private key only |
| `64297/tcp` | T-Pot dashboard | Not exposed, SSH tunnel only |
| `1-64000/tcp` | Honeypots | Public |
| `1-64000/udp` | Honeypots | Public |

T-Pot moves the real SSH server to port 64295, so a fake SSH server can listen on port 22 and record login attempts.

## Installation

### 1. Open the new SSH port

Before installing, I added an ingress rule to the Oracle Security List for TCP port `64295`. Without it, I would have been locked out after the reboot.

### 2. Prepare the server

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y curl
sudo sshd -T | grep -i passwordauthentication
sudo iptables -L INPUT -n --line-numbers
```

Password login was already disabled. Oracle's Ubuntu image also has its own `iptables` rule that rejects most incoming traffic, so I removed it and left filtering to the Security List:

```bash
sudo iptables -D INPUT -j REJECT --reject-with icmp-host-prohibited
sudo netfilter-persistent save
```

### 3. Install T-Pot

The current T-Pot installer only accepts Ubuntu 26.04. To stay on 24.04.5, I installed from the last commit before that version check was added:

```bash
cd ~
TPOT_BRANCH=bd6a30d70a466f63ee70375002e90a245387940b env bash -c "$(curl -sL https://github.com/telekom-security/tpotce/raw/bd6a30d70a466f63ee70375002e90a245387940b/install.sh)"
```

I chose the Hive install type, created a web login, and rebooted when the install finished.

This is a tradeoff. The installer is pinned to an older commit, so I don't run T-Pot's `update.sh` on this setup. Using Ubuntu 26.04 would be the better long-term option.

### 4. Reconnect on the new port

```bash
ssh -i /path/to/key -p 64295 ubuntu@YOUR_VPS_IP
dps
```

`dps` is a T-Pot alias that shows the status of its containers.

### 5. Open the honeypot ports

Once SSH worked on the new port, I added these ingress rules:

| Source | Protocol | Destination ports |
|---|---|---|
| `0.0.0.0/0` | TCP | `1-64000` |
| `0.0.0.0/0` | UDP | `1-64000` |

These ranges stop below the management ports, so the dashboard stays closed to the internet.

### 6. Access the dashboard

I reach the dashboard through an SSH tunnel:

```bash
ssh -i /path/to/key -p 64295 -L 64297:localhost:64297 ubuntu@MY_VPS_IP
```

Then I open `https://localhost:64297`. The browser shows a certificate warning because the certificate is self-signed.

## First results

Traffic started showing up soon after I opened the ports. Within the first minuets, Cowrie had logged commands from different sources, registered in Malaysia and Türkiye and England. Source IPs may belong to hacked or rented machines, so this doesn't show where the people behind them are.

To find those commands, I used this search in Kibana Discover:

```text
type: "Cowrie" and eventid: "cowrie.command.input"
```

After that i added some filters that will only show me the input, src_ip, timestamp and session id

Not every event is an attack. For example, P0f logged a connection from my VPS to `169.254.169.254`, which is Oracle's metadata service.

## What I learned

- **Order matters:** opening the new SSH port before rebooting avoids a lockout.
- **There can be two firewalls:** a port has to be allowed by both the cloud firewall and the server's own rules.
- **"Open" needs checking:** the port ranges keep the dashboard private, and I test that by trying to reach it from outside.
- **Logs need interpretation:** a location isn't proof of who is behind an attack, and some events come from your own system.
- **Analyze logs** this is my first step into SOC analysis

## Safety

- The VPS is only used for this honeypot and holds no personal files.
- Captured files are treated as live malware and are not run or opened on my own computer.
- I don't attack or log in to machines that appear in the logs.
- T-Pot shares captured data with the Sicherheitstacho community service by default.

## Next steps

- Follow individual attacker sessions from login to disconnect.
- Look up captured file hashes and URLs in threat intelligence services.
- Analyze captured samples in an isolated VM.

## Credits

Built with [T-Pot](https://github.com/telekom-security/tpotce) by Telekom Security.
