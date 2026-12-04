# MySQL InnoDB Cluster — Morpheus Setup

Builds a 3-node MySQL InnoDB Cluster on Ubuntu or RHEL with one interactive Python script and four Ansible roles.

## Supported systems

| OS | MySQL Server source | MySQL Shell source |
|----|---------------------|--------------------|
| RHEL 9 / 10 | Red Hat AppStream (supported by Red Hat) | repo.mysql.com tools repository |
| Ubuntu 24.04 / 26.04 | repo.mysql.com (APT pool) | repo.mysql.com (APT pool); on 26.04 from `mysql-innovation` (26.x) |

## Requirements

On all three nodes:

- SSH access with a key or a password, and `sudo` (or `dzdo`)
- HTTPS access to `repo.mysql.com`
- RHEL only: `rhel-<9|10>-for-x86_64-baseos-rpms` and `rhel-<9|10>-for-x86_64-appstream-rpms` enabled

On the master node the script installs Ansible (`ansible` on Ubuntu, `ansible-core` on RHEL) and `sshpass` if they are missing. No Ansible Galaxy collections are needed.

## Quick start

Run on the node that will be the cluster primary:

```bash
git clone https://github.com/emrbaykal/morpheus-innodb-cluster.git
cd morpheus-innodb-cluster
sudo python3 innodb_cluster_setup.py
```

| Step | What happens |
|------|--------------|
| 1. Environment | Installs Ansible and sshpass when missing |
| 2. Cluster configuration | Asks for nodes, SSH, MySQL passwords, cluster name, MySQL Router user and NTP; saves `cluster_config.json` |
| 3. Inventory, SSH and internet access | Writes `playbooks/inventory.ini`, tests SSH and then `sudo`/`dzdo` on every node (the Ansible error is shown on failure), then checks that every node reaches `repo.mysql.com` over HTTPS and, on RHEL, its dnf repositories |
| 4. MySQL version | Pick 8.0 or 8.4 (default 8.4; 8.0 is end of life), then pick the exact version from the list the repository offers today |
| 5. Deployment | Runs `playbooks/mysql-innodb.yml` and logs to `cluster_setup.log` |
| 6. Report | Writes `cluster_setup_report.txt` |

On a re-run the saved answers are offered again. Choosing "n" walks through the questions with the old values as defaults; Enter keeps a value, and a password prompt left empty keeps the saved password.

Step 2 also asks whether the passwords may be saved in `cluster_config.json`. If not, the file keeps everything except the passwords, the script asks for them on every run, and `playbooks/inventory.ini` is deleted at the end of the run.

## How the version list is built

**RHEL.** The list is every `mysql-server` build in AppStream for the chosen series (`dnf repoquery --disable-modular-filtering`). During the install the playbook enables the `mysql:<series>` module stream when the series is a stream (8.4 on RHEL 9), otherwise it resets the module so the plain packages are used. MySQL Shell is the newest build of the same series from Oracle's tools repository, because AppStream does not ship it and Oracle's Shell builds do not follow every AppStream release.

**Ubuntu.** Oracle's APT index only lists the newest build of a series, but older builds stay in the repository pool. The script reads the newest version from the index (it can have four parts, e.g. `8.4.13.1`) and checks the pool for every patch release up to it. The chosen version and the newest MySQL Shell of the series are downloaded from the pool and installed as local packages. When the series has no MySQL Shell for the Ubuntu release (26.04 has none in `mysql-8.4-lts`), the newest Shell from `mysql-innovation` is used; MySQL supports a Shell newer than the server.

All MySQL packages are then held (`dnf versionlock` / `apt-mark hold`), so an OS update does not move the version.

## What the playbook does

**Pre-tasks (all nodes)** — removes the node's own name from `127.x` lines in `/etc/hosts` (InnoDB Cluster refuses a hostname that resolves to loopback), adds all three nodes to `/etc/hosts`, sets the hostname.

**01-os-preconfigure (all nodes)**

- SSH login banner from `files/issue.net`
- RHEL: SELinux permissive, firewalld stopped. Ubuntu: ufw and unattended-upgrades stopped, AppArmor stopped and its profiles unloaded right away (again after the MySQL install, whose package loads its own), `apparmor=0` set at boot so it stays off after the next reboot - no reboot is needed during the run
- `en_US.UTF-8` locale; NTP through chrony (RHEL, Ubuntu 25.10 and later) or systemd-timesyncd (Ubuntu 24.04)
- `/etc/security/limits.d/99-mysql.conf`, kernel parameters from `vars/main.yml` in `/etc/sysctl.d/99-01-os-preconfigure.conf`
- Transparent Huge Pages off now and at boot

**02-mysql-install (all nodes)** — installs the chosen version as described above, adds a systemd drop-in that starts `mysqld` under `numactl --interleave=all` with raised limits, starts MySQL and sets the root password.

**03-mysql-innodb-cluster (all nodes)** — writes `innodb-mysqld.cnf`:

```ini
[mysqld]
bind-address = 0.0.0.0
max_connections = 451
max_allowed_packet = 256M
character-set-server = utf8mb4
collation-server = utf8mb4_general_ci
default-time-zone = '+00:00'
innodb_buffer_pool_size = <80% of RAM>G
innodb_use_fdatasync = ON
innodb_numa_interleave = ON
sql_generate_invisible_primary_key = ON
binlog_expire_logs_seconds = 604800
binlog_expire_logs_auto_purge = ON
gtid_mode = ON
enforce_gtid_consistency = ON
server_id = <node IP as a 32-bit number, e.g. 192.168.42.117 -> 3232246389>

[mysqldump]
set-gtid-purged = OFF
```

It then restarts MySQL and creates the cluster admin user (`ALL PRIVILEGES ... WITH GRANT OPTION`) with binary logging off for that session, so the nodes carry no errant GTIDs.

**04-mysql-create-innodb-cluster (master only)** — one MySQL Shell script that runs `dba.configureInstance` on every node, creates the cluster (or reuses it), adds the two secondaries with clone recovery, creates or updates the MySQL Router account (default name `routeruser`, asked in step 2) and prints `cluster.status()`. Re-running it keeps the existing cluster and members.

## After the deployment

Check the cluster:

```bash
mysqlsh clusterAdmin@<master-ip> -- cluster status
```

Create the Morpheus database with the character set and collation Morpheus requires:

```sql
CREATE DATABASE morpheus CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
```

In a distributed (HA) Morpheus installation, install MySQL Router on **every Morpheus application node** and bootstrap it there, then point each node's `morpheus.rb` at the local Router (`mysql['host'] = {'127.0.0.1' => 6446}`):

```bash
mysqlrouter --bootstrap <router-user>@<master-ip>:3306 --user=mysqlrouter
```

Ports between the nodes: 3306 (classic), 33060 (X protocol), 33061 (Group Replication).

## Re-running parts of the playbook

A change to `innodb-mysqld.cnf` restarts MySQL on all three nodes at the same time. On a running cluster, apply such changes one node at a time.

Each role has a tag: `os`, `install`, `configure`, `cluster`.

```bash
cd playbooks
ansible-playbook -i inventory.ini mysql-innodb.yml --tags cluster --extra-vars @extra_vars.json
```

`extra_vars.json` needs the keys the script writes in step 5 (see `run_playbook()` in the script).

## Files created at runtime

| File | Purpose |
|------|---------|
| `cluster_config.json` (0600) | Saved answers; passwords only if you chose to save them |
| `playbooks/inventory.ini` (0600) | Ansible inventory, may contain the SSH/sudo password |
| `cluster_setup.log` | Full Ansible output |
| `cluster_setup_report.txt` | Summary |

## Notes

- `server_id` is derived from the full node IP, so it stays unique across subnets and ClusterSet sites. A node that already has a `server_id` in `innodb-mysqld.cnf` keeps it on a re-run, because changing it on a cluster member breaks recovery.
- Ubuntu 25.10 and later use `sudo-rs` as `sudo`, which Ansible's privilege escalation does not get through. When `sudo` fails in step 3 and `/usr/bin/sudo.ws` (the classic sudo) exists, the script uses it for Ansible only (`ansible_become_exe` in the inventory); the system's `sudo` is not changed.
- The cluster admin user has full privileges from any host (`'%'`). This is deliberate: MySQL Shell must reach the nodes from the other ClusterSet site, which sits in a different subnet.

## License

MIT License

Copyright (c) 2026 Emre Baykal

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
