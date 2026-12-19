# Installing Timewheel on a Linux server

Built by `./build.sh [amd64|arm64]` at the repo root into
`dist/timewheel-VERSION-linux-ARCH.tar.gz`, which holds the binary and these files.

| What | Where | Why |
|---|---|---|
| Binary (pages built in) | `/var/lib/timewheel/server/timewheel` | owned by root; read-only to the service |
| Database | `/var/lib/timewheel/data/timewheel.db` | systemd `StateDirectory`, user `timewheel`, mode 0700 |
| Settings and secrets | `/etc/timewheel/timewheel.env` | root, mode 0600, read by systemd |

The service runs as the `timewheel` system user, and the data directory is
the only place it can write (see the comments in `timewheel.service`).

Apache only proxies to `127.0.0.1:7001`; it has no document root, so nothing
on disk is reachable from the web. The server refuses to start with its data
directory inside its own directory.

## First install

```bash
tar xzf timewheel-*.tar.gz && cd timewheel-*/
sudo useradd --system --no-create-home --home-dir /var/lib/timewheel/data \
  --shell /usr/sbin/nologin timewheel           # the service runs as this user
sudo install -d -o root -g root -m 0755 /var/lib/timewheel /var/lib/timewheel/server
sudo install -o root -g root -m 0755 timewheel /var/lib/timewheel/server/
sudo install -d -m 0755 /etc/timewheel
sudo install -m 0600 timewheel.env.example /etc/timewheel/timewheel.env
sudo nano /etc/timewheel/timewheel.env           # Resend key, sender, base URL; tunables
sudo cp timewheel.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now timewheel

# first administrator: root reads the settings, the program runs as timewheel
sudo bash -c 'set -a; . /etc/timewheel/timewheel.env; set +a;
  exec runuser -u timewheel -- /var/lib/timewheel/server/timewheel -create-admin NAME'

sudo cp timewheel-apache.conf /etc/apache2/sites-available/timewheel.conf   # set ServerName
sudo a2enmod proxy proxy_http headers && sudo a2ensite timewheel && sudo systemctl reload apache2
sudo certbot --apache -d timewheel.example.com
```

## Upgrade

```bash
sudo install -o root -g root -m 0755 timewheel /var/lib/timewheel/server/ && sudo systemctl restart timewheel
curl -s https://timewheel.example.com/api/v1/health
```

The database updates its own schema on start. A database from before 0.2.3 is refused: open it once with 0.2.3 first. Back it up with
`sudo sqlite3 /var/lib/timewheel/data/timewheel.db ".backup /root/timewheel-$(date +%F).db"`.

## Check that only the data directory is writable

Run as `timewheel` inside the running service's own mount namespace, so this
tests the real sandbox. Only the data directory should say writable.

```bash
PID=$(systemctl show -p MainPID --value timewheel)
sudo nsenter -t "$PID" -m -S "$(id -u timewheel)" -G "$(id -g timewheel)" sh -c '
  for d in /var/lib/timewheel/data /var/lib/timewheel/server /var/lib/timewheel \
           /etc /etc/timewheel /tmp /var/tmp /dev/shm /home /root; do
    if touch "$d/.w" 2>/dev/null; then echo "writable:  $d"; rm -f "$d/.w"
    else echo "read-only: $d"; fi
  done'
sudo systemd-analyze security timewheel | tail -1   # overall exposure score
```
