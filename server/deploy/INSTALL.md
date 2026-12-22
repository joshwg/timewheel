# Installing Timewheel on a Linux server

Built by `./build.sh [amd64|arm64]` at the repo root into
`dist/timewheel-VERSION-linux-ARCH.tar.gz`, which holds the binary and these files.

| What | Where | Why |
|---|---|---|
| Binary (pages built in) | `/var/lib/timewheel/server/timewheel` | owned by root; read-only to the service |
| Android app to offer (optional) | `/var/lib/timewheel/app/timewheel-X.Y.Z.apk` | owned by root; public at `/app/timewheel.apk` |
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
sudo systemctl stop timewheel
sudo ./update-db.sh
sudo install -o root -g root -m 0755 timewheel /var/lib/timewheel/server/
sudo systemctl start timewheel
curl -s https://timewheel.example.com/api/v1/health
```

The server never changes an existing database's layout: it refuses to start on
an old one until `update-db.sh` has been run. The script needs the `sqlite3`
program (3.35 or later). It backs the database up beside itself
(`timewheel.db.vN-DATE.bak`), makes all its changes or none, and does nothing
when there is nothing to update. Go on only if it says `updated` or
`already up to date`. The backups are full copies: delete old ones when you no
longer need them.

To go back: stop the server, put the backup back in place of `timewheel.db`
(owner `timewheel`, mode 0600, with any `timewheel.db-wal` and `-shm` files
removed), install the old binary and start it. Anything recorded since the
update is lost.

## Offer the Android app

Phones on an older version then get an **Update app** button, and the Account
page a download link. Anyone with the address can download it. iPhones update
through TestFlight.

For each app release, before upgrading the server (so the phones' one notice
has the button):

1. On your computer, raise `VERSION`, run `app/build.sh --android`, and
   download the APK from the build's expo.dev page.
2. Run `app/publish-apk.sh downloaded.apk`. It checks that the APK is
   Timewheel, is this `VERSION`, is newer than the last release and is signed
   with your key. It records the SHA-256 in `app/releases.txt` (commit that)
   and leaves `dist/timewheel-X.Y.Z.apk`.
3. Copy that file to the server and install it:

   ```bash
   sudo install -d -o root -g root -m 0755 /var/lib/timewheel/app
   sudo install -o root -g root -m 0644 timewheel-X.Y.Z.apk /var/lib/timewheel/app/
   ```
4. In `/etc/timewheel/timewheel.env`, set `TIMEWHEEL_APP_DIR=/var/lib/timewheel/app`
   and `TIMEWHEEL_APP_SHA256=` to the SHA-256 the script printed. Then
   `sudo systemctl restart timewheel`.
5. Check: `sudo journalctl -u timewheel | grep 'android app' | tail -3` says
   `offering timewheel-X.Y.Z.apk`.

The server hands out only a file with that SHA-256. Until step 4 it goes on
offering the previous release. The setting is out of the service's own reach
(it can't see `/etc/timewheel` or write the app directory), so taking over
the service isn't enough to change the file it offers.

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
