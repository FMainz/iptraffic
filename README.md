# IPTraffic v0.8.5-beta

IPTraffic tracks traffic by client IP address on IPFire. Open **Status → IPTraffic** to manage clients and view hourly, daily, weekly, monthly or yearly graphs. Select **All** to compare them.

[Download IPTraffic-0.8.5-beta.tar.gz](./IPTraffic-0.8.5-beta.tar.gz)

This beta restores the menu label on gettext-based IPFire systems, includes German and English labels and switches graphs without reloading the page. An existing installation was updated on IPFire. Fresh installation and removal were tested in a staging directory only.

## Install or update

Requires IPFire with Perl DBI, DBD::SQLite, CGI::Carp and RRDs. Copy the archive to /tmp on IPFire. As root, extract it into a fresh directory.

```bash
work=$(mktemp -d /tmp/iptraffic.XXXXXXXX) &&
tar -xzf /tmp/IPTraffic-0.8.5-beta.tar.gz -C "$work" &&
cd "$work/iptraffic"
```

For an existing installation with a database, run `./install update`. For a new installation, run `./install install`. The installer links /etc/fcron.minutely/update-iptraffic to /usr/local/bin/iptraffic.pl.

Existing program files are backed up under /var/ipfire/iptraffic-backup.XXXXXXXX. Back up /var/log/iptraffic/iptraffic.db and /var/log/rrd/iptraffic/ separately before upgrading. No automatic restore is provided.

## Removal and limitations

Run `./install uninstall` from the extracted directory. This removes program files and the cron link. It retains the database, RRD files and firewall rules. Review remaining rules separately.

The default RRD archives retain up to 146 days. The yearly graph only shows available history. SQLite remains in use for client records and totals.
