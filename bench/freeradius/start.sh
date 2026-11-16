#!/bin/sh
# FreeRADIUS 3.2 for the benchmark. MODE: default (shipped site + SQL module),
# minimal-files, minimal-sql. The SQL pool keeps FreeRADIUS' default (tied to the
# thread pool, up to 32): rlm_sql fails instead of waiting when all connections are busy.
set -e
R=/etc/freeradius
cp /bench/freeradius/clients.conf $R/clients.conf
cp /bench/freeradius/users $R/mods-config/files/authorize
sed -e 's/dialect = "sqlite"/dialect = "postgresql"/' \
    -e 's/driver = "rlm_sql_null"/driver = "rlm_sql_${dialect}"/' \
    -e 's/^\(\s*\)radius_db = "radius"/\1server = "10.214.0.40"\n\1port = 5432\n\1login = "postgres"\n\1password = "bench"\n\1radius_db = "radius"/' \
    $R/mods-available/sql > $R/mods-enabled/sql
case "$MODE" in
  default) ;;  # the shipped default site, unchanged (with the SQL module enabled)
  minimal-files) rm -f $R/sites-enabled/* $R/mods-enabled/eap; cp /bench/freeradius/minimal-files $R/sites-enabled/default ;;
  minimal-sql)   rm -f $R/sites-enabled/* $R/mods-enabled/eap; cp /bench/freeradius/minimal-sql $R/sites-enabled/default ;;
esac
exec freeradius -f -l stdout
