#!/bin/sh
# データ置き場（ボリューム）を用意して、Apache を前面で起動する
set -e
cd /var/www/html
for d in wiki ticket db board feed common; do mkdir -p "data/$d"; done
chown -R www-data:www-data data
chmod 755 data
exec apache2ctl -D FOREGROUND
