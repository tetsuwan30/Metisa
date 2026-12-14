# Metisa コンテナ版（認証なし・自分専用）。Apache + CGI で、ロリポップと同じ構成（.htaccess・index.cgi）のまま動かす。
FROM ruby:3.3-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends apache2 tzdata \
 && rm -rf /var/lib/apt/lists/* \
 # index.cgi の1行目（#!/usr/local/bin/ruby2.6）が、そのまま動くようにする
 && ln -s /usr/local/bin/ruby /usr/local/bin/ruby2.6 \
 && a2dismod -f mpm_event mpm_worker >/dev/null \
 && a2enmod mpm_prefork cgi rewrite headers >/dev/null \
 && a2dissite 000-default >/dev/null

COPY container/apache.conf /etc/apache2/sites-available/metisa.conf
RUN a2ensite metisa >/dev/null

COPY . /var/www/html/
COPY container/config.json /var/www/html/config/config.json
COPY container/entrypoint.sh /usr/local/bin/metisa-entrypoint
RUN chmod 755 /usr/local/bin/metisa-entrypoint /var/www/html/index.cgi \
 && rm -rf /var/www/html/container /var/www/html/Dockerfile /var/www/html/docker-compose.yml

ENV TZ=Asia/Tokyo
VOLUME /var/www/html/data
EXPOSE 80
ENTRYPOINT ["metisa-entrypoint"]
