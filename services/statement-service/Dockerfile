# PHP 8.5.12+ fixes PHP2Shell (CVE-2026-109618, CVE-2026-109619).
FROM php:8.5.13-apache-bookworm

COPY conf/php-hardened.ini /usr/local/etc/php/conf.d/zz-statement-hardening.ini
COPY conf/ports.conf /etc/apache2/ports.conf
COPY conf/remittance.conf /etc/apache2/sites-available/000-default.conf

WORKDIR /var/www/html
COPY . /var/www/html
RUN mkdir -p /var/www/html/data \
    && chown -R www-data:www-data /var/www/html/data /var/run/apache2 /var/lock/apache2 /var/log/apache2

ENV STATEMENT_RUNTIME_CHECKS=1
USER www-data
EXPOSE 8080
