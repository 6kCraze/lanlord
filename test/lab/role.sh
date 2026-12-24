#!/bin/sh
# Starts the services for one lab device, then stays in the foreground.
set -eu
case "$1" in
  gateway)
    printf 'events{}\nhttp{server{listen 80;location /{return 200 "<title>Router login</title>";add_header Content-Type text/html;}}}\n' > /srv/n.conf
    exec nginx -c /srv/n.conf -g 'daemon off;' ;;
  nas)
    printf 'events{}\nhttp{server{listen 443 ssl;ssl_certificate /srv/cert.pem;ssl_certificate_key /srv/key.pem;location /{return 200 "<title>NAS</title>";add_header Content-Type text/html;}}}\n' > /srv/n.conf
    /usr/sbin/sshd
    printf 'listen=YES\nlisten_ipv6=NO\nanonymous_enable=NO\nlocal_enable=YES\nseccomp_sandbox=NO\nbackground=YES\n' > /etc/vsftpd/vsftpd.conf
    vsftpd /etc/vsftpd/vsftpd.conf &
    exec nginx -c /srv/n.conf -g 'daemon off;' ;;
  legacy)   /usr/sbin/sshd -p 2222; exec telnetd -F -p 23 -l /bin/false ;;
  quiet)    exec sleep infinity ;;                       # up, every port closed
  stealth)  iptables -A INPUT -j DROP; exec sleep infinity ;;  # answers ARP only
  oddities) exec oddities ;;
  shell)    exec sleep infinity ;;                       # where the scanners run
esac
