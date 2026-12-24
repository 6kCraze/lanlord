# One image, many roles: `run.sh` picks the services each container starts.
FROM alpine:3.22
RUN apk add --no-cache openssh-server vsftpd busybox-extras nginx openssl nmap nmap-scripts iptables iproute2 \
 && ssh-keygen -A \
 && mkdir -p /run/nginx /srv \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=nas.lab.internal -keyout /srv/key.pem -out /srv/cert.pem 2>/dev/null
COPY role.sh /usr/local/bin/role
COPY oddities/oddities /usr/local/bin/oddities
RUN chmod +x /usr/local/bin/role /usr/local/bin/oddities
ENTRYPOINT ["role"]
