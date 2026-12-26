FROM alpine:3.23
RUN apk add --no-cache curl iproute2 iptables nginx tinyproxy wireguard-tools-wg-quick
COPY prepare-keys run-server run-client /usr/local/bin/
COPY gateway.conf /etc/nginx/gateway.conf
COPY tinyproxy.conf allowed-hosts /etc/tinyproxy/
