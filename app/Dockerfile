# A deliberately ordinary image: no USER line, so it runs as root unless the pod says otherwise.
FROM alpine:3.23
RUN apk add --no-cache curl busybox-extras
RUN mkdir -p /srv/www && echo ok > /srv/www/index.html
EXPOSE 8080
CMD ["httpd", "-f", "-p", "8080", "-h", "/srv/www"]
