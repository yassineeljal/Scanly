# ProFTPD 1.3.5a from Ubuntu 16.04: old on purpose, for scan demos only.
FROM ubuntu:16.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends proftpd-basic \
 && rm -rf /var/lib/apt/lists/*
EXPOSE 21
CMD ["proftpd", "--nodaemon"]
