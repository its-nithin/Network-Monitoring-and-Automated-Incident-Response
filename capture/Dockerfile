# One image for two services with very different rights: `tap` records, `analyze` reads.
FROM alpine:3.25.1
# The packaged dumpcap carries file capabilities that a container without NET_ADMIN may
# not start. A plain copy has none, and uses only the NET_RAW that compose.yaml grants.
# upgrade: security fixes that are newer than the base image.
RUN apk upgrade --no-cache && apk add --no-cache tshark && cp /usr/bin/dumpcap /usr/local/bin/dumpcap
# The tap writes the ring as root, and the analyzer's group may read it.
RUN install -d -m 2750 -o root -g 10001 /ring && install -d -o 10001 -g 10001 /captures
COPY --chmod=755 tap.sh /usr/local/bin/tap
COPY --chmod=755 analyze.sh /usr/local/bin/analyze
