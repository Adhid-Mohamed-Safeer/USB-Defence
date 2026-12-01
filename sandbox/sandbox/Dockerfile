FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install monitoring + analysis tools
RUN apt update && apt install -y \
    python3 python3-pip \
    strace tcpdump net-tools \
    inotify-tools auditd cron \
    curl wget procps lsof \
    dnsutils iproute2

# Install crypto lib for ransomware simulator
RUN pip3 install cryptography

# Create directories
RUN mkdir /logs /analyse
WORKDIR /root

# Copy automation scripts
COPY entrypoint.sh /entrypoint.sh
COPY run_analysis.sh /run_analysis.sh

RUN chmod +x /entrypoint.sh /run_analysis.sh

ENTRYPOINT ["/entrypoint.sh"]
