FROM ubuntu:22.04

RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    dnsmasq \
    apache2 \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install flask requests

WORKDIR /fakenet

COPY server.py /fakenet/server.py

ENTRYPOINT ["python3", "/fakenet/server.py"]
