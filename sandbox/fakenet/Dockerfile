FROM python:3.10-slim

WORKDIR /app

COPY server.py .

RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*

CMD ["python3", "server.py"]
