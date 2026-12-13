ARG IMAGE_PREFIX=docker.io/library
FROM ${IMAGE_PREFIX}/python:3.12-slim
RUN command -v openssl || (apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*)
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY sql/ ./sql/
RUN install -d -m 700 -o 65534 -g 65534 /app/certdesk_data /run/remote-cas /run/ca-tls
USER 65534:65534
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
