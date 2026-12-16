FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
RUN apt-get update \
    && apt-get install -y --only-upgrade --no-install-recommends \
        libpam0g libpam-modules-bin libpam-modules libpam-runtime libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app/secure_rendezvous
COPY secure_transport_common /app/secure_transport_common
COPY secure_rendezvous/store.py secure_rendezvous/protocol.py secure_rendezvous/listener.py secure_rendezvous/server.py ./
RUN mkdir -p /data && chown 65532:65532 /data
USER 65532:65532
EXPOSE 9443
ENTRYPOINT ["python", "server.py", "--store", "/data/rendezvous.sqlite3"]
CMD ["serve", "--host", "0.0.0.0", "--port", "9443", "--certificate", "/run/secrets/certificate.pem", "--key", "/run/secrets/key.pem"]
