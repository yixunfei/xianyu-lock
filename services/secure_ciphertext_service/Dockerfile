FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
RUN apt-get update \
    && apt-get install -y --only-upgrade --no-install-recommends \
        libpam0g libpam-modules-bin libpam-modules libpam-runtime libzstd1 zlib1g \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app/secure_ciphertext_service
COPY secure_transport_common /app/secure_transport_common
COPY secure_ciphertext_service/online_card_store.py secure_ciphertext_service/online_card_work.py secure_ciphertext_service/online_card_protocol.py secure_ciphertext_service/store.py secure_ciphertext_service/protocol.py secure_ciphertext_service/attachments.py secure_ciphertext_service/listener.py secure_ciphertext_service/relay_store.py secure_ciphertext_service/relay_cli.py secure_ciphertext_service/server.py secure_ciphertext_service/entrypoint.py ./
RUN mkdir -p /data && chown 65532:65532 /data
USER 65532:65532
EXPOSE 8443
# The entrypoint bootstraps one bounded smoke capability into the mounted
# store (disable with BOOTSTRAP_PROVISION=0), then execs the real server.
ENTRYPOINT ["python", "entrypoint.py"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8443", "--certificate", "/run/secrets/certificate.pem", "--key", "/run/secrets/key.pem"]
