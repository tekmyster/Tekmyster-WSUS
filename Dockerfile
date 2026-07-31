FROM python:3.13-slim

LABEL org.opencontainers.image.title="Tekmyster WSUS" \
      org.opencontainers.image.description="Windows-compatible WSUS server written in Python for non-Windows server platforms" \
      org.opencontainers.image.version="0.9.0-beta.4" \
      org.opencontainers.image.vendor="Tekmyster"

WORKDIR /app
RUN apt-get update \
    && apt-get install --no-install-recommends --yes cabextract \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 wsus-research \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin wsus-research
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --requirement /app/requirements.txt
COPY --chown=10001:10001 . /app
RUN mkdir -p /app/data /app/content /app/certs \
    && chown -R 10001:10001 /app/data /app/content /app/certs

ENV WSUS_RESEARCH_HOST=0.0.0.0
ENV WSUS_RESEARCH_PORT=8443
ENV WSUS_RESEARCH_CONTENT_DIR=/app/content

EXPOSE 8443
EXPOSE 8444
USER 10001:10001
CMD ["python", "-m", "wsus_research_server"]
