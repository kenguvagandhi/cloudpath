# docker run --rm -v "$PWD:/src" ghcr.io/kenguvagandhi/cloudpath scan /src
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# Checkov gets its own environment: its dependencies clash with cloudpath's.
RUN python -m venv /opt/checkov && /opt/checkov/bin/pip install checkov \
 && pip install . && useradd --create-home cloudpath
ENV PATH="${PATH}:/opt/checkov/bin"

USER cloudpath
WORKDIR /src
ENTRYPOINT ["cloudpath"]
CMD ["scan", "/src", "--no-open", "--output", "/src/cloudpath-report"]
