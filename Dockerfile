# docker run --rm -v "$PWD:/src" ghcr.io/kenguvagandhi/cloudpath scan /src
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[scanners]" && useradd --create-home cloudpath

USER cloudpath
WORKDIR /src
ENTRYPOINT ["cloudpath"]
CMD ["scan", "/src", "--no-open", "--output", "/src/cloudpath-report"]
