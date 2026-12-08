FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY examples ./examples
RUN pip install --no-cache-dir . \
    && useradd --create-home sentinel \
    && mkdir -p /data && chown sentinel:sentinel /data
USER sentinel
VOLUME ["/data"]
ENTRYPOINT ["sentinel"]
CMD ["--help"]
