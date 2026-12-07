FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends squashfs-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/bomcheck-iot
COPY pyproject.toml README.md LICENSE ./
COPY bomcheck ./bomcheck
RUN pip install --no-cache-dir .
RUN useradd -m bomcheck
USER bomcheck
ENTRYPOINT ["bomcheck"]
