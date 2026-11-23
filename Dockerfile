FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY padam_shield_mcp ./padam_shield_mcp

RUN pip install --no-cache-dir --no-deps .

USER nobody

ENTRYPOINT ["padam-shield-mcp"]
