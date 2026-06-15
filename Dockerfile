# syntax=docker/dockerfile:1
# ---------- builder ----------
FROM python:3.12-slim AS builder

WORKDIR /build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir build && python -m build --wheel

# ---------- runtime ----------
FROM python:3.12-slim AS runtime

# Create an unprivileged user to run the tool.
RUN groupadd --gid 10001 irc \
    && useradd --uid 10001 --gid irc --no-create-home --shell /usr/sbin/nologin irc

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY --from=builder /build/dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl

# Work on read-only evidence mounted at /data.
WORKDIR /data
USER irc

ENTRYPOINT ["ir-commander"]
CMD ["--help"]
