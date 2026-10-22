# Oneglass: the locked dependencies only (no dev tools), run as a non-root user.
#   docker build -t oneglass .
# compose.yaml runs it on the demo data; docs/deploy.md shows it with a real config.

FROM python:3.12.15-slim-trixie AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.5 /uv /uvx /bin/
# The image's own Python in both stages. Bytecode now, so the running container writes nothing.
ENV UV_PYTHON_DOWNLOADS=0 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
# Dependencies first: they change less often than the code, so this layer is reused
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-dev --no-install-project --no-editable
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# Not editable: the virtual environment then works without the source tree
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

FROM python:3.12.15-slim-trixie
RUN groupadd --system --gid 999 oneglass \
    && useradd --system --gid 999 --uid 999 --no-create-home --shell /usr/sbin/nologin oneglass
# The same path as in the builder: the scripts in .venv/bin point at it
COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER oneglass
EXPOSE 8080
# The slim image has no curl: Python asks the web view itself
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=4)"]
ENTRYPOINT ["oneglass"]
CMD ["serve", "--host", "0.0.0.0", "--config", "/etc/oneglass/oneglass.yaml"]
