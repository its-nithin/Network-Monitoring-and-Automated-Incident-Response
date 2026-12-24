FROM ghcr.io/astral-sh/uv:0.11.3 AS uv

FROM python:3.13.18-slim-trixie AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13.18-slim-trixie
# upgrade: security fixes that are newer than the base image. ssh runs the automated repairs.
RUN apt-get update -qq && apt-get upgrade -qq && apt-get install -qq --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 netmon && install -d -o netmon /data /captures
COPY --from=build /app/.venv /app/.venv
USER netmon
EXPOSE 8000 5514/udp
CMD ["/app/.venv/bin/uvicorn", "--factory", "netmon_engine.app:create_app_from_env", "--host", "0.0.0.0", "--port", "8000"]
