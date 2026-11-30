# API, worker and the demo mock world share one image; docker-compose picks the command.
# EXTERNAL(Docker legacy builder): CI and the kernel bench build this image with plain docker build, which on a host without buildx takes no COPY --chmod, so every copied file and tree is normalised by chmod -R u=rwX,go=rX in a build stage and taken with COPY --from
FROM python:3.13.18-slim-trixie AS context
COPY pyproject.toml uv.lock .python-version /context/
COPY apps/api /context/apps/api
COPY apps/worker /context/apps/worker
COPY apps/mockworld /context/apps/mockworld
COPY packages /context/packages
COPY connectors /context/connectors
COPY capabilities /context/capabilities
RUN chmod -R u=rwX,go=rX /context

FROM python:3.13.18-slim-trixie AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.1 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3.13 \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src
COPY --from=context /context/pyproject.toml /context/uv.lock /context/.python-version ./
COPY --from=context /context/apps/api apps/api
COPY --from=context /context/apps/worker apps/worker
COPY --from=context /context/apps/mockworld apps/mockworld
COPY --from=context /context/packages packages
# LAYERS L11: the Databricks layer backend (packages/layers-databricks) is only in the image
# variant <tag>-lakehouse, built with KNOTS_LAKEHOUSE=1. The default and the air-gapped
# images carry no lakehouse code: the package is left out of the environment. The repository
# lint (packages/lint, AN-075) is a development tool and is left out of every variant.
ARG KNOTS_LAKEHOUSE=0
RUN if [ "$KNOTS_LAKEHOUSE" = "1" ]; then \
        uv sync --locked --all-packages --no-dev --group lakehouse --no-editable \
            --no-install-package vibesoar-lint; \
    else \
        uv sync --locked --all-packages --no-dev --no-editable \
            --no-install-package vibesoar-layers-databricks --no-install-package vibesoar-lint; \
    fi

FROM python:3.13.18-slim-trixie
# git for the flow repository (KN-014: the sync reads commits, runs check out versions).
# The version is pinned by the distro release (Debian trixie); no recommended packages.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --no-create-home vibesoar
COPY --from=build /app/.venv /app/.venv
# The shipped baseline connector definitions (ADR 0018, CN-013): the API activates them as
# version 1 on a fresh database, every process replays a baseline version's tests from
# them at load (CN-021), and the mock world's admin builds its TEST tenants' products from
# them. Read only, owned by root.
COPY --from=context /context/connectors /app/connectors
# The shipped notebooks (ADR 0021, NB-060): the API activates the request notebooks as
# version 1 on a fresh database, the loaders and the mock world's TEST tenants read the
# baseline from them. Read only, owned by root.
COPY --from=context /context/capabilities /app/capabilities
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIBESOAR_CONNECTOR_BASELINE_DIR=/app/connectors \
    VIBESOAR_NOTEBOOKS_BASELINE_DIR=/app/capabilities
WORKDIR /app
USER 10001
EXPOSE 8000 8001 8010
CMD ["python", "-m", "vibesoar_api"]
