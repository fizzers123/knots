# KNOTS authoring container (KN-031, ADR 0011): JupyterLab, the KNOTS SDK and the
# in-process flow test, for platform admins writing flows on synthetic data. Local only;
# never part of the product or of the compose profile "full". Built by `make notebooks`
# (infra/notebooks/run.sh) from a context with these files and the wheelhouse in wheels/:
#   docker build --network=none -t knots-notebooks:dev var/notebooks/build
# Every package comes from the wheelhouse (hashes checked against requirements.txt); the
# build has no network (NFR-01, NFR-10). The wheels stay in the first stage.
# EXTERNAL(Docker legacy builder): plain docker build on a host without buildx takes no COPY --chmod, so every copied file and tree is normalised by chmod -R u=rwX,go=rX in a build stage and taken with COPY --from
FROM python:3.13.18-slim-trixie AS context
COPY requirements.txt jupyter_server_config.py ipython_kernel_config.py authoring.py flow_test.py /context/
RUN chmod -R u=rwX,go=rX /context

FROM python:3.13.18-slim-trixie AS install
COPY --from=context /context/requirements.txt /opt/knots/requirements.txt
COPY wheels /wheels
RUN chmod -R u=rwX,go=rX /wheels \
    && python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check --no-index \
        --find-links /wheels --only-binary=:all: --require-hashes \
        --requirement /opt/knots/requirements.txt \
    && /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check --no-index \
        --find-links /wheels --no-deps vibesoar-knots-sdk==0.1.0

FROM python:3.13.18-slim-trixie
COPY --from=install /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp/home \
    JUPYTER_RUNTIME_DIR=/tmp/jupyter-runtime \
    KNOTS_SAMPLES=/home/knots/work/samples

COPY --from=context /context/jupyter_server_config.py /etc/jupyter/jupyter_server_config.py
COPY --from=context /context/ipython_kernel_config.py /etc/ipython/ipython_kernel_config.py
COPY --from=context /context/authoring.py /context/flow_test.py /opt/knots/
RUN printf '#!/bin/sh\nexec python -I /opt/knots/flow_test.py "$@"\n' > /usr/local/bin/flow-test \
    && chmod 0755 /usr/local/bin/flow-test \
    && mkdir -p /home/knots/work \
    && chmod 0755 /home/knots /home/knots/work

WORKDIR /home/knots/work
EXPOSE 8888
# run.sh starts it as the host user, read only, with /tmp as tmpfs.
CMD ["jupyter", "lab"]
