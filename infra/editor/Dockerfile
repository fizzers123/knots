# The notebook editor (NB-073, ADR 0022 E1, E4): code-server with the Jupyter, Python and
# Claude Code extensions, and one kernel spec, "KNOTS sandbox (fixtures)". Built by
# infra/editor/build.sh with --network=none from a context of pinned, verified inputs
# (editor_inputs.py context): nothing is downloaded here (NFR-01, NFR-10).
#   docker build --network=none -t vibesoar-editor:dev var/editor/build
# EXTERNAL(Docker legacy builder): plain docker build on a host without buildx takes no COPY --chmod, so every copied file and tree is normalised by chmod -R u=rwX,go=rX in a build stage, git's executables get chmod 0755 there, and the image takes them with COPY --from
FROM python:3.13.18-slim-trixie AS context
COPY knots_editor /context/knots_editor
COPY claude/knots_claude /context/knots_claude
COPY claude/managed-settings.d/ /context/managed-settings.d/
COPY requirements.txt install-extensions.sh editor_inputs.py code-server-patch.json /context/
COPY settings.json sbom.cdx.json entrypoint.sh /context/
COPY kernel/kernel.json /context/kernel/kernel.json
COPY claude/managed-settings.json claude/editor-settings.json /context/claude/
COPY claude/bin/make /context/claude/bin/make
RUN chmod -R u=rwX,go=rX /context \
    && chmod 0755 /context/install-extensions.sh /context/entrypoint.sh /context/claude/bin/make

FROM python:3.13.18-slim-trixie AS install
COPY --from=context /context/requirements.txt /opt/knots/requirements.txt
COPY wheels /wheels
RUN chmod -R u=rwX,go=rX /wheels
# The kernel's Python: every distribution from the wheelhouse, hashes checked; the SDK
# and the contracts are this workspace's wheels. Not on PATH, so the Python extension
# does not offer it as an interpreter of its own (the kernel spec is the only kernel).
RUN python -m venv /opt/knots/venv \
    && /opt/knots/venv/bin/pip install --no-cache-dir --disable-pip-version-check --no-index \
        --find-links /wheels --only-binary=:all: --require-hashes \
        --requirement /opt/knots/requirements.txt \
    && /opt/knots/venv/bin/pip install --no-cache-dir --disable-pip-version-check --no-index \
        --find-links /wheels --no-deps vibesoar-knots-sdk==0.1.0 vibesoar-contracts==0.1.0 \
    && /opt/knots/venv/bin/python -I -c "import knots.testing, knots.datasets, ipykernel, zmq"
COPY --from=context /context/knots_editor /opt/knots/venv/lib/python3.13/site-packages/knots_editor
COPY --from=context /context/knots_claude /opt/knots/venv/lib/python3.13/site-packages/knots_claude
COPY vendor /vendor
RUN chmod -R u=rwX,go=rX /vendor
# code-server and the extensions, installed from the verified files only (the gallery is
# switched off at run time: EXTENSIONS_GALLERY below). Two extension folders: "extensions"
# with the extensions enabled by default (Jupyter, Python), "extensions-ai" with every
# extension (Claude Code too). The entrypoint chooses one per start, so with the assistant
# off Claude Code is not even loaded (ADR 0022 E5).
# Before anything runs it, the webview resource rewrite (NB-073): every vscode-cdn.net in
# code-server becomes knots.invalid (never resolves), with the files, the replacement
# counts and the resulting SHA-256 of code-server-patch.json, or the build fails.
COPY --from=context /context/install-extensions.sh /context/editor_inputs.py /context/code-server-patch.json /tmp/
RUN mkdir -p /opt/code-server /opt/knots-editor \
    && tar -xzf "/vendor/$(python -I -c 'import json; print(json.load(open("/vendor/manifest.json"))["codeServer"])')" \
        -C /opt/code-server --strip-components=1 \
    && python -I /tmp/editor_inputs.py rewrite /opt/code-server \
    && sh /tmp/install-extensions.sh /opt/knots-editor/extensions \
        $(python -I -c 'import json; print(" ".join(e["file"] for e in json.load(open("/vendor/manifest.json"))["extensions"] if e["enabled"]))') \
    && sh /tmp/install-extensions.sh /opt/knots-editor/extensions-ai \
        $(python -I -c 'import json; print(" ".join(e["file"] for e in json.load(open("/vendor/manifest.json"))["extensions"]))') \
    && rm -rf /tmp/install /tmp/install-extensions.sh /tmp/editor_inputs.py /tmp/code-server-patch.json

FROM python:3.13.18-slim-trixie
COPY --from=install /opt/knots /opt/knots
COPY --from=install /opt/code-server /opt/code-server
COPY --from=install /opt/knots-editor /opt/knots-editor
COPY --from=context /context/kernel/kernel.json /usr/local/share/jupyter/kernels/knots-sandbox/kernel.json
COPY --from=context /context/settings.json /context/sbom.cdx.json /context/entrypoint.sh /opt/knots-editor/
# NB-075 (ADR 0022 E5): Claude Code's managed settings, root-owned and read only, so no
# person can change them; the forceLoginOrgUUID drop-in when the build configured one;
# the person router's editor settings and `make nb-test`.
COPY --from=context /context/claude/managed-settings.json /etc/claude-code/managed-settings.json
COPY --from=context /context/managed-settings.d/ /etc/claude-code/managed-settings.d/
COPY --from=context /context/claude/editor-settings.json /opt/knots-editor/claude/editor-settings.json
COPY --from=context /context/claude/bin/make /opt/knots-editor/claude/bin/make
# The drafts' mount point belongs to the user, so a new volume there does too.
RUN useradd --uid 10001 --user-group --home-dir /home/knots --create-home --shell /bin/sh knots \
    && install -d -o 10001 -g 10001 -m 0700 /home/knots/drafts \
    && chmod 0755 /opt/knots-editor/entrypoint.sh \
    && chmod -R a+rX,go-w /etc/claude-code /opt/knots-editor/claude \
    && chmod 0755 /opt/knots-editor/claude/bin/make \
    && install -d -o 10001 -g 10001 -m 0700 /home/knots/people \
    && python -I -m compileall -q /opt/knots/venv/lib/python3.13/site-packages/knots_editor \
        /opt/knots/venv/lib/python3.13/site-packages/knots_claude
ENV HOME=/home/knots \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EXTENSIONS_GALLERY={} \
    KNOTS_EDITOR_WORKSPACE=/home/knots/drafts
USER 10001:10001
WORKDIR /home/knots
EXPOSE 8080
ENTRYPOINT ["/opt/knots-editor/entrypoint.sh"]
