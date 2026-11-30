# The editor's egress proxy (NB-075, ADR 0022 E5): egress_proxy.py on the pinned base of the
# editor image (infra/editor/inputs.toml), standard library only, nothing installed.
# Built by infra/editor/egress/build.sh with --network=none.
# EXTERNAL(Docker legacy builder): plain docker build on a host without buildx takes no COPY --chmod, so the copied files are normalised by chmod -R u=rwX,go=rX in a build stage and taken with COPY --from
FROM python:3.13.18-slim-trixie AS context
COPY egress_proxy.py allowlist.toml /context/
RUN chmod -R u=rwX,go=rX /context

FROM python:3.13.18-slim-trixie
COPY --from=context /context/egress_proxy.py /context/allowlist.toml /opt/knots-egress/
RUN useradd --uid 10002 --user-group --no-create-home --shell /usr/sbin/nologin egress \
    && python -I /opt/knots-egress/egress_proxy.py --allowlist /opt/knots-egress/allowlist.toml --check
USER 10002:10002
EXPOSE 3128
ENTRYPOINT ["python", "-I", "/opt/knots-egress/egress_proxy.py", "--allowlist", "/opt/knots-egress/allowlist.toml"]
