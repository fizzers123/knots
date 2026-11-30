"""HTTP routes of the evidence and the point in time. Paths, operation ids and models come
from the contract (``vibesoar_contracts.routes``, tag ``config``)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from knots.repository import LocalGitRepository

from vibesoar_api.config.settings import (
    ConfigApiSettings,
    get_config_settings,
    get_content_repository,
)
from vibesoar_api.config_evidence import page, service
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.config import (
    ConfigAsOf,
    ConfigAsOfQuery,
    ConfigDomainId,
    ConfigEvidence,
    ConfigEvidenceExportFormat,
    ConfigEvidenceExportQuery,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

SettingsDep = Annotated[ConfigApiSettings, Depends(get_config_settings)]
RepositoryDep = Annotated[LocalGitRepository, Depends(get_content_repository)]
DomainPath = Annotated[ConfigDomainId, Path(alias="domain")]
VersionPath = Annotated[int, Path(alias="version", ge=1)]

MEDIA_TYPES: dict[ConfigEvidenceExportFormat, str] = {
    ConfigEvidenceExportFormat.JSON: "application/json",
    ConfigEvidenceExportFormat.MARKDOWN: "text/markdown; charset=utf-8",
    ConfigEvidenceExportFormat.HTML: "text/html; charset=utf-8",
}
EXTENSIONS: dict[ConfigEvidenceExportFormat, str] = {
    ConfigEvidenceExportFormat.JSON: "json",
    ConfigEvidenceExportFormat.MARKDOWN: "md",
    ConfigEvidenceExportFormat.HTML: "html",
}


@contract_route(router, "getConfigEvidence")
async def get_config_evidence(
    domain: DomainPath,
    version: VersionPath,
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConfigEvidence:
    found, _ = await service.read_evidence(
        session, principal, settings, domain, version, repository, now, request
    )
    return found


@contract_route(router, "exportConfigEvidence")
async def export_config_evidence(
    domain: DomainPath,
    version: VersionPath,
    query: Annotated[ConfigEvidenceExportQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> Response:
    found, _ = await service.read_evidence(
        session, principal, settings, domain, version, repository, now, request, query.format
    )
    if query.format is ConfigEvidenceExportFormat.JSON:
        content = found.model_dump_json(indent=2) + "\n"
    elif query.format is ConfigEvidenceExportFormat.MARKDOWN:
        content = page.markdown(found)
    else:
        content = page.page(found)
    name = f"{domain.value}-v{version}-evidence.{EXTENSIONS[query.format]}"
    disposition = "inline" if query.format is ConfigEvidenceExportFormat.HTML else "attachment"
    return Response(
        content=content,
        media_type=MEDIA_TYPES[query.format],
        headers={"Content-Disposition": f'{disposition}; filename="{name}"'},
    )


@contract_route(router, "getConfigAsOf")
async def get_config_as_of(
    domain: DomainPath,
    query: Annotated[ConfigAsOfQuery, Query()],
    request: Request,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
) -> ConfigAsOf:
    return await service.read_as_of(session, principal, domain, query, now, request)
