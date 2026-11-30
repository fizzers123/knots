"""CMDB kinds (read only, today a ServiceNow-style CMDB): business services, their
instances and the hosts, paged. Params models moved verbatim from
``vibesoar_connectors_mock.servicenow_cmdb``. The records keep the table API's snake_case
field names.
"""

from pydantic import Field

from vibesoar_connector_sdk.kinds.base import QueryKind, QueryParams, SnakeResultItem
from vibesoar_contracts.base import JsonValue

PAGE_LIMIT = 200


class PageQuery(QueryParams):
    offset: int = Field(default=0, ge=0, le=100_000)
    limit: int = Field(default=100, ge=1, le=PAGE_LIMIT)


class ServicesQuery(PageQuery):
    number: str | None = Field(default=None, pattern=r"^AA-[0-9]{4}$")


class InstancesQuery(PageQuery):
    service: str | None = Field(default=None, pattern=r"^AA-[0-9]{4}$")


class HostsQuery(PageQuery):
    name: str | None = Field(
        default=None, min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.-]+$"
    )
    service_instance: str | None = Field(default=None, pattern=r"^AT-[0-9]{4}$")


class Service(SnakeResultItem):
    """``services``."""

    number: str
    name: str
    owned_by: JsonValue = None
    u_business_unit: str | None = None


class ServiceInstance(SnakeResultItem):
    """``service_instances``."""

    number: str
    name: str
    service: str
    environment: str | None = None


class CmdbHost(SnakeResultItem):
    """``hosts``."""

    name: str
    u_service_instance: str
    fqdn: str | None = None
    ip_address: str | None = None


SERVICES = QueryKind(
    namespace="cmdb", name="services", params_model=ServicesQuery, result_model=Service
)
SERVICE_INSTANCES = QueryKind(
    namespace="cmdb",
    name="service_instances",
    params_model=InstancesQuery,
    result_model=ServiceInstance,
)
HOSTS = QueryKind(namespace="cmdb", name="hosts", params_model=HostsQuery, result_model=CmdbHost)

QUERIES = (SERVICES, SERVICE_INSTANCES, HOSTS)
