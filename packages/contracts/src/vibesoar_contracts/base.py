"""Base model for every contract type."""

from typing import Annotated

import pydantic
from pydantic import BaseModel, ConfigDict, WithJsonSchema
from pydantic.alias_generators import to_camel


class ContractModel(BaseModel):
    """camelCase on the wire, snake_case in Python, unknown fields rejected, immutable."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )


JsonValue = Annotated[pydantic.JsonValue, WithJsonSchema({"description": "Any JSON value."})]
"""Any JSON value. Described inline so generated TypeScript uses ``unknown``."""
