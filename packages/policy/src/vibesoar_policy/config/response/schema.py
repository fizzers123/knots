"""The schema of one ``response`` document, strict and camelCase (as ``config.schema``).

``config/response/<playbook-id>.yaml``::

    schemaVersion: 1
    playbookId: credential-stealer-response
    playbookVersion: 1
    values:
      isolationType: Full
      iocExpirationDays: 90

Unknown keys are refused. A value is a string, an integer, a boolean or a list of those;
whether it fits the playbook's own schema is the worker's check before a run starts.
"""

from typing import Annotated

from pydantic import Field, StringConstraints

from vibesoar_contracts.ids import FieldName, Slug
from vibesoar_policy.config.response.vocabulary import MAX_ITEMS, MAX_TEXT, MAX_VALUES
from vibesoar_policy.config.schema import DocumentModel

_LINE = r"^[^\x00-\x1f\x7f]*$"
Text = Annotated[str, StringConstraints(max_length=MAX_TEXT, pattern=_LINE)]
Scalar = bool | int | Text
Value = Scalar | Annotated[list[Scalar], Field(max_length=MAX_ITEMS)]


class PlaybookValuesDocument(DocumentModel):
    schema_version: int
    playbook_id: Slug
    playbook_version: int = Field(ge=1)
    values: dict[FieldName, Value] = Field(default_factory=dict, max_length=MAX_VALUES)
