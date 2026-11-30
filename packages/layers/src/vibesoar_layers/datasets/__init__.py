"""The Silver and Gold record stores (``silver_records``, ``gold_records``; ND10, ND11,
NB-013): strict writers per notebook version and typed readers per capability. See
``README.md`` in this folder."""

from vibesoar_layers.datasets.reader import (
    Change,
    ChangeCursor,
    ChangePage,
    DatasetReader,
    PageCursor,
    RecordPage,
    StoredRecord,
)
from vibesoar_layers.datasets.records import (
    MAX_KEY_CHARS,
    MAX_RECORD_BYTES,
    DatasetRefusedError,
    DatasetTarget,
    RecordRefusal,
    ValidRecord,
    resolve,
    source_datasets,
    validate,
)
from vibesoar_layers.datasets.writer import (
    PreparedRecord,
    RecordWrite,
    RecordWriter,
    RecordWriteReport,
    Refused,
)

__all__ = [
    "MAX_KEY_CHARS",
    "MAX_RECORD_BYTES",
    "Change",
    "ChangeCursor",
    "ChangePage",
    "DatasetReader",
    "DatasetRefusedError",
    "DatasetTarget",
    "PageCursor",
    "PreparedRecord",
    "RecordPage",
    "RecordRefusal",
    "RecordWrite",
    "RecordWriteReport",
    "RecordWriter",
    "Refused",
    "StoredRecord",
    "ValidRecord",
    "resolve",
    "source_datasets",
    "validate",
]
