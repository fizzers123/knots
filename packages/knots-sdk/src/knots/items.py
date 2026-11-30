"""Read-only values a notebook gets from KNOTS (ADR 0021 section 3, NB-010).

Everything ``knots.fetch`` and ``knots.read`` return is frozen, deeply: a JSON object is
a :class:`FrozenMap`, a JSON array a :class:`FrozenList`, and a sealed item a
:class:`SealedItem` with its ``id`` and ``sha256``. Setting, deleting or appending
raises ``TypeError`` (``AttributeError`` for an attribute), whose message names the
type, never a value. They compare equal to the plain ``dict`` and ``list`` with the same
content, so a test can write ``assert item["data"] == {...}``.

The broker sealed the item before the notebook saw it: what KNOTS keeps does not depend
on the kernel's copy. Freezing makes a notebook's attempt to rewrite an item fail where
it is written, instead of passing a changed copy on. To build a record from an item,
:func:`thaw` gives a plain, mutable copy; the emit calls accept frozen values as they are.

Standard library only: this module is imported inside the sandbox.
"""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, NoReturn

from knots._json import Json, JsonObject

type Frozen = bool | int | float | str | FrozenList | FrozenMap | None
"""A frozen JSON value."""


def _refuse(kind: str) -> NoReturn:
    msg = f"{kind} is read only"
    raise TypeError(msg)


class FrozenMap(Mapping[str, Frozen]):
    """A JSON object that cannot change. ``repr`` shows its size, never its values."""

    __slots__ = ("_data",)
    _data: "MappingProxyType[str, Frozen]"

    def __init__(self, data: Mapping[str, Json | Frozen] | None = None) -> None:
        frozen = {str(k): freeze(v) for k, v in (data or {}).items()}
        object.__setattr__(self, "_data", MappingProxyType(frozen))

    def __getitem__(self, key: str) -> Frozen:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            return dict(self.items()) == dict(other.items())
        return NotImplemented

    def __repr__(self) -> str:
        return f"{type(self).__name__}(fields={len(self._data)})"

    def __setattr__(self, name: str, value: object) -> NoReturn:
        _refuse(type(self).__name__)

    def __delattr__(self, name: str) -> NoReturn:
        _refuse(type(self).__name__)

    def __setitem__(self, key: str, value: object) -> NoReturn:
        _refuse(type(self).__name__)

    def __delitem__(self, key: str) -> NoReturn:
        _refuse(type(self).__name__)

    def __reduce__(self) -> NoReturn:
        _refuse(type(self).__name__)

    def thaw(self) -> JsonObject:
        """A plain, mutable copy."""
        return {k: thaw(v) for k, v in self._data.items()}


class FrozenList:
    """A JSON array that cannot change. ``repr`` shows its length, never its values. A
    ``Sequence`` (registered): ``len``, iteration, indexes and ``in``; no slices."""

    __slots__ = ("_items",)
    _items: tuple[Frozen, ...]

    def __init__(self, items: "Sequence[Json | Frozen] | FrozenList" = ()) -> None:
        object.__setattr__(self, "_items", tuple(freeze(v) for v in items))

    def __getitem__(self, index: int) -> Frozen:
        found: object = index
        if not isinstance(found, int):
            msg = "a FrozenList is indexed by a number"
            raise TypeError(msg)
        return self._items[found]

    def __iter__(self) -> Iterator[Frozen]:
        return iter(self._items)

    def __contains__(self, value: object) -> bool:
        return value in self._items

    def __len__(self) -> int:
        return len(self._items)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, list | tuple | FrozenList):
            return len(self) == len(other) and all(a == b for a, b in zip(self, other, strict=True))
        return NotImplemented

    def __repr__(self) -> str:
        return f"FrozenList(items={len(self._items)})"

    def __setattr__(self, name: str, value: object) -> NoReturn:
        _refuse("FrozenList")

    def __delattr__(self, name: str) -> NoReturn:
        _refuse("FrozenList")

    def __setitem__(self, index: int, value: object) -> NoReturn:
        _refuse("FrozenList")

    def __delitem__(self, index: int) -> NoReturn:
        _refuse("FrozenList")

    def __reduce__(self) -> NoReturn:
        _refuse("FrozenList")

    def append(self, value: object) -> NoReturn:
        _refuse("FrozenList")

    def thaw(self) -> list[Json]:
        """A plain, mutable copy."""
        return [thaw(v) for v in self._items]


Sequence.register(FrozenList)


def freeze(value: Json | Frozen) -> Frozen:
    """``value`` frozen deeply (a frozen value is returned as it is)."""
    if isinstance(value, FrozenMap | FrozenList):
        return value
    if isinstance(value, dict):
        return FrozenMap(value)
    if isinstance(value, list | tuple):
        return FrozenList(value)
    return value


def thaw(value: Json | Frozen) -> Json:
    """A plain, mutable JSON copy of a frozen (or plain) value."""
    if isinstance(value, FrozenMap):
        return value.thaw()
    if isinstance(value, FrozenList):
        return value.thaw()
    if isinstance(value, dict):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, list):
        return [thaw(v) for v in value]
    return value


SEALED_FIELDS: Final = ("id", "sha256", "request", "data", "record")
"""The fields of a sealed item (``knots.protocol.ITEM_FIELDS``)."""


class SealedItem(FrozenMap):
    """One item the broker sealed into Bronze before the notebook saw it (ND3).

    - ``id``: the sealed item's id, what an answer cites (``knots.answer(refs=...)``);
    - ``sha256``: the hash it was sealed with;
    - ``request``: the declared request that fetched it;
    - ``data``: the item as the declared envelope split it from the page;
    - ``record``: the declared record mapping's result (``ConnectorEvent`` or
      ``InventoryItem`` fields, ND2), or ``None`` when the request declares none.

    ``repr`` shows the id only.
    """

    __slots__ = ()

    def __init__(self, data: Mapping[str, Json | Frozen]) -> None:
        missing = [name for name in ("id", "sha256") if not isinstance(data.get(name), str)]
        unknown = [name for name in data if name not in SEALED_FIELDS]
        if missing or unknown:
            msg = "a sealed item has an id and a sha256 and the item fields only"
            raise TypeError(msg)
        super().__init__({name: data.get(name) for name in SEALED_FIELDS})

    @property
    def id(self) -> str:
        return str(self["id"])

    @property
    def sha256(self) -> str:
        return str(self["sha256"])

    @property
    def request(self) -> str | None:
        found = self["request"]
        return found if isinstance(found, str) else None

    @property
    def data(self) -> Frozen:
        return self["data"]

    @property
    def record(self) -> FrozenMap | None:
        found = self["record"]
        return found if isinstance(found, FrozenMap) else None

    def __repr__(self) -> str:
        return f"SealedItem(id={self.id})"


@dataclass(frozen=True, slots=True)
class Query:
    """The query of a requests tick (ND8): one query kind and its params."""

    kind: str
    params: FrozenMap

    def __repr__(self) -> str:
        return f"Query(kind={self.kind}, params={len(self.params)})"


@dataclass(frozen=True, slots=True)
class Tick:
    """One tick of a long-lived kernel (ND5): its ``number`` in this kernel, what it asks
    for (``knots.protocol.TickOperation``), the caller's cursor ``since`` (ISO 8601, or
    ``None``) and, for a requests kernel, its :class:`Query`."""

    number: int
    operation: str
    since: str | None = None
    query: Query | None = None


def as_items(value: Json) -> tuple[SealedItem, ...]:
    """Sealed items from their wire form (``knots.protocol.ITEM_FIELDS``); ``TypeError``
    for anything else."""
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        msg = "sealed items are a list of objects"
        raise TypeError(msg)
    return tuple(SealedItem(v) for v in value if isinstance(v, dict))


__all__ = [
    "Frozen",
    "FrozenList",
    "FrozenMap",
    "Query",
    "SealedItem",
    "Tick",
    "as_items",
    "freeze",
    "thaw",
]
