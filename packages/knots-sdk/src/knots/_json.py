"""Plain JSON types of the SDK. Standard library only."""

type Json = bool | int | float | str | list[Json] | dict[str, Json] | None
type JsonObject = dict[str, Json]
