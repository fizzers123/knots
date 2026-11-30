import pytest

from vibesoar_db.settings import sqlalchemy_url


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("postgresql://u:p@h:5432/d", "postgresql+psycopg://u:p@h:5432/d"),
        ("postgres://u@h/d", "postgresql+psycopg://u@h/d"),
        ("postgresql+psycopg://u@h/d", "postgresql+psycopg://u@h/d"),
    ],
)
def test_sqlalchemy_url_uses_psycopg(raw: str, expected: str) -> None:
    assert sqlalchemy_url(raw) == expected


def test_rejects_other_databases() -> None:
    with pytest.raises(ValueError, match="postgresql"):
        sqlalchemy_url("mysql://u@h/d")
