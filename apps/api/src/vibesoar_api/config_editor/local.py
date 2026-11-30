"""The local git writer behind the switch (``VIBESOAR_CONFIG_UI_EDITOR=local``). Imported
only by :func:`vibesoar_api.config_editor.writer.install` when the switch is on."""

from collections.abc import Mapping
from datetime import datetime

from knots.repository import RepositoryError
from knots.repository_writer import (
    COMMITTER_NAME,
    FileChange,
    Identity,
    LocalGitWriter,
    NothingChangedError,
    PathRefusedError,
    Proposal,
    StaleBaseError,
)

from vibesoar_api.config_editor.writer import ProposalWriter, WriteRefusedError, Written
from vibesoar_api.flows.settings import FlowApiSettings


def committer_email(flows: FlowApiSettings) -> str:
    """``knots-api@<the first author domain>``; sync reads the author, never the committer."""
    domains = sorted(d.lower() for d in flows.author_domains)
    return f"{COMMITTER_NAME}@{domains[0] if domains else 'knots.invalid'}"


class LocalWriter:
    def __init__(self, flows: FlowApiSettings) -> None:
        self._writer = LocalGitWriter(
            flows.repository,
            branch=flows.branch,
            committer=Identity(COMMITTER_NAME, committer_email(flows)),
        )

    def write(
        self,
        *,
        base_commit: str,
        documents: Mapping[str, bytes],
        existing: frozenset[str],
        message: str,
        author_name: str,
        author_email: str,
        proposal_id: str,
        at: datetime,
    ) -> Written:
        """Commit the documents on ``base_commit``. ``existing`` is not needed: the local
        writer reads the base tree itself."""
        del existing
        try:
            written = self._writer.propose(
                Proposal(
                    base_commit=base_commit,
                    changes=tuple(FileChange(p, d) for p, d in sorted(documents.items())),
                    message=message,
                    author=Identity(author_name, author_email),
                    proposal_id=proposal_id,
                    at=at,
                )
            )
        except StaleBaseError as error:
            raise WriteRefusedError("stale_base", error.head) from None
        except PathRefusedError:
            raise WriteRefusedError("path_refused") from None
        except NothingChangedError:
            raise WriteRefusedError("no_change") from None
        except RepositoryError:
            raise WriteRefusedError("repository_unavailable") from None
        return Written(written.commit_sha, written.merge_request_iid)


def local_writer(flows: FlowApiSettings) -> ProposalWriter:
    return LocalWriter(flows)
