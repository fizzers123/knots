"""Tags (LV-014, LIVE L12): the tag catalog and tags on work items. See ``README.md``.

The list filters (``tag``, ``excludeTag``, ``includeTesting``) live with the lists in
``vibesoar_api.tickets.listing`` and ``vibesoar_api.tickets.tagging``.
"""

from vibesoar_api.tags.routes import router

__all__ = ["router"]
