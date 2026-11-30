"""Hash-chained audit writer and verifier.

- :mod:`vibesoar_audit.chain`: canonical JSON, record hashes, :func:`verify_chain`
- :mod:`vibesoar_audit.writer`: outbox consumer (``append_pending``), ``verify_database``
- :mod:`vibesoar_audit.reads`: outbox rows for audited reads of sensitive data
- :mod:`vibesoar_audit.export`: JSON lines and RFC 5424 syslog targets
- :mod:`vibesoar_audit.cli`: ``vs-audit append|verify|export``
"""
