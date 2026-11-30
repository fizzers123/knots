"""The notebook editor's kernel (NB-073, ADR 0022 E4).

- :mod:`knots_editor.launcher`: the kernel spec ``KNOTS sandbox (fixtures)`` starts this
  module. It confines the kernel exactly as the worker does (``python -I -m
  knots.sandbox run``) and bridges the editor's TCP connection file to the sandbox's Unix
  sockets.
- :mod:`knots_editor.fixtures`: runs inside the sandboxed kernel. ``knots.fetch`` replays
  the notebook's ``fixtures/<source>/<request>.json`` through the SDK's replay checks.

Standard library, pyzmq and the KNOTS SDK only. Nothing here reaches a network.
"""
