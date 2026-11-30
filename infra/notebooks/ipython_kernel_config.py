"""IPython kernels of the authoring container (KN-031): the sample backend of
``authoring.py`` in every kernel, and no history file (the root file system is read
only, and history would keep sample values)."""

c = get_config()
c.InteractiveShellApp.exec_files = ["/opt/knots/authoring.py"]
c.HistoryManager.enabled = False
