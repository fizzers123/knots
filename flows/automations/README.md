# Scenario tests of automation rules

One folder per built-in automation rule (`vibesoar_worker.flows.automations.BUILTIN_RULES`), holding only its scenario tests: `<rule id>/scenarios/<scenario>.yaml` and `payloads/<name>.json`, in the same format as the flows' scenarios ([format and how they run](../../apps/worker/src/vibesoar_worker/flows/README.md#scenario-tests-scenariospy-lv-012-adr-0015-level-2)). A rule's scenario switches the rule on in a scratch database and fires it as a **dry run** only (the playbook is previewed, no action runs).

This folder has no `flow.ipynb`, so the sync never registers it as a flow. The API reads it from the flow repository's head (`listAutomationScenarios`); `make flows-scenarios` from the working tree.
