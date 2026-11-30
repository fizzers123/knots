# Policy knots-worker: the KNOTS worker reads the connectors' secrets, nothing else
# (docs/runbook.md section 8.4). One KV v2 secret per connector: secret/knots/<connector id>.
path "secret/data/knots/*" {
  capabilities = ["read"]
}
