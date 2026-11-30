# Policy knots-seeder, demo only: the bootstrap (openbao_bootstrap.py) writes the development tokens
# of the mock connectors and hands the worker its AppRole credential. A bank has no such
# role: operators write connector secrets under their own identity, and the deployment
# tooling delivers the worker's secret id response-wrapped (docs/runbook.md section 8.4).
path "secret/data/knots/*" {
  capabilities = ["create", "read", "update"]
}

path "auth/approle/role/knots-worker/role-id" {
  capabilities = ["read"]
}

path "auth/approle/role/knots-worker/secret-id" {
  capabilities = ["update"]
}

path "auth/approle/role/knots-worker/secret-id/destroy" {
  capabilities = ["update"]
}
