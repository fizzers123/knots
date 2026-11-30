# `taxii-cti` for any TAXII 2.1 API root (AN-038)

This is a content version of `capabilities/detection/`, not a capability folder of its own.
Its files replace the shipped files at the same paths in the content repository, and each
change goes through the notebook life cycle (ADR 0021, NB-015). The shipped version 1 stays
byte for byte (ADR 0018 K5, `ANALYST_BACKLOG.md` section 0).

| File | Change against version 1 |
| --- | --- |
| `capability.yaml` | `sources.taxii-cti.basePaths: { source: "", connector: "" }`: the API root is the instance's endpoint URL |
| `bronze/bronze-taxii-cti.ipynb`, `bronze/bronze-taxii-cti-requests.ipynb` | `feed` reads `/collections/{{ instance.readCollections \| segment }}/objects/`; `objects` and `object` keep `params.collectionId` |
| `scenarios/bronze-taxii-cti*/` | the author scenarios at the mock world's OpenCTI-like API root (`/taxii/opencti/taxii2/root/`, its own collection and ids) |

The fixtures and the notebooks' tests are version 1's.

**TEST.** TEST runs the version at the mock world's model of the product
(`vibesoar_connectors_mock.taxii.ROOT_ENDPOINTS`, `vibesoar_worker.connectors.replay.broker_for`).
The base URL is the mock world's plus the OpenCTI-like API root, and the instance's
`readCollections` is that server's `knots-cti` collection. That proves the requests, the
paging, the error mapping and the scenarios at a root other than the standard one, with the
collection learned from the instance. The bank's own root and collection id are
configuration. The `connectors` domain guards them: CON2's grammar, the owner approval of
the `wider` lines, then the health request and the read shadow in PROD.
`apps/worker/tests/cti_indicators/test_any_root.py` runs every check of the deploy to TEST
on the shipped folder with these files in place.

**Owner.** The version changes reads only. The owner approves where KNOTS reads, in the
`connectors` version (`config/connectors/README.md`, "A bank's own TAXII server").
