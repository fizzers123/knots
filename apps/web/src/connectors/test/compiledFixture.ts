/**
 * Compiled definition of connectors/defender-xdr/connector.yaml as the compiler (CN-011)
 * writes it (canonical JSON), and the file itself: the baseline as shipped. Synthetic
 * content only; no secret (a slot name) and no instance address.
 */
export const XDR_COMPILED: Record<string, unknown> = {
  auth: {
    header: null,
    scheme: "bearer",
    slot: "api-token",
  },
  capabilities: ["detection"],
  connector: null,
  headers: {
    "X-Mock-World-Tenant": {
      parts: [
        {
          filter: null,
          kind: "placeholder",
          ref: ["instance", "tenant"],
        },
      ],
    },
  },
  id: "defender-xdr",
  limits: {
    maxPages: 200,
    pageSize: 500,
  },
  product: "Microsoft Defender XDR",
  requests: {
    alerts_v2: {
      body: null,
      effect: "read",
      headers: {},
      idempotency: {
        bodyPointer: null,
        header: null,
        kind: "none",
      },
      method: "GET",
      name: "alerts_v2",
      nativeDryRunPointer: null,
      paging: {
        keep: ["since", "until", "skip", "top"],
        skipParam: null,
        strategy: "next_link",
        topParam: null,
      },
      params: {},
      path: {
        parts: [
          {
            kind: "literal",
            text: "/alerts_v2",
          },
        ],
      },
      query: {
        since: {
          parts: [
            {
              filter: "iso8601",
              kind: "placeholder",
              ref: ["cursor", "since"],
            },
          ],
        },
        top: {
          parts: [
            {
              filter: null,
              kind: "placeholder",
              ref: ["page", "size"],
            },
          ],
        },
      },
      response: {
        envelope: {
          itemsField: "value",
          nextLinkField: "@odata.nextLink",
          truncatedPointer: null,
        },
        model: null,
      },
    },
    health: {
      body: null,
      effect: "read",
      headers: {},
      idempotency: {
        bodyPointer: null,
        header: null,
        kind: "none",
      },
      method: "GET",
      name: "health",
      nativeDryRunPointer: null,
      paging: {
        keep: [],
        skipParam: null,
        strategy: "none",
        topParam: null,
      },
      params: {},
      path: {
        parts: [
          {
            kind: "literal",
            text: "/health",
          },
        ],
      },
      query: {},
      response: {
        envelope: null,
        model: "health_report",
      },
    },
    inventory: {
      body: null,
      effect: "read",
      headers: {},
      idempotency: {
        bodyPointer: null,
        header: null,
        kind: "none",
      },
      method: "GET",
      name: "inventory",
      nativeDryRunPointer: null,
      paging: {
        keep: ["since", "until", "skip", "top"],
        skipParam: null,
        strategy: "next_link",
        topParam: null,
      },
      params: {},
      path: {
        parts: [
          {
            kind: "literal",
            text: "/inventory",
          },
        ],
      },
      query: {
        top: {
          parts: [
            {
              filter: null,
              kind: "placeholder",
              ref: ["page", "size"],
            },
          ],
        },
      },
      response: {
        envelope: {
          itemsField: "value",
          nextLinkField: "@odata.nextLink",
          truncatedPointer: null,
        },
        model: null,
      },
    },
  },
  schemaVersion: 1,
  source: {
    basePath: "/graph/defender-xdr/v1.0/security",
    events: {
      record: {
        fields: {
          entityIds: {
            kind: "pointer",
            pointer: "/@knots.event/entityIds",
          },
          id: {
            kind: "pointer",
            pointer: "/@knots.event/id",
          },
          kind: {
            kind: "pointer",
            pointer: "/@knots.event/kind",
          },
          occurredAt: {
            kind: "pointer",
            pointer: "/@knots.event/occurredAt",
          },
          payload: {
            drop: ["/@knots.event"],
            kind: "from",
            pointer: "",
          },
        },
        target: "event",
      },
      request: "alerts_v2",
    },
    health: "health",
    inventory: {
      record: {
        fields: {
          attributes: {
            drop: ["/@knots.entity"],
            kind: "from",
            pointer: "",
          },
          displayName: {
            kind: "pointer",
            pointer: "/@knots.entity/displayName",
          },
          entityId: {
            kind: "pointer",
            pointer: "/@knots.entity/entityId",
          },
          kind: {
            kind: "pointer",
            pointer: "/@knots.entity/kind",
          },
        },
        target: "inventory_item",
      },
      request: "inventory",
    },
  },
};

export const XDR_YAML =
  '# KNOTS connector definition, schema 1 (ADR 0018). Unknown keys are refused;\n# templates are literal text with {{ placeholders }} through code filters.\n# Version 1 reproduces vibesoar_connectors_mock.remote (wire.py),\n# the source profile "defender-xdr". The golden wire log\n# (packages/connectors-mock/tests/remote/golden/) proves it sends today\'s bytes.\nschemaVersion: 1\nid: defender-xdr\nproduct: "Microsoft Defender XDR"\ncapabilities: [detection]\nauth: { scheme: bearer, slot: api-token } # the instance maps the slot (CG1, K9)\nheaders:\n  X-Mock-World-Tenant: "{{ instance.tenant }}" # an instance attribute (CG4)\nsource: # read by the signal intake (vibesoar_worker.signals)\n  basePath: /graph/defender-xdr/v1.0/security\n  health: { request: health }\n  events:\n    request: alerts_v2\n    record:\n      id: /@knots.event/id\n      kind: /@knots.event/kind\n      occurredAt: /@knots.event/occurredAt\n      entityIds: /@knots.event/entityIds\n      payload: { from: "", drop: [/@knots.event] }\n  inventory:\n    request: inventory\n    record:\n      entityId: /@knots.entity/entityId\n      kind: /@knots.entity/kind\n      displayName: /@knots.entity/displayName\n      attributes: { from: "", drop: [/@knots.entity] }\nrequests:\n  health:\n    effect: read\n    method: GET\n    path: /health\n    response: { model: health_report }\n  alerts_v2:\n    effect: read\n    method: GET\n    path: /alerts_v2\n    query: { since: "{{ cursor.since | iso8601 }}", top: "{{ page.size }}" }\n    response: { envelope: { list: "value", next: "@odata.nextLink" } }\n    paging: { strategy: next_link, keep: [since, until, skip, top] } # same path only (CG3)\n  inventory:\n    effect: read\n    method: GET\n    path: /inventory\n    query: { top: "{{ page.size }}" }\n    response: { envelope: { list: "value", next: "@odata.nextLink" } }\n    paging: { strategy: next_link, keep: [since, until, skip, top] } # same path only (CG3)\nlimits: { pageSize: 500, maxPages: 200 } # today\'s client\n';
