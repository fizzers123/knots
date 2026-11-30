import type { FeatureMessages } from "../i18n";

/**
 * Strings of the inventory views. Terms follow docs/glossary.md, "Inventory": work item,
 * service, service instance, host, environment, criticality, service owner.
 */
export const messages = {
  en: {
    "inventory.hosts.title": "Affected hosts",
    "inventory.hosts.intro":
      "Each host with its service instance, service and service owner, from the CMDB.",
    "inventory.hosts.loading": "Loading affected hosts…",
    "inventory.hosts.error": "Affected hosts could not be loaded.",
    "inventory.hosts.hidden": "The affected hosts of this work item are not visible to you.",
    "inventory.hosts.empty": "No affected hosts found for this work item.",
    "inventory.hosts.count.one": "{count} host",
    "inventory.hosts.count.other": "{count} hosts",
    "inventory.hosts.host": "Host",
    "inventory.hosts.listLabel": "Affected hosts of {ticketId}",

    "inventory.status.degradedTitle": "Inventory partly unavailable",
    "inventory.status.degradedBody":
      "The CMDB has not answered recently. The hosts show the last synced data.",
    "inventory.status.unavailableTitle": "Inventory unavailable",
    "inventory.status.unavailableBody":
      "The inventory has not been synced from the CMDB yet. Hosts are listed without their service.",
    "inventory.status.pending": "The inventory is being loaded from the CMDB.",
    "inventory.status.rest": "The rest of the work item is not affected.",

    "inventory.sync.last": "Last sync {age}",
    "inventory.sync.never": "Never synced",
    "inventory.sync.unknown": "unknown",

    "inventory.host.notInInventory": "Not in inventory",
    "inventory.host.notInInventoryHint":
      "The CMDB does not list this host. Ask for it to be added.",
    "inventory.host.instanceMissing": "Service instance not synced",
    "inventory.host.noData": "No inventory data",

    "inventory.field.serviceInstance": "Service instance",
    "inventory.field.service": "Service",
    "inventory.field.owner": "Service owner",
    "inventory.field.environment": "Environment",
    "inventory.field.criticality": "Criticality",
    "inventory.field.dataClassification": "Data classification",
    "inventory.field.businessUnit": "Business unit",
    "inventory.field.description": "Description",

    "inventory.environment.DEV": "DEV",
    "inventory.environment.TEST": "TEST",
    "inventory.environment.PROD": "PROD",
    "inventory.environment.label": "Environment {environment}",

    "inventory.criticality.tier0": "Tier 0",
    "inventory.criticality.tier1": "Tier 1",
    "inventory.criticality.tier2": "Tier 2",
    "inventory.criticality.tier3": "Tier 3",
    "inventory.criticality.label": "Criticality {tier}",

    "inventory.classification.internal": "Internal",
    "inventory.classification.confidential": "Confidential",
    "inventory.classification.cid": "Client data (CID)",

    "inventory.view.service": "Service",
    "inventory.view.instance": "Service instance",
    "inventory.view.instances": "Service instances",
    "inventory.view.instancesEmpty": "No service instances are synced.",
    "inventory.view.thisInstance": "this instance",
    "inventory.view.hosts": "Hosts",
    "inventory.view.hostsEmpty": "No hosts run on this service instance.",
    "inventory.view.loading": "Loading the service from the inventory…",
    "inventory.view.error": "The service could not be loaded from the inventory.",
    "inventory.view.notFound": "This service is not in the inventory or not visible to you.",
    "inventory.view.noService": "The inventory does not name the service of this instance.",
    "inventory.view.hostsError": "The hosts could not be loaded.",
  },
} satisfies FeatureMessages;
