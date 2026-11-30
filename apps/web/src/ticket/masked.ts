/** Every object that may carry masked fields. */
interface MaskedFieldsCarrier {
  maskedFields?: readonly string[] | null | undefined;
}

/**
 * NFR-07, AN-079: without need-to-know the API replaces client identifying data and names
 * the replaced fields in the object's `maskedFields` (a field of a sub-object by its dotted
 * path, a field of a list's items once). The UI decides from that list only, never from the
 * value, so a real text that looks like the marker is shown as text. A masked field is
 * rendered as a labelled placeholder (CidPlaceholder), never as the value the API sent.
 *
 * True if the API masked `field` of `value` for this reader.
 */
export function isMasked<T extends MaskedFieldsCarrier>(
  value: T | null | undefined,
  field: NonNullable<T["maskedFields"]>[number],
): boolean {
  return value?.maskedFields?.includes(field) ?? false;
}
