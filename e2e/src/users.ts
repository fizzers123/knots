import { readFileSync } from "node:fs";

/**
 * Demo users of the local-dev realm (infra/keycloak/README.md). Fictional, local only:
 * the passwords and TOTP seeds are published in the repository and protect nothing.
 * A stack with its own passwords (the homelab, LV-050) names its password file in
 * KNOTS_DEMO_PASSWORDS_FILE: lines `<login> <password>`, `#` comments, and its one-time
 * code seeds in KNOTS_DEMO_TOTP_FILE: lines `<login> <base32 seed>` (GP-008, AN-065).
 *
 * Every login of the realm: the six of the first demo and the KNOTS users (KN-003), then
 * the DPOs of both controllers and their deputies (nmarti to pwagner, AN-015, ADR 0028
 * PD9), HR's case officer and the two counsels of Legal (hbaer to mkessler, AN-026, ADR
 * 0029 IR3) and the cid-cleared investigator of Insider Risk (esutter, AN-047, ADR 0029
 * IR3). The list stays one literal: apps/web/src/home/menu.test.ts reads it as text.
 */
export const DEMO_USERS = [
  "rkeller",
  "avogel",
  "msteiner",
  "rhuber",
  "auditor1",
  "admin1",
  "pfrei",
  "kzimmermann",
  "admin2",
  "jmeier",
  "tmeyer",
  "droth",
  "nammann",
  "nmarti",
  "abrunold",
  "lschmit",
  "pwagner",
  "hbaer",
  "ylang",
  "mkessler",
  "esutter",
] as const;

export type DemoUser = (typeof DEMO_USERS)[number];

const SEEDS: Record<DemoUser, string> = {
  rkeller: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOJVWK3DMMVZA",
  avogel: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMF3G6Z3FNQ",
  msteiner: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNVZXIZLJNZSXE",
  rhuber: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOJUHKYTFOI",
  auditor1: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMF2WI2LUN5ZDC",
  admin1: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMFSG22LOGE",
  pfrei: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOBTHEZLJ",
  kzimmermann: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNN5GS3LNMVZG2YLONY",
  admin2: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMFSG22LOGI",
  jmeier: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNJWWK2LFOI",
  tmeyer: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNORWWK6LFOI",
  droth: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMRZG65DI",
  nammann: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNZQW23LBNZXA",
  nmarti: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNZWWC4TUNE",
  abrunold: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMFRHE5LON5WGI",
  lschmit: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNRZWG2DNNF2A",
  pwagner: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOB3WCZ3OMVZA",
  hbaer: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNBRGCZLS",
  ylang: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNPFWGC3TH",
  mkessler: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNVVWK43TNRSXE",
  esutter: "NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNMVZXK5DUMVZA",
};

let fromFile: Map<string, string> | undefined;

/** Lines `<login> <secret>`, `#` comments: the homelab's demo-users.txt or demo-totp.txt. */
function secretsFile(path: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const text = line.trim();
    if (text === "" || text.startsWith("#")) continue;
    const [login, secret, ...rest] = text.split(/\s+/);
    if (login !== undefined && secret !== undefined && rest.length === 0) {
      found.set(login, secret);
    }
  }
  return found;
}

function passwordFile(path: string): Map<string, string> {
  fromFile ??= secretsFile(path);
  return fromFile;
}

/**
 * The demo password of `login`: from KNOTS_DEMO_PASSWORDS_FILE when it is set (a login
 * missing there throws, naming the login only), else the published `local-dev-only-<login>`.
 */
export function demoPassword(login: string): string {
  const file = process.env["KNOTS_DEMO_PASSWORDS_FILE"];
  if (file === undefined || file === "") return `local-dev-only-${login}`;
  const secret = passwordFile(file).get(login);
  if (secret === undefined)
    throw new Error(`KNOTS_DEMO_PASSWORDS_FILE has no password for ${login}`);
  return secret;
}

/** For tests: read the password file again. */
export function forgetPasswordFile(): void {
  fromFile = undefined;
}

export function password(user: DemoUser): string {
  return demoPassword(user);
}

let seedsFromFile: Map<string, string> | undefined;

/**
 * The base32 one-time code seed of `user`: from KNOTS_DEMO_TOTP_FILE when it is set (the
 * homelab's generated seeds, which replace the published ones in its Keycloak; a login
 * missing there throws, naming the login only), else the published realm export's.
 * AN-065: before, a homelab run signed in through this module with the published seed,
 * and Keycloak refused the code.
 */
export function totpSeed(user: DemoUser): string {
  const file = process.env["KNOTS_DEMO_TOTP_FILE"];
  if (file === undefined || file === "") return SEEDS[user];
  seedsFromFile ??= secretsFile(file);
  const seed = seedsFromFile.get(user);
  if (seed === undefined)
    throw new Error(`KNOTS_DEMO_TOTP_FILE has no one-time code seed for ${user}`);
  return seed;
}

/** For tests: read the seed file again. */
export function forgetSeedFile(): void {
  seedsFromFile = undefined;
}
