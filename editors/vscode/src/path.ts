// What a pill click may pass to the popup: a field's `vault/item#field`,
// names only. The server sends it; checked again here because it ends up
// on a command line.

const VAULT = /^[a-z0-9_][a-z0-9_-]{0,63}$/;
// Item and field names: printable ASCII, no spaces, `/` or `#`.
const NAME = /^[\x21-\x22\x24-\x2e\x30-\x7e]{1,256}$/;

export function fieldPath(arg: unknown): string | undefined {
  if (typeof arg !== "string") {
    return undefined;
  }
  const slash = arg.indexOf("/");
  const hash = arg.indexOf("#");
  if (slash < 1 || hash < slash + 2) {
    return undefined;
  }
  const vault = arg.slice(0, slash);
  const item = arg.slice(slash + 1, hash);
  const field = arg.slice(hash + 1);
  if (!VAULT.test(vault) || !NAME.test(item) || !NAME.test(field)) {
    return undefined;
  }
  return arg;
}
