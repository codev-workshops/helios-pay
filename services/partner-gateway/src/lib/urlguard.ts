import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { BlockList, isIP, type LookupFunction } from "node:net";

const blockedIpv4Cidrs = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
];

const blockedIpv6Cidrs = [
  "::/96",
  "64:ff9b::/96",
  "64:ff9b:1::/48",
  "100::/64",
  "2001::/23",
  "2001:db8::/32",
  "2002::/16",
  "fc00::/7",
  "fe80::/10",
  "fec0::/10",
  "ff00::/8",
];

const blockedRanges = new BlockList();
for (const [cidrs, type] of [
  [blockedIpv4Cidrs, "ipv4"],
  [blockedIpv6Cidrs, "ipv6"],
] as const) {
  for (const cidr of cidrs) {
    const [network, prefix] = cidr.split("/");
    blockedRanges.addSubnet(network, Number(prefix), type);
  }
}

const blockedHostSuffixes = [".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".arpa"];

export function isBlockedAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    return blockedRanges.check(address, "ipv4");
  }
  if (family === 6) {
    return blockedRanges.check(address, "ipv6");
  }
  return true;
}

export function assertAllowedUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("invalid webhook URL");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("webhook URL must use https");
  }
  if (parsed.port !== "") {
    throw new Error("webhook URL must use the default https port");
  }
  if (parsed.username || parsed.password) {
    throw new Error("webhook URL must not contain credentials");
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const literal = hostname.startsWith("[") ? hostname.slice(1, -1) : hostname;
  if (isIP(literal)) {
    if (isBlockedAddress(literal)) {
      throw new Error("webhook URL is not allowed");
    }
    return parsed;
  }
  if (
    !hostname.includes(".") ||
    hostname === "localhost" ||
    blockedHostSuffixes.some((suffix) => hostname.endsWith(suffix))
  ) {
    throw new Error("webhook URL is not allowed");
  }
  return parsed;
}

type Resolver = (
  hostname: string,
  callback: (error: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void,
) => void;

const systemResolver: Resolver = (hostname, callback) =>
  dnsLookup(hostname, { all: true, verbatim: true }, callback);

export function createGuardedLookup(resolve: Resolver = systemResolver): LookupFunction {
  return (hostname, options, callback) => {
    resolve(hostname, (error, addresses) => {
      if (error) {
        callback(error, "", 4);
        return;
      }
      if (addresses.length === 0 || addresses.some(({ address }) => isBlockedAddress(address))) {
        callback(
          Object.assign(new Error("webhook host resolves to a disallowed address"), {
            code: "EADDRNOTALLOWED",
          }),
          "",
          4,
        );
        return;
      }
      if (options.all) {
        (callback as unknown as (err: null, all: LookupAddress[]) => void)(null, addresses);
        return;
      }
      callback(null, addresses[0].address, addresses[0].family);
    });
  };
}
