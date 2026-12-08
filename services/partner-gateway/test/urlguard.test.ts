import type { LookupAddress } from "node:dns";

import { describe, expect, it } from "vitest";

import { assertAllowedUrl, createGuardedLookup, isBlockedAddress } from "../src/lib/urlguard";

describe("webhook URL guard", () => {
  it.each([
    "https://169.254.169.254/latest/meta-data/",
    "https://metadata/",
    "https://ledger-worker/refunds",
    "https://core-api/",
    "https://redis/",
    "https://ledger-worker./refunds",
    "https://2852039166/",
    "https://0xa9fea9fe/",
    "https://0251.0376.0251.0376/",
    "https://[::1]/",
    "https://[::ffff:a9fe:a9fe]/",
    "https://[::ffff:169.254.169.254]/",
    "https://[fd00:ec2::254]/",
    "https://[fe80::1]/",
    "https://metadata.google.internal/",
    "https://printer.local/",
    "https://127.1/",
    "https://10.0.0.5/",
  ])("blocks %s", (url) => {
    expect(() => assertAllowedUrl(url)).toThrow();
  });

  it.each([
    "http://ledger-worker:8090/refunds",
    "http://2852039166/",
    "http://partner.example/hook",
    "https://partner.example:8443/hook",
    "https://user:pass@partner.example/hook",
    "ftp://partner.example/hook",
  ])("rejects non-https or non-standard-port URL %s", (url) => {
    expect(() => assertAllowedUrl(url)).toThrow();
  });

  it("allows public https partner URLs", () => {
    expect(() => assertAllowedUrl("https://partner.example/hook")).not.toThrow();
    expect(() => assertAllowedUrl("https://93.184.215.14/hook")).not.toThrow();
  });

  it.each(["127.0.0.1", "10.1.2.3", "172.20.0.4", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1"])(
    "treats %s as a blocked address",
    (address) => {
      expect(isBlockedAddress(address)).toBe(true);
    },
  );

  it("treats public addresses as allowed", () => {
    expect(isBlockedAddress("93.184.215.14")).toBe(false);
    expect(isBlockedAddress("2606:2800:21f:cb07:6820:80da:af6b:8b2c")).toBe(false);
  });
});

describe("guarded DNS lookup", () => {
  const lookupWith = (addresses: LookupAddress[], all = false) =>
    new Promise<{ error: NodeJS.ErrnoException | null; result: unknown }>((resolve) => {
      const lookup = createGuardedLookup((_hostname, callback) => callback(null, addresses));
      lookup("hooks.partner.example", { all }, (error, address, family) =>
        resolve({ error, result: all ? address : { address, family } }),
      );
    });

  it("rejects hostnames that resolve to internal addresses", async () => {
    const { error } = await lookupWith([{ address: "169.254.169.254", family: 4 }]);
    expect(error?.code).toBe("EADDRNOTALLOWED");
  });

  it("rejects when any resolved address is internal", async () => {
    const { error } = await lookupWith(
      [
        { address: "93.184.215.14", family: 4 },
        { address: "10.0.0.7", family: 4 },
      ],
      true,
    );
    expect(error?.code).toBe("EADDRNOTALLOWED");
  });

  it("returns the validated public address", async () => {
    const { error, result } = await lookupWith([{ address: "93.184.215.14", family: 4 }]);
    expect(error).toBeNull();
    expect(result).toEqual({ address: "93.184.215.14", family: 4 });
  });
});
