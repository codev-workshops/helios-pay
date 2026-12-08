import { createHmac } from "node:crypto";

import { describe, expect, it, vi } from "vitest";

import { WEBHOOK_HMAC_KEY } from "../src/config";
import { dispatchWebhook, httpsTransport, type Transport } from "../src/lib/dispatch";
import { createGuardedLookup } from "../src/lib/urlguard";

describe("webhook dispatch", () => {
  it("signs the request and returns only the status", async () => {
    const transport = vi.fn<Transport>().mockResolvedValue(200);
    const payload = { event: "payment.updated" };

    const result = await dispatchWebhook(
      { id: "demo", url: "https://hooks.partner.example/hook", events: ["payment.updated"] },
      payload,
      transport,
    );
    const expectedSignature = createHmac("sha256", WEBHOOK_HMAC_KEY)
      .update(JSON.stringify(payload))
      .digest("hex");

    expect(transport).toHaveBeenCalledTimes(1);
    const [request] = transport.mock.calls[0];
    expect(request.url.toString()).toBe("https://hooks.partner.example/hook");
    expect(request.headers["X-Helios-Signature"]).toBe(expectedSignature);
    expect(request.body).toBe(JSON.stringify(payload));
    expect(result).toEqual({ status: 200 });
  });

  it("does not follow a redirect to cloud metadata or return the response body", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: { location: "http://169.254.169.254/latest/meta-data/iam/security-credentials/" },
        }),
      )
      .mockResolvedValue(new Response("AccessKeyId: demo", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const transport = vi.fn<Transport>().mockResolvedValue(302);

    try {
      const result = await dispatchWebhook(
        { id: "demo", url: "https://attacker.example/hook", events: [] },
        {},
        transport,
      );
      expect(transport).toHaveBeenCalledTimes(1);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(result).toEqual({ status: 302 });
      expect(JSON.stringify(result)).not.toContain("AccessKeyId");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it.each(["http://ledger-worker:8090/refunds", "http://2852039166/", "https://ledger-worker/refunds"])(
    "refuses to send to %s",
    async (url) => {
      const transport = vi.fn<Transport>().mockResolvedValue(200);
      await expect(dispatchWebhook({ id: "demo", url, events: [] }, {}, transport)).rejects.toThrow();
      expect(transport).not.toHaveBeenCalled();
    },
  );

  it("aborts the connection when the host resolves to an internal address at send time", async () => {
    const resolver = vi.fn((_hostname: string, callback: (e: null, a: { address: string; family: number }[]) => void) =>
      callback(null, [{ address: "127.0.0.1", family: 4 }]),
    );
    await expect(
      dispatchWebhook(
        { id: "demo", url: "https://rebind.partner.example/hook", events: [] },
        {},
        httpsTransport,
        createGuardedLookup(resolver),
      ),
    ).rejects.toMatchObject({ code: "EADDRNOTALLOWED" });
    expect(resolver).toHaveBeenCalledWith("rebind.partner.example", expect.any(Function));
  });
});
