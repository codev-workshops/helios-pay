import { createHmac } from "node:crypto";
import { request as httpsRequest } from "node:https";
import type { LookupFunction } from "node:net";

import { WEBHOOK_HMAC_KEY } from "../config";
import { assertAllowedUrl, createGuardedLookup } from "./urlguard";

export interface Webhook {
  id: string;
  url: string;
  events: string[];
}

export interface DispatchResult {
  status: number;
}

export interface TransportRequest {
  url: URL;
  headers: Record<string, string>;
  body: string;
  lookup: LookupFunction;
  timeoutMs: number;
}

export type Transport = (request: TransportRequest) => Promise<number>;

const DISPATCH_TIMEOUT_MS = 10_000;

export const httpsTransport: Transport = ({ url, headers, body, lookup, timeoutMs }) =>
  new Promise((resolve, reject) => {
    const outgoing = httpsRequest(
      url,
      {
        method: "POST",
        headers: { ...headers, "content-length": Buffer.byteLength(body).toString() },
        lookup,
        timeout: timeoutMs,
      },
      (response) => {
        response.resume();
        resolve(response.statusCode ?? 0);
      },
    );
    outgoing.on("timeout", () => outgoing.destroy(new Error("webhook dispatch timed out")));
    outgoing.on("error", reject);
    outgoing.end(body);
  });

export async function dispatchWebhook(
  webhook: Webhook,
  payload: Record<string, unknown> = {},
  transport: Transport = httpsTransport,
  lookup: LookupFunction = createGuardedLookup(),
): Promise<DispatchResult> {
  const url = assertAllowedUrl(webhook.url);
  const body = JSON.stringify(payload);
  const signature = createHmac("sha256", WEBHOOK_HMAC_KEY).update(body).digest("hex");
  const status = await transport({
    url,
    headers: {
      "content-type": "application/json",
      "X-Helios-Signature": signature,
    },
    body,
    lookup,
    timeoutMs: DISPATCH_TIMEOUT_MS,
  });
  return { status };
}
