import { afterEach, describe, expect, it, vi } from "vitest";
import { getOAuthProvider } from "../src/utils/oauth/index.js";
import { loginXai, refreshXaiToken, xaiOAuthProvider } from "../src/utils/oauth/xai.js";

function jsonResponse(body: unknown, status: number = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"Content-Type": "application/json",
		},
	});
}

function getUrl(input: unknown): string {
	if (typeof input === "string") {
		return input;
	}
	if (input instanceof URL) {
		return input.toString();
	}
	if (input instanceof Request) {
		return input.url;
	}
	throw new Error(`Unsupported fetch input: ${String(input)}`);
}

describe("xAI OAuth", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.useRealTimers();
	});

	it("registers the built-in xAI OAuth provider", () => {
		const provider = getOAuthProvider("xai");
		expect(provider).toBe(xaiOAuthProvider);
		expect(provider?.name).toBe("xAI (Grok/X subscription)");
		expect(provider?.getApiKey({ access: "xai-access", refresh: "xai-refresh", expires: 1 })).toBe("xai-access");
	});

	it("completes the device-code login flow", async () => {
		vi.useFakeTimers();
		vi.setSystemTime(new Date("2026-08-13T00:00:00Z"));

		const tokenResponses = [
			jsonResponse({ error: "authorization_pending", error_description: "pending" }, 400),
			jsonResponse({
				access_token: "xai-access",
				refresh_token: "xai-refresh",
				expires_in: 3600,
			}),
		];

		const fetchMock = vi.fn(async (input: unknown, init?: RequestInit): Promise<Response> => {
			const url = getUrl(input);
			if (url === "https://auth.x.ai/oauth2/device/code") {
				expect(init?.method).toBe("POST");
				expect(String(init?.body)).toContain("client_id=b1a00492-073a-47ea-816f-4c329264a828");
				expect(String(init?.body)).toContain("referrer=pi");
				expect(String(init?.body)).toContain("grok-cli%3Aaccess");
				return jsonResponse({
					device_code: "device-code",
					user_code: "ABCD-EFGH",
					verification_uri: "https://auth.x.ai/activate",
					interval: 1,
					expires_in: 900,
				});
			}
			if (url === "https://auth.x.ai/oauth2/token") {
				expect(String(init?.body)).toContain("device_code=device-code");
				const response = tokenResponses.shift();
				if (!response) {
					throw new Error("Unexpected extra token poll");
				}
				return response;
			}
			throw new Error(`Unexpected fetch URL: ${url}`);
		});
		vi.stubGlobal("fetch", fetchMock);

		const onAuth = vi.fn();
		const loginPromise = loginXai({
			onAuth,
			onPrompt: async () => "",
		});

		await vi.advanceTimersByTimeAsync(1000);
		await vi.advanceTimersByTimeAsync(1000);
		const credentials = await loginPromise;

		expect(onAuth).toHaveBeenCalledWith({
			url: "https://auth.x.ai/activate",
			instructions: "Enter code: ABCD-EFGH",
		});
		expect(credentials.access).toBe("xai-access");
		expect(credentials.refresh).toBe("xai-refresh");
		expect(credentials.expires).toBe(Date.now() + 3600 * 1000 - 5 * 60 * 1000);
	});

	it("rejects non-https verification URIs", async () => {
		vi.stubGlobal(
			"fetch",
			vi.fn(async () =>
				jsonResponse({
					device_code: "device-code",
					user_code: "ABCD-EFGH",
					verification_uri: "http://evil.example/activate",
					interval: 5,
					expires_in: 900,
				}),
			),
		);

		await expect(
			loginXai({
				onAuth: () => {},
				onPrompt: async () => "",
			}),
		).rejects.toThrow("Untrusted verification URI");
	});

	it("keeps the previous refresh token when xAI omits it", async () => {
		vi.setSystemTime(new Date("2026-08-13T00:00:00Z"));
		vi.stubGlobal(
			"fetch",
			vi.fn(async () =>
				jsonResponse({
					access_token: "xai-access-2",
					expires_in: 1800,
				}),
			),
		);

		const credentials = await refreshXaiToken("xai-refresh");
		expect(credentials.access).toBe("xai-access-2");
		expect(credentials.refresh).toBe("xai-refresh");
	});
});
