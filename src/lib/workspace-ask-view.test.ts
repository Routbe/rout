import { describe, expect, it } from "vitest";
import { WS_ASK_MAX_LENGTH, wsAskCanSend, wsAskSendErrorKey, wsAskStatusKey, wsAskTokenFromHash } from "./workspace-ask-view";

const TOKEN = "A".repeat(43);

describe("workspace ask page rules", () => {
  it("reads the reply token only from a well-formed fragment", () => {
    expect(wsAskTokenFromHash(`#token=${TOKEN}`)).toBe(TOKEN);
    expect(wsAskTokenFromHash(`#x=1&token=${TOKEN}&y=2`)).toBe(TOKEN);
    expect(wsAskTokenFromHash(`#token=${TOKEN}A`)).toBeNull();
    expect(wsAskTokenFromHash(`#token=${TOKEN.slice(1)}`)).toBeNull();
    expect(wsAskTokenFromHash(`#token=${"A".repeat(42)}+`)).toBeNull();
    expect(wsAskTokenFromHash(`#mytoken=${TOKEN}`)).toBeNull();
    expect(wsAskTokenFromHash("")).toBeNull();
  });
  it("accepts questions up to 2000 characters and refuses empty ones", () => {
    expect(WS_ASK_MAX_LENGTH).toBe(2000);
    expect(wsAskCanSend("   ")).toBe(false);
    expect(wsAskCanSend("x".repeat(2000))).toBe(true);
    expect(wsAskCanSend("x".repeat(2001))).toBe(false);
  });
  it("maps statuses and refusals to fixed texts", () => {
    expect(wsAskStatusKey("declined")).toBe("wsAsk.status.declined");
    expect(wsAskStatusKey("published")).toBe("wsAsk.status.published");
    expect(wsAskStatusKey("anything")).toBe("wsAsk.status.open");
    expect(wsAskSendErrorKey("rate_limited")).toBe("wsAsk.error.rate_limited");
    expect(wsAskSendErrorKey("pow_invalid")).toBe("wsAsk.error.send");
  });
});

describe("structured data with member text", () => {
  it("never lets a question close the script tag", async () => {
    const { jsonLdScript } = await import("./social-meta");
    const out = jsonLdScript({ name: "</script><script>alert(1)</script>" })[0]!.children;
    expect(out).not.toContain("<");
    expect(JSON.parse(out)).toEqual({ name: "</script><script>alert(1)</script>" });
  });
});
