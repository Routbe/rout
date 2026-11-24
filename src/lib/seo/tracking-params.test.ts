import { describe, expect, it } from "vitest";
import { originRedirect, isTrackingParam } from "./response-edge";

const req = (url: string) => new Request(url);

describe("tracking parameters", () => {
  it("removes utm_* and click ids from page addresses with a 308 target", () => {
    expect(originRedirect(req("https://rout.be/pricing?utm_source=x&utm_medium=qr"))).toBe("https://rout.be/pricing");
    expect(originRedirect(req("https://rout.be/jdelplanche?fbclid=abc"))).toBe("https://rout.be/jdelplanche");
    expect(originRedirect(req("https://rout.be/x?gclid=1&msclkid=2"))).toBe("https://rout.be/x");
  });
  it("keeps the other parameters in their order", () => {
    expect(originRedirect(req("https://rout.be/jdelplanche/booking?event=e1&utm_campaign=c&start=s"))).toBe("https://rout.be/jdelplanche/booking?event=e1&start=s");
  });
  it("leaves clean addresses and protocol endpoints alone", () => {
    expect(originRedirect(req("https://rout.be/pricing?lang=nl"))).toBeNull();
    expect(originRedirect(req("https://rout.be/api/public/og/x.png?utm_source=x"))).toBeNull();
    expect(originRedirect(req("https://rout.be/oauth/authorize?utm_source=x"))).toBeNull();
    expect(originRedirect(req("https://rout.be/t?p=AA&m=BB&utm_source=x"))).toBeNull();
  });
  it("combines with www and http normalisation in one hop", () => {
    expect(originRedirect(req("http://www.rout.be/pricing/?utm_source=x&a=1"))).toBe("https://rout.be/pricing?a=1");
  });
  it("recognises only tracking names", () => {
    expect(isTrackingParam("UTM_Source")).toBe(true);
    expect(isTrackingParam("event")).toBe(false);
    expect(isTrackingParam("ref")).toBe(false);
  });
});
