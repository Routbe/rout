import { describe, expect, it } from "vitest";
import { originRedirect, isTrackingParam } from "./response-edge";
import { withoutTrackingParams } from "./tracking-params";

const req = (url: string) => new Request(url);

describe("tracking parameters", () => {
  it("removes utm_* and click ids from page addresses with a 308 target", () => {
    expect(originRedirect(req("https://rout.be/pricing?utm_source=x&utm_medium=qr"))).toBe("https://rout.be/pricing");
    expect(originRedirect(req("https://rout.be/jdelplanche?fbclid=abc"))).toBe("https://rout.be/jdelplanche");
    expect(originRedirect(req("https://rout.be/x?gclid=1&msclkid=2"))).toBe("https://rout.be/x");
    expect(originRedirect(req("https://rout.be/x?mc_cid=1&mc_eid=2"))).toBe("https://rout.be/x");
  });

  it("keeps functional booking parameters in their original order", () => {
    expect(originRedirect(req("https://rout.be/jdelplanche/booking?event=e1&utm_campaign=c&start=s"))).toBe("https://rout.be/jdelplanche/booking?event=e1&start=s");
  });

  it("strips ref as a campaign parameter without touching referral landing pages", () => {
    expect(originRedirect(req("https://rout.be/pricing?ref=campaign&lang=nl"))).toBe("https://rout.be/pricing?lang=nl");
    expect(originRedirect(req("https://rout.be/jdelplanche?ref=campaign"))).toBe("https://rout.be/jdelplanche");
    expect(originRedirect(req("https://rout.be/signup?ref=u_jona&utm_source=invite"))).toBe("https://rout.be/signup?ref=u_jona");
    expect(originRedirect(req("https://rout.be/about?ref=watermark"))).toBeNull();
    expect(originRedirect(req("https://rout.be/?ref=u_jona"))).toBeNull();
  });

  it("keeps the single-use tour nonce and auth destination while removing campaigns", () => {
    expect(originRedirect(req("https://rout.be/auth/continue?tl=single-use&utm_source=mail&next=%2Fstudio"))).toBe(
      "https://rout.be/auth/continue?tl=single-use&next=%2Fstudio",
    );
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

  it("recognises tracking names case-insensitively but not functional names", () => {
    expect(isTrackingParam("UTM_Source")).toBe(true);
    expect(isTrackingParam("REF")).toBe(true);
    expect(isTrackingParam("ref", "/signup")).toBe(false);
    expect(isTrackingParam("event")).toBe(false);
    expect(isTrackingParam("tl")).toBe(false);
  });

  it("sanitises generated absolute and relative public URLs deterministically", () => {
    const input = "https://rout.be/jona/booking?event=e1&fbclid=abc&start=s1&ref=ad";
    expect(withoutTrackingParams(input)).toBe("https://rout.be/jona/booking?event=e1&start=s1");
    expect(withoutTrackingParams("/jona/booking?event=e1&utm_source=qr&start=s1")).toBe("/jona/booking?event=e1&start=s1");
    expect(withoutTrackingParams("/auth/continue?tl=nonce&gclid=ad")).toBe("/auth/continue?tl=nonce");
  });
});
