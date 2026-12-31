import * as React from "react";
import { renderToString } from "react-dom/server";
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { CspNonceProvider, DynStyle } from "@/shared/components/DynStyle";

describe("DynStyle", () => {
  it("SSR renders a nonce'd scoped style element and no style attribute", () => {
    const html = renderToString(
      <CspNonceProvider nonce="abc123">
        <DynStyle style={{ color: "#123456", width: 96 }}>
          <span className="font-medium">hello</span>
        </DynStyle>
      </CspNonceProvider>,
    );
    expect(html).not.toContain('style="');
    expect(html).toContain('nonce="abc123"');
    const className = /class="font-medium (rdyn-[a-zA-Z0-9]+)"/.exec(html)?.[1];
    expect(className).toBeTruthy();
    expect(html).toContain(`.${className}.${className}{color:#123456;width:96px}`);
  });

  it("SSR emits one style element per unique declaration block", () => {
    const html = renderToString(
      <CspNonceProvider nonce="abc123">
        <DynStyle style={{ color: "#123456" }}>
          <span>one</span>
        </DynStyle>
        <DynStyle style={{ color: "#123456" }}>
          <span>two</span>
        </DynStyle>
        <DynStyle style={{ color: "#654321" }}>
          <span>three</span>
        </DynStyle>
      </CspNonceProvider>,
    );
    expect(html.split("<style")).toHaveLength(3);
    expect(html).not.toContain('style="');
  });

  it("SSR drops injection attempts from user data", () => {
    const html = renderToString(
      <CspNonceProvider nonce="abc123">
        <DynStyle style={{ color: "red}</style><script>alert(1)</script>", background: "#fff" }}>
          <span>hello</span>
        </DynStyle>
      </CspNonceProvider>,
    );
    expect(html).not.toContain("alert(1)");
    expect(html).toContain("background:#fff");
  });

  it("client mount applies declarations through CSSOM and renders no style element", () => {
    const { container, rerender, unmount } = render(
      <DynStyle style={{ color: "rgb(1, 2, 3)", width: 96 }}>
        <span className="font-medium">hello</span>
      </DynStyle>,
    );
    const span = container.querySelector("span")!;
    expect(container.querySelector("style")).toBeNull();
    expect(span.style.color).toBe("rgb(1, 2, 3)");
    expect(span.style.width).toBe("96px");
    expect(span.className).toContain("font-medium");

    rerender(
      <DynStyle style={{ color: "rgb(4, 5, 6)" }}>
        <span className="font-medium">hello</span>
      </DynStyle>,
    );
    expect(span.style.color).toBe("rgb(4, 5, 6)");
    expect(span.style.width).toBe("");

    unmount();
    expect(span.style.color).toBe("");
  });

  it("composes the child's own ref", () => {
    const ref = React.createRef<HTMLSpanElement>();
    render(
      <DynStyle style={{ color: "red" }}>
        <span ref={ref}>hello</span>
      </DynStyle>,
    );
    expect(ref.current?.tagName).toBe("SPAN");
    expect(ref.current?.style.color).toBe("red");
  });

  it("styles a portal child that only mounts later, via the ref callback", () => {
    const PortalChild = React.forwardRef<HTMLDivElement, { open: boolean; className?: string }>(
      ({ open, className }, ref) => (open ? <div ref={ref} className={className}>menu</div> : null),
    );
    const { container, rerender } = render(
      <DynStyle style={{ color: "rgb(7, 8, 9)" }}>
        <PortalChild open={false} />
      </DynStyle>,
    );
    expect(container.querySelector("div")).toBeNull();
    rerender(
      <DynStyle style={{ color: "rgb(7, 8, 9)" }}>
        <PortalChild open />
      </DynStyle>,
    );
    expect(container.querySelector("div")!.style.color).toBe("rgb(7, 8, 9)");
    expect(container.querySelector("style")).toBeNull();
  });

  it("renders the child untouched when there is nothing to apply", () => {
    const { container } = render(
      <DynStyle style={undefined}>
        <span className="font-medium">hello</span>
      </DynStyle>,
    );
    expect(container.innerHTML).toBe('<span class="font-medium">hello</span>');
  });
});
