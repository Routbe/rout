import * as React from "react";
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { RoutButtonKit } from "./RoutButtonKit";
import { ROUT_BUTTON_LABELS, routButtonSnippet } from "@/lib/oauth/button-kit";

describe("RoutButtonKit preview", () => {
  it("renders the snippet button as React markup, never raw HTML", () => {
    const { container } = render(<RoutButtonKit />);
    const previews = container.querySelectorAll("button.rout-button");
    // Dark + light preview of the default (login) mode.
    expect(previews).toHaveLength(2);
    expect(container.querySelector("button.rout-button--dark")).toBeTruthy();
    expect(container.querySelector("button.rout-button--light")).toBeTruthy();
    for (const preview of previews) {
      // Non-submitting, unfocusable, aria-hidden wrapper.
      expect(preview.getAttribute("type")).toBe("button");
      expect(preview.getAttribute("tabindex")).toBe("-1");
      expect(preview.closest("[aria-hidden]")).toBeTruthy();
      expect(preview.textContent).toContain(ROUT_BUTTON_LABELS.login);
      // The official logo, rendered as SVG elements.
      expect(preview.querySelector("svg path")).toBeTruthy();
    }
    expect(container.querySelector("form")).toBeNull();
  });

  it("preview and copied snippet carry the same class and label per mode/theme", () => {
    for (const mode of ["login", "connect", "verify"] as const) {
      for (const theme of ["dark", "light"] as const) {
        const snippet = routButtonSnippet(mode, theme);
        expect(snippet).toContain(`class="rout-button rout-button--${theme}"`);
        expect(snippet).toContain(`<span>${ROUT_BUTTON_LABELS[mode]}</span>`);
      }
    }
  });
});
