import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
vi.mock("@/shared/i18n", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/profile/ProfileView", () => ({ ProfileView: () => <div data-testid="live-preview" /> }));
import { MobileStudioStage } from "./MobileStudioStage";
import type { ProfileRecord } from "@/shared/lib/profile";

const tabs = [{ id: "links", icon: "content", label: "Inhoud" }, { id: "design", icon: "design", label: "Design" }] as const;
const stage = (onTabChange = vi.fn(), onExpand = vi.fn()) =>
  render(<MobileStudioStage previewDraft={{} as ProfileRecord} free tabs={tabs} tab="links" onTabChange={onTabChange} onExpand={onExpand} />);

describe("mobile Studio stage", () => {
  it("starts as the slim button row without the preview", () => {
    window.localStorage.clear();
    stage();
    expect(screen.queryByTestId("live-preview")).toBeNull();
    expect(screen.getAllByRole("tab")).toHaveLength(2);
  });
  it("reopens the preview on the next visit once the member opened it", () => {
    window.localStorage.clear();
    const first = stage();
    fireEvent.click(screen.getByRole("button", { name: "studio.stage.show" }));
    first.unmount();
    stage();
    expect(screen.getByTestId("live-preview")).toBeInTheDocument();
  });
  it("keeps the preview in view and switches sections from the side buttons", () => {
    window.localStorage.setItem("rout.studio.mobileStage.open", "1");
    const change = vi.fn();
    stage(change);
    expect(screen.getByTestId("live-preview")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Design" }));
    expect(change).toHaveBeenCalledWith("design");
  });
  it("keeps the section buttons when the preview is hidden", () => {
    window.localStorage.setItem("rout.studio.mobileStage.open", "1");
    stage();
    fireEvent.click(screen.getByRole("button", { name: "studio.stage.hide" }));
    expect(screen.queryByTestId("live-preview")).toBeNull();
    expect(screen.getAllByRole("tab")).toHaveLength(2);
  });
  it("opens the full-size preview on request", () => {
    window.localStorage.setItem("rout.studio.mobileStage.open", "1");
    const expand = vi.fn();
    stage(vi.fn(), expand);
    fireEvent.click(screen.getByRole("button", { name: "studio.stage.expand" }));
    expect(expand).toHaveBeenCalledTimes(1);
  });
});
