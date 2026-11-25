import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { MobileStudioStage } from "@/components/dashboard/editor/MobileStudioStage";
import { DEFAULT_DISPLAY_PREFS } from "@/lib/profile-display";
import type { ProfileRecord } from "@/lib/profile";

const profile = { id: "x", username: "marijke", display_name: "Marijke Peeters", tagline: "Fotograaf in Gent", avatar_url: null, theme: "light", card_style: "default",
  blocks: [{ id: "1", kind: "link", label: "Mijn website", value: "https://example.com" }, { id: "2", kind: "link", label: "Portfolio", value: "https://example.org" }, { id: "3", kind: "link", label: "Nieuwsbrief", value: "https://example.net" }],
  verified: false, status: "active", display_prefs: DEFAULT_DISPLAY_PREFS } as unknown as ProfileRecord;

export const Route = createFileRoute("/dev/stage-check")({ component: Page });
function Page() {
  const [tab, setTab] = useState<"links" | "design" | "analytics" | "settings" | "identity">("links");
  return <div className="p-3"><div className="h-14" />
    <MobileStudioStage previewDraft={profile} free tab={tab} onTabChange={setTab} onExpand={() => {}}
      tabs={[{ id: "links", icon: "content", label: "Inhoud" }, { id: "design", icon: "design", label: "Design" }, { id: "analytics", icon: "analytics", label: "Analytics" }, { id: "settings", icon: "settings", label: "Instellingen" }, { id: "identity", icon: "identity", label: "Identiteit" }]} />
    <div className="mt-4 space-y-3">{Array.from({ length: 12 }).map((_, i) => <div key={i} className="h-20 rounded-xl border border-border p-3 text-sm">Paneel {tab} {i}</div>)}</div></div>;
}
