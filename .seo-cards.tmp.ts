import { PAGE_CARDS } from "./src/lib/page-cards";
import { PRESS_KITS } from "./src/lib/press/press-kit";
import { brandTitle } from "./src/lib/page-title";
for (const [k, c] of Object.entries(PAGE_CARDS)) for (const [l, t] of Object.entries(c.text)) {
  const bt = brandTitle(t.title);
  if (bt.length < 20 || bt.length > 60 || t.description.length < 120 || t.description.length > 155) console.log(k, l, bt.length, JSON.stringify(bt), t.description.length);
}
console.log(Object.keys(await import("./src/lib/press/press-kit")));
