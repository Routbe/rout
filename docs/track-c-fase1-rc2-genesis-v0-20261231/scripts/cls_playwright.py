#!/usr/bin/env python3
"""Playwright CLS check: must be exactly 0. Usage: cls_playwright.py <html-path>"""
import pathlib, sys
from playwright.sync_api import sync_playwright

path = pathlib.Path(sys.argv[1]).resolve()
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page.goto(path.as_uri())
    page.wait_for_timeout(1500)
    cls = page.evaluate("""() => new Promise(res => {
      let total = 0;
      new PerformanceObserver(list => {
        for (const e of list.getEntries()) if (!e.hadRecentInput) total += e.value;
      }).observe({type: 'layout-shift', buffered: true});
      setTimeout(() => res(total), 500);
    })""")
    browser.close()
print(f"CLS={cls}")
assert cls == 0, f"CLS {cls} != 0"
print("PASS playwright CLS 0")
