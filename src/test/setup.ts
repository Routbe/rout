import "@testing-library/jest-dom/vitest";

if (typeof window !== "undefined") {
Object.defineProperty(window, "scrollTo", {
  writable: true,
  value: () => {},
});
// jsdom >= 27 reports ontouchstart, which would make every test a touch
// device (detectTouch) and hide the non-touch paths under test. The test
// environment is a desktop browser; touch tests stub their own probe.
delete (window as { ontouchstart?: unknown }).ontouchstart;
Object.defineProperty(window, "matchMedia", {
  writable: true,
  value: (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => {},
  }),
});
}

// Tests never reach a real database: the runtime and operator connection strings are removed
// before any test file runs, so an unmocked query fails instead of touching production (egress).
// A test that needs a connection sets its own fake value and mocks the driver.
delete process.env["DATABASE_URL"];
delete process.env["MIGRATION_URL"];
delete process.env["OMNI_DATABASE_URL"];
// The TLS gate must start unset in tests: an ambient CA would silently
// change the policy under test. Tests that need it stub their own values.
delete process.env["DATABASE_TLS_CA_PEM"];
delete process.env["DATABASE_TLS_CERT_PEM"];
delete process.env["DATABASE_TLS_KEY_PEM"];
delete process.env["DATABASE_TLS_SERVERNAME"];
