import { useTranslation } from "react-i18next";
import { useState, type CSSProperties } from "react";
import { CalendarClock, Loader2, Lock } from "lucide-react";
import { toast } from "sonner";
import { useQuery } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { useNavigate } from "@tanstack/react-router";
import { Button } from "@/components/ui/button";
import { getNextBookingSlots } from "@/lib/booking-engine/booking.functions";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Altcha } from "@/components/Altcha";
import { takeProof } from "@/lib/altcha-client";
import { getProfileBookingKey, requestBooking } from "@/lib/booking.functions";
import { b64uDecode, b64uEncode } from "@/lib/booking-engine/sealed-booking";
import {
  BOOKING_MESSAGE_MAX,
  BOOKING_TIME_SLOTS,
  todayIso,
  type BookingConfig,
} from "@/lib/booking";
import { DynStyle } from "@/components/DynStyle";

/**
 * Publieke boekingskaart. Modus "direct" toont het ROUT-aanvraagformulier,
 * modus "embed" opent een Cal.com/Google-agenda in een overlay.
 */
export function BookingCard({
  handle,
  config,
  style,
}: {
  handle: string;
  config: BookingConfig;
  style: CSSProperties;
}) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const nextSlots = useServerFn(getNextBookingSlots);
  const availability = useQuery({
    queryKey: ["profile-booking-slots", handle, config.eventTypeId],
    queryFn: () => nextSlots({ data: { handle, eventTypeId: config.eventTypeId } }),
    enabled: config.mode === "direct" && config.showSlots,
    staleTime: 60_000,
    retry: false,
  });
  const openBooking = (start?: string) => {
    const event = availability.data?.eventTypeId ?? config.eventTypeId;
    if (config.mode === "direct" && (config.showSlots || event)) {
      void navigate({ to: "/$username/booking", params: { username: handle }, search: { event: event ?? undefined, start } });
    } else setOpen(true);
  };
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [date, setDate] = useState("");
  const [time, setTime] = useState<string>(BOOKING_TIME_SLOTS[0]);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  const embedUrl = config.embedUrl.trim();
  const embed = embedUrl
    ? embedUrl.includes("?")
      ? `${embedUrl}&embed=true`
      : `${embedUrl}?embed=true`
    : "";

  const hostKeyFn = useServerFn(getProfileBookingKey);
  const send = useServerFn(requestBooking);

  /**
   * Name, e-mail and message are sealed in the crypto worker for the host's
   * booking key (RVE1, ML-KEM-1024 + X25519); only the envelope leaves the browser.
   */
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    try {
      const key = await hostKeyFn({ data: { handle } });
      if (!key.ok) {
        toast.error(t(key.reason === "unavailable" ? "profile.sealedUnavailable" : "profile.sealedHostKeyMissing"));
        return;
      }
      const publicKey = b64uDecode(key.publicKey);
      if (!publicKey) {
        toast.error(t("profile.sealedHostKeyMissing"));
        return;
      }
      const { enclave } = await import("@/lib/crypto-enclave/client");
      // Sealing and the BLAKE3 proof-of-work both run in the crypto worker.
      const sealed = await enclave.booking.seal([{ ref: key.ref, publicKey }], {
        name: name.trim(),
        email: email.trim().toLowerCase(),
        ...(message.trim() ? { note: message.trim().slice(0, BOOKING_MESSAGE_MAX) } : {}),
      }, { purpose: "inquiry" });
      publicKey.fill(0);
      const copy = sealed.hosts[0];
      if (!copy || copy.ref !== key.ref || !sealed.pow) throw new Error("seal");
      const envelope = b64uEncode(copy.envelope);
      for (const c of sealed.hosts) c.envelope.fill(0);
      const res = await send({
        data: {
          handle,
          preferredDate: date,
          preferredTime: time,
          sealed: { pid: sealed.payloadId, ref: copy.ref, envelope },
          pow: sealed.pow,
          altcha: await takeProof(),
        },
      });
      if (res.ok) {
        setDone(true);
        setName("");
        setEmail("");
        setMessage("");
        toast.success(t("profile.sealedSent"));
      } else {
        toast.error(
          t(
            res.reason === "unavailable" ? "profile.sealedUnavailable"
              : res.reason === "host_key_missing" ? "profile.sealedHostKeyMissing"
              : res.reason === "past_date" ? "profile.sealedPastDate"
              : res.reason === "rate_limited" ? "profile.requestRateLimited"
              : "profile.requestFailed",
          ),
        );
      }
    } catch {
      toast.error(t("profile.requestFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <DynStyle style={style}><Button
        type="button"
        variant="ghost"
        onClick={() => openBooking()}
        className="flex min-h-12 w-full items-center gap-3 px-4 py-3 text-sm font-medium transition-opacity hover:opacity-80"

      >
        <CalendarClock className="h-4 w-4 shrink-0" aria-hidden />
        <span className="min-w-0 flex-1 truncate text-center">
          {config.title || t("profile.bookingTitle")}
        </span>
        <span className="h-4 w-4 shrink-0" aria-hidden />
      </Button></DynStyle>
      {config.mode === "direct" && config.showSlots && (
        <div className="flex flex-wrap justify-center gap-2 py-2">
          {availability.isLoading && <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" aria-hidden />}
          {availability.data?.slots.slice(0, 3).map((start) => (
            <Button key={start} variant="soft" size="sm" onClick={() => openBooking(start)}>
              {new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(start))}
            </Button>
          ))}
          {availability.data && availability.data.slots.length === 0 && <p className="text-xs text-muted-foreground">{t("booking.public.noSlots")}</p>}
        </div>
      )}

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className={config.mode === "embed" ? "max-w-3xl p-0" : "max-w-md"}>
          <DialogHeader className={config.mode === "embed" ? "px-4 pt-4" : undefined}>
            <DialogTitle>{config.title || t("profile.bookingTitle")}</DialogTitle>
          </DialogHeader>

          {config.mode === "embed" ? (
            embed ? (
              <iframe
                src={embed}
                title={config.title || t("profile.bookingCalendar")}
                className="h-[70vh] w-full rounded-b-lg border-0"
                loading="lazy"
                referrerPolicy="no-referrer-when-downgrade"
              />
            ) : (
              <p className="px-1 pb-4 text-sm text-muted-foreground">
                 {t("profile.calendarNotSet")} </p>
            )
          ) : done ? (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-900">
               {t("profile.sealedSent")} </div>
          ) : (
            <form onSubmit={submit} className="space-y-3">
              {config.note && <p className="text-sm text-muted-foreground">{config.note}</p>}
              <p className="text-xs text-muted-foreground"> {t("profile.duration")} {config.duration}  {t("profile.minutes")} </p>

              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="booking-name">
                   {t("profile.fullName")} </label>
                <input
                  id="booking-name"
                  required
                  maxLength={120}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full rounded-md border border-border bg-transparent px-3 py-2 text-sm outline-none"
                />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="booking-email">
                   {t("profile.email")} </label>
                <input
                  id="booking-email"
                  type="email"
                  required
                  maxLength={200}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-md border border-border bg-transparent px-3 py-2 text-sm outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <label className="text-xs font-medium" htmlFor="booking-date">
                     {t("profile.date")} </label>
                  <input
                    id="booking-date"
                    type="date"
                    required
                    min={todayIso()}
                    value={date}
                    onChange={(e) => setDate(e.target.value)}
                    className="w-full rounded-md border border-border bg-transparent px-3 py-2 text-sm outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium" htmlFor="booking-time">
                     {t("profile.time")} </label>
                  <select
                    id="booking-time"
                    required
                    value={time}
                    onChange={(e) => setTime(e.target.value)}
                    className="w-full rounded-md border border-border bg-transparent px-3 py-2 text-sm outline-none"
                  >
                    {BOOKING_TIME_SLOTS.map((slot) => (
                      <option key={slot} value={slot}>
                        {slot}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="booking-message">
                   {t("profile.bookingMessage")} </label>
                <textarea
                  id="booking-message"
                  rows={3}
                  maxLength={BOOKING_MESSAGE_MAX}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  className="w-full rounded-md border border-border bg-transparent px-3 py-2 text-sm outline-none"
                />
                <p className="text-right text-[11px] text-muted-foreground">
                  {message.length}/{BOOKING_MESSAGE_MAX}
                </p>
              </div>

              <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
                {t("profile.sealedHint")}
              </p>

              <Altcha />

              <button
                type="submit"
                disabled={busy}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-foreground px-4 py-2.5 text-sm font-medium text-background transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
                 {t("profile.requestBooking")} </button>
            </form>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}
