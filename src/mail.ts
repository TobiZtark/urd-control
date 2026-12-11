/** Sending email: through Resend's API when a key is set, otherwise printed to the log (for trying it out). */
export interface Mail {
  to: string;
  subject: string;
  text: string;
}
export type Mailer = (m: Mail) => Promise<void>;

export function mailer(opts: { resendApiKey?: string; from: string; log: (s: string) => void }): Mailer {
  if (!opts.resendApiKey) {
    return async (m) => opts.log(`email to ${m.to}: ${m.subject}\n${m.text}`);
  }
  return async (m) => {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { authorization: `Bearer ${opts.resendApiKey}`, "content-type": "application/json" },
      body: JSON.stringify({ from: opts.from, to: [m.to], subject: m.subject, text: m.text }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!r.ok) throw new Error(`email not sent: ${r.status} ${await r.text().catch(() => "")}`);
  };
}
