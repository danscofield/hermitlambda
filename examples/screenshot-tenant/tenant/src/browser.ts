import chromium from "@sparticuz/chromium";
import puppeteer, { type Browser } from "puppeteer-core";
import type { ScreenshotInput } from "./envelope";
import { startTlsForwarder, type Forwarder } from "./tls-forwarder";
import { isAllowedRequestUrl } from "./url-policy";

export const MAX_PNG_BYTES = 20 * 1024 * 1024;
const MAX_FULL_PAGE_HEIGHT = 16000;

export class OutputTooLargeError extends Error {
  constructor() {
    super("screenshot exceeds size limit");
    this.name = "OutputTooLargeError";
  }
}

/** The subset of a browser the screenshot logic needs. Lets tests and fakes stand in for Chrome. */
export interface BrowserLike {
  screenshot(url: URL, input: ScreenshotInput, navTimeoutMs: number): Promise<Uint8Array>;
  close(): Promise<void>;
}

/**
 * Removes the Lambda execution role credentials from the environment handed to Chrome. This is
 * hygiene, not a security boundary (the role is a canary, spec invariant 13).
 */
export function sanitizedEnv(env: NodeJS.ProcessEnv): Record<string, string> {
  const blocked = new Set(["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]);
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (value !== undefined && !blocked.has(key)) out[key] = value;
  }
  return out;
}

/** "host:port" -> { host, port }. Throws on anything else so a misconfiguration fails closed. */
export function parseProxyAddress(value: string | undefined): { host: string; port: number } {
  const match = /^([a-zA-Z0-9.-]+):([0-9]{1,5})$/.exec(value ?? "");
  const port = match ? Number(match[2]) : 0;
  if (!match || port < 1 || port > 65535) throw new Error("EGRESS_PROXY must be host:port");
  return { host: match[1]!, port };
}

/**
 * Chrome's only proxy is the in-process TLS forwarder on loopback (see tls-forwarder.ts), which
 * sends everything on to the egress proxy. Chrome resolves no names at all: the forwarder is an
 * IP literal and every other name maps to NOTFOUND. Chrome trusts the forwarder's ephemeral key
 * and nothing else self-signed. (`--disable-features=EncryptedClientHello` was dropped: the
 * headless shell ignores it and always sends GREASE ECH, which the egress proxy refuses.)
 */
export function chromeArgs(forwarder: { port: number; spkiSha256: string }): string[] {
  return [
    ...chromium.args,
    // All traffic goes through the forwarder, including requests to loopback names.
    `--proxy-server=http://127.0.0.1:${forwarder.port}`,
    "--proxy-bypass-list=<-loopback>",
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    `--ignore-certificate-errors-spki-list=${forwarder.spkiSha256}`,
    "--disable-quic",
    "--disable-background-networking",
    "--disable-extensions",
    "--disable-sync",
    "--no-first-run",
    "--mute-audio",
  ];
}
export async function launchChrome(proxy: { host: string; port: number }): Promise<BrowserLike> {
  chromium.setGraphicsMode = false;
  const forwarder = await startTlsForwarder({ upstream: proxy });
  try {
    const browser = await puppeteer.launch({
      args: await puppeteer.defaultArgs({ args: chromeArgs(forwarder), headless: "shell" }),
      executablePath: await chromium.executablePath(),
      headless: "shell",
      env: sanitizedEnv(process.env),
      defaultViewport: null,
      handleSIGINT: false,
      handleSIGTERM: false,
      handleSIGHUP: false,
    });
    return new PuppeteerBrowser(browser, forwarder);
  } catch (err) {
    await forwarder.close();
    throw err;
  }
}
class PuppeteerBrowser implements BrowserLike {
  constructor(
    private readonly browser: Browser,
    private readonly forwarder: Forwarder,
  ) {}

  async screenshot(url: URL, input: ScreenshotInput, navTimeoutMs: number): Promise<Uint8Array> {
    // Refuse downloads at the browser level.
    const session = await this.browser.target().createCDPSession();
    await session.send("Browser.setDownloadBehavior", { behavior: "deny" });

    const context = await this.browser.createBrowserContext();
    try {
      const page = await context.newPage();
      await page.setViewport({ width: input.width, height: input.height, deviceScaleFactor: 1 });
      await page.setRequestInterception(true);
      page.on("request", (request) => {
        if (isAllowedRequestUrl(request.url())) {
          void request.continue().catch(() => {});
        } else {
          void request.abort("blockedbyclient").catch(() => {});
        }
      });
      page.setDefaultNavigationTimeout(navTimeoutMs);

      await page.goto(url.toString(), { waitUntil: input.waitUntil, timeout: navTimeoutMs });
      if (input.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, input.delayMs));

      let png: Uint8Array;
      if (input.fullPage) {
        const scrollHeight = await page.evaluate(
          () => document.documentElement.scrollHeight,
        );
        const height = Math.max(1, Math.min(scrollHeight, MAX_FULL_PAGE_HEIGHT));
        png = await page.screenshot({
          type: "png",
          clip: { x: 0, y: 0, width: input.width, height },
          captureBeyondViewport: true,
        });
      } else {
        png = await page.screenshot({ type: "png" });
      }
      if (png.byteLength > MAX_PNG_BYTES) throw new OutputTooLargeError();
      return png;
    } finally {
      await context.close().catch(() => {});
    }
  }

  async close(): Promise<void> {
    await this.browser.close().catch(() => {});
    await this.forwarder.close().catch(() => {});
  }
}
