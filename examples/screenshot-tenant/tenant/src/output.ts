import { PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import type { Credentials, PresignedPost, PresignedPut } from "./envelope";

/** The only S3 operations the tenant uses. Narrow so tests and fakes stay small. */
export interface S3Like {
  send(command: PutObjectCommand): Promise<unknown>;
}

export function createS3(credentials: Credentials, region: string): S3Like {
  // Credentials are passed explicitly. The default provider chain would pick up the Lambda
  // execution role, which is a canary and must never be used (spec invariant 13, R-FN-03).
  return new S3Client({ region, credentials, maxAttempts: 3 });
}

/**
 * Marker error codes (R-FN-08). The base set is fixed; the screenshot task type adds INVALID_URL
 * and NAVIGATION_FAILED (R-SHOT-06). Nothing else may reach the marker.
 */
export const BASE_ERROR_CODES = ["INVALID_INPUT", "TIMEOUT", "OUTPUT_TOO_LARGE", "INTERNAL"] as const;
export const EXTENDED_ERROR_CODES = ["INVALID_URL", "NAVIGATION_FAILED"] as const;
export const MARKER_ERROR_CODES = [...BASE_ERROR_CODES, ...EXTENDED_ERROR_CODES] as const;
export type MarkerErrorCode = (typeof MARKER_ERROR_CODES)[number];

export interface StatusMarker {
  status: "ok" | "error";
  error_code?: MarkerErrorCode;
}

/** Serializes a marker containing only `status` and an optional fixed `error_code` (R-DSP-04). */
export function markerBody(marker: StatusMarker): string {
  if (marker.status === "ok") return JSON.stringify({ status: "ok" });
  if (!marker.error_code || !MARKER_ERROR_CODES.includes(marker.error_code)) {
    throw new Error("invalid marker error code");
  }
  return JSON.stringify({ status: "error", error_code: marker.error_code });
}

/** What the handler needs from an output channel, whether scoped credentials or presigned targets. */
export interface OutputSink {
  /** Create-if-absent claim. Returns false if another environment already holds it. */
  claim(): Promise<boolean>;
  putScreenshot(png: Uint8Array): Promise<void>;
  /** Must be the last write: the status updater treats this object as "the task is done". */
  putStatus(marker: StatusMarker): Promise<void>;
}

/**
 * Writes the tenant's results under its own prefix with vended credentials (`output_access =
 * scoped`). The session policy only allows s3:PutObject on this prefix, so a mistake here fails
 * with AccessDenied, not a leak.
 */
export class OutputWriter implements OutputSink {
  constructor(
    private readonly s3: S3Like,
    private readonly bucket: string,
    private readonly prefix: string,
  ) {}

  /**
   * Claims this task by creating `_started` with a conditional write. At-least-once async delivery
   * can run the same task in a second execution environment; only one environment wins the claim.
   */
  async claim(): Promise<boolean> {
    try {
      await this.s3.send(
        new PutObjectCommand({
          Bucket: this.bucket,
          Key: `${this.prefix}_started`,
          Body: "",
          IfNoneMatch: "*",
        }),
      );
      return true;
    } catch (err) {
      const e = err as { name?: string; $metadata?: { httpStatusCode?: number } };
      const code = e.$metadata?.httpStatusCode;
      if (e.name === "PreconditionFailed" || code === 412 || code === 409) return false;
      throw err;
    }
  }

  async putScreenshot(png: Uint8Array): Promise<void> {
    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: `${this.prefix}screenshot.png`,
        Body: png,
        ContentType: "image/png",
      }),
    );
  }

  async putStatus(marker: StatusMarker): Promise<void> {
    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: `${this.prefix}_status.json`,
        Body: markerBody(marker),
        ContentType: "application/json",
      }),
    );
  }
}

/** Minimal fetch shape so tests can supply a fake without mocking globals. */
export type FetchLike = (
  url: string,
  init: {
    method: string;
    headers?: Record<string, string>;
    body?: string | FormData;
    redirect: "error";
    signal: AbortSignal;
  },
) => Promise<{ status: number }>;

/** Fixed message: never includes the presigned URL, which is a bearer secret (R-FN-04). */
export class UploadError extends Error {
  constructor() {
    super("upload failed");
    this.name = "UploadError";
  }
}

const REQUEST_TIMEOUT_MS = 30_000;

/**
 * Writes results through presigned targets (`output_access = presigned`). No AWS credentials and no
 * signed AWS calls: the claim is a presigned PUT whose signature covers `If-None-Match` (R-OUT-09),
 * and the uploads are presigned POST policies.
 */
export class PresignedOutputWriter implements OutputSink {
  constructor(
    private readonly claimTarget: PresignedPut,
    private readonly screenshotTarget: PresignedPost,
    private readonly statusTarget: PresignedPost,
    private readonly doFetch: FetchLike = fetch as unknown as FetchLike,
  ) {}

  async claim(): Promise<boolean> {
    let status: number;
    try {
      ({ status } = await this.doFetch(this.claimTarget.url, {
        method: "PUT",
        headers: { "If-None-Match": "*" },
        body: "",
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }));
    } catch {
      throw new UploadError();
    }
    if (status >= 200 && status < 300) return true;
    if (status === 412 || status === 409) return false;
    throw new UploadError();
  }

  async putScreenshot(png: Uint8Array): Promise<void> {
    await this.post(this.screenshotTarget, new Blob([png as BlobPart], { type: "image/png" }));
  }

  async putStatus(marker: StatusMarker): Promise<void> {
    await this.post(this.statusTarget, new Blob([markerBody(marker)], { type: "application/json" }));
  }

  private async post(target: PresignedPost, file: Blob): Promise<void> {
    const form = new FormData();
    for (const [name, value] of Object.entries(target.fields)) form.append(name, value);
    form.append("file", file, "upload"); // S3 requires the file part to be last
    let status: number;
    try {
      ({ status } = await this.doFetch(target.url, {
        method: "POST",
        body: form,
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }));
    } catch {
      throw new UploadError();
    }
    if (status < 200 || status >= 300) throw new UploadError();
  }
}
