/**
 * P0 R37: last-verified intelligence snapshot (clearly labelled, never live).
 *
 * WHY. P0 R36 (stale-feed-policy.js) makes every LIVE route fail closed with HTTP 503 once the published feed is older
 * than the 6 h freshness contract. That is correct and stays exactly as it is. Its side effect during a publication
 * outage is a customer dashboard with nothing on it. This module is the separate, honest answer: the last publication
 * that PASSED verification, shown with its real age and an unmistakable STALE label, on its OWN route.
 *
 * WHAT IT IS NOT. It is not a way around R36:
 *   * a different route (/api/v1/intel/last-verified.json); no live route (/api/feed.json, /api/v1/intel/latest.json,
 *     /api/platform/stats, ...) changes behaviour and every one of them still returns 503 when stale;
 *   * the body says `stale: true` and `live_data_available: false`, carries `X-Sentinel-Freshness: STALE`, is `noindex`,
 *     and its edge TTL is capped at 60 s so the label flips as soon as a fresh publication exists;
 *   * a publication whose own contract checks fail (bad/missing/future timestamp, duplicate or malformed ids, count
 *     mismatch, empty), whose TLP classification is not verified, or which is older than SNAPSHOT_MAX_AGE_HOURS is NOT
 *     served at all (503, no items): old intelligence is never presented as reference material indefinitely.
 *
 * DATA BOUNDARY. Items go through exactly the projection the anonymous /api/v1/intel/latest.json route applies
 * (applyTierGateV2(item, "free") then stripPublicLatestPremiumFields), so this route discloses nothing an anonymous
 * caller was not already shown while the feed was fresh. Paid fields are never included, for any caller.
 *
 * Pure and dependency-light on purpose: the TLP verdict is passed in (index.js owns publicTlpJsonVerified), so node
 * --test can drive this directly.
 */
import { publicationEnvelope, MAX_PUBLIC_MANIFEST_AGE_HOURS } from "./freshness-contract.js";
import { applyTierGateV2 } from "./revenue-enforcement.js";
import { stripPublicLatestPremiumFields } from "./public-latest-premium-boundary.js";

export const SNAPSHOT_ROUTE = "/api/v1/intel/last-verified.json";
export const SNAPSHOT_SCHEMA = "last-verified-snapshot/1";
/** Hard ceiling on how old a publication may be and still be shown (labelled) as reference material. */
export const SNAPSHOT_MAX_AGE_HOURS = 720;
export const SNAPSHOT_MAX_ITEMS = 100;
/** Edge TTL cap (index.js strips the header). Short, so the STALE label disappears quickly after recovery. */
export const SNAPSHOT_EDGE_TTL_SECONDS = 60;
export const SNAPSHOT_STATES = Object.freeze({ CURRENT: "current", STALE: "stale_last_verified" });

const NO_STORE = Object.freeze({
  "Cache-Control": "no-store, max-age=0",
  "Pragma": "no-cache",
  "X-Content-Type-Options": "nosniff",
});

function unavailable(reason, extra = {}) {
  return {
    status: 503,
    headers: { ...NO_STORE },
    body: {
      error: "last_verified_snapshot_unavailable",
      reason,
      schema: SNAPSHOT_SCHEMA,
      snapshot: false,
      live_data_available: false,
      items: [],
      count: 0,
      ...extra,
      message: "No verified intelligence snapshot is available.",
    },
  };
}

function hoursLabel(ageSeconds) {
  const hours = Math.floor(ageSeconds / 3600);
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"}`;
  const days = Math.floor(hours / 24);
  return `${days} day${days === 1 ? "" : "s"}`;
}

/**
 * @param {object|null} feed         the stored public feed document exactly as read from R2 (null = missing/unreadable)
 * @param {{nowMs?: number, tlpVerified?: boolean}} opts  tlpVerified = publicTlpJsonVerified(feed), computed by the caller
 * @returns {{status: number, headers: Record<string,string>, body: object}}
 */
export function buildLastVerifiedSnapshot(feed, { nowMs = Date.now(), tlpVerified = false } = {}) {
  if (feed === null || feed === undefined) return unavailable("feed_unavailable");
  if (tlpVerified !== true) return unavailable("public_classification_unverified");

  // Reuse, not re-implement: the same contract that decides the live verdict decides eligibility here.
  const truth = publicationEnvelope(feed, nowMs, 0);
  const evaluation = truth.evaluation;
  // "degraded" = intelligence exists, is structurally valid and its timestamp parses, but it is older than the live limit.
  // Anything "unhealthy" (missing/invalid/future timestamp, empty, bad ids, count mismatch) is never shown.
  if (evaluation.status !== "ok" && evaluation.status !== "degraded") {
    return unavailable(evaluation.reason || "freshness_unverified", {
      generated_at: evaluation.intelligence.generated_at,
      freshness_status: truth.fields.freshness_status,
    });
  }
  const intel = evaluation.intelligence;
  const stale = evaluation.status === "degraded";
  if (typeof intel.age_seconds !== "number") return unavailable("freshness_unverified");
  if (intel.age_seconds > SNAPSHOT_MAX_AGE_HOURS * 3600) {
    return unavailable("snapshot_expired", {
      generated_at: intel.generated_at,
      age_seconds: intel.age_seconds,
      snapshot_max_age_seconds: SNAPSHOT_MAX_AGE_HOURS * 3600,
    });
  }

  const published = feed.items;
  const items = [];
  for (const raw of published) {
    if (items.length >= SNAPSHOT_MAX_ITEMS) break;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    items.push(stripPublicLatestPremiumFields(applyTierGateV2(raw, "free", null)));
  }

  const notice = stale
    ? `STALE - NOT CURRENT INTELLIGENCE. This is the last verified publication (generated ${intel.generated_at}, ` +
      `${hoursLabel(intel.age_seconds)} ago). It is shown for reference only and must not be used as current threat ` +
      `intelligence. Live intelligence is unavailable until a new verified publication is released.`
    : "Current verified publication.";

  return {
    status: 200,
    headers: {
      ...truth.headers,
      "X-Sentinel-Snapshot": "last-verified",
      "X-Sentinel-Edge-Ttl": String(SNAPSHOT_EDGE_TTL_SECONDS),
      "Cache-Control": `public, max-age=${SNAPSHOT_EDGE_TTL_SECONDS}, must-revalidate`,
      "X-Content-Type-Options": "nosniff",
      ...(stale ? { "X-Robots-Tag": "noindex, nofollow" } : {}),
    },
    body: {
      schema: SNAPSHOT_SCHEMA,
      snapshot: true,
      snapshot_state: stale ? SNAPSHOT_STATES.STALE : SNAPSHOT_STATES.CURRENT,
      stale,
      live_data_available: !stale,
      notice,
      generated_at: intel.generated_at,
      age_seconds: intel.age_seconds,
      live_max_age_seconds: Math.round(MAX_PUBLIC_MANIFEST_AGE_HOURS * 3600),
      snapshot_max_age_seconds: SNAPSHOT_MAX_AGE_HOURS * 3600,
      publication_state: truth.fields.publication_state,
      freshness_status: truth.fields.freshness_status,
      freshness_reason: truth.fields.freshness_reason,
      projection: "free_tier_public",
      total_in_publication: published.length,
      count: items.length,
      truncated: published.length > items.length,
      items,
    },
  };
}
