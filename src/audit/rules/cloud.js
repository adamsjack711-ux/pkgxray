"use strict";

const { stripComments, clipAround } = require("../text");

// --- Cloud instance-metadata / secret-store access -------------------------
// The link-local instance-metadata endpoints. Reaching these hands back
// short-lived IAM/service-account credentials for the whole host, which is why
// the 2025-26 worm families (Shai-Hulud and its Mini/2.0 descendants) harvest
// them from every major provider. AWS/ECS use link-local IPv4, GCP uses a
// magic DNS name, Azure shares the AWS IP but with its own token path.
const CLOUD_METADATA_ENDPOINT_REGEX =
  /169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|\/latest\/meta-data\/|\/computeMetadata\/v1\/|\/metadata\/identity\/oauth2\/token/i;
// Managed secret stores — the other half of the same harvest. These are the
// API hostnames and the operation names that read a secret's plaintext.
// Every alternative is anchored on a literal, and the one variable-length run
// (the AWS region) is explicitly bounded. An UNBOUNDED leading `[a-z0-9-]+`
// before a literal suffix — e.g. `[a-z0-9-]+\.vault\.azure\.net` — backtracks
// quadratically over a long letter run and cost this rule 47s on the
// de-obfuscation perf fixture; match the distinctive suffix instead.
const CLOUD_SECRET_STORE_REGEX =
  /secretsmanager\.[a-z0-9-]{1,32}\.amazonaws\.com|\bGetSecretValue\b|secretmanager\.googleapis\.com|\bAccessSecretVersion\b|\.vault\.azure\.net|\/v1\/secret\/data\/|\bVAULT_TOKEN\b/i;

// --- Cloud metadata / secret-store harvest ---------------------------------
// Deliberately does NOT fire on plain library code. Every cloud SDK legitimately
// reads IMDS — that is how ambient credentials work — so flagging the endpoint
// on its own would put `@aws-sdk/*`, `@google-cloud/*` and `@azure/*` into
// review for doing their job. What has no legitimate story is reaching that
// endpoint from code that runs at INSTALL time, or next to an exfil sink. Both
// corroborators below are ones the engine already trusts elsewhere.
function inspectCloudMetadataAccess(
  file, content, lower, findings, isLifecycle, hasBulkEnv, exfilDomain, normalized, normChanged
) {
  // Matched against COMMENT-STRIPPED text. The metadata IP is quoted constantly
  // in SSRF-defense code and in the comments explaining why it is blocked —
  // pkgxray's own network guards do exactly that, and self-scanned as a HIGH
  // until this was applied. A comment does not reach the endpoint.
  const codeText = stripComments(content, file.path);
  const codeNorm = normChanged ? stripComments(normalized, file.path) : codeText;
  const testBoth = (re) => re.test(codeText) || (normChanged && re.test(codeNorm));
  const endpoint = testBoth(CLOUD_METADATA_ENDPOINT_REGEX);
  const secretStore = testBoth(CLOUD_SECRET_STORE_REGEX);
  if (!endpoint && !secretStore) return;

  const target = endpoint
    ? CLOUD_METADATA_ENDPOINT_REGEX.exec(codeText)
    : CLOUD_SECRET_STORE_REGEX.exec(codeText);
  const idx = target ? target.index : 0;
  const what = endpoint ? "the cloud instance-metadata service" : "a managed secret store";

  // Install-time reach is the unambiguous shape: a postinstall hook has no
  // business holding the host's IAM credentials.
  if (isLifecycle) {
    findings.push({
      severity: "high",
      category: "cloud-metadata-access",
      file: file.path,
      keepHighInTests: true,
      snippet: clipAround(content, idx),
      rationale:
        `Reads ${what} from code that runs at install time. Install hooks have no legitimate need for the host's IAM / service-account credentials, and harvesting them is the credential-theft step of the Shai-Hulud worm family.`
    });
    return;
  }

  // Runtime code, but co-located with an exfil sink or a whole-environment
  // harvest — the theft chain rather than an SDK credential lookup.
  if (exfilDomain || hasBulkEnv) {
    findings.push({
      severity: "high",
      category: "cloud-metadata-access",
      file: file.path,
      snippet: clipAround(content, idx),
      rationale:
        `Reads ${what} in a file that also ${exfilDomain ? `reaches a flagged exfiltration host (${exfilDomain})` : "harvests the entire process environment"}. Cloud credentials read next to an exfiltration sink is theft, not an SDK credential lookup.`
    });
    return;
  }

  // Runtime code with no exfil corroborator. The discriminator that separates a
  // credential provider from a harvester is where the credentials GO: an SDK
  // reads the metadata endpoint and returns the result, while a harvester
  // forwards it to a SECOND host. Requiring an outbound destination that isn't
  // itself the metadata service keeps `@aws-sdk/credential-provider-imds` and
  // its GCP/Azure equivalents silent, which is the whole point — ambient
  // credential lookup is how cloud SDKs are supposed to work.
  if (hasExternalNetworkDestination(codeText)) {
    findings.push({
      severity: "medium",
      category: "cloud-metadata-access",
      file: file.path,
      snippet: clipAround(content, idx),
      rationale:
        `Reads ${what} and also contacts an unrelated external host in the same file. A cloud SDK reads these credentials and returns them; forwarding them to a second destination is the harvest shape — flagged for review.`
    });
  }
}

// Any absolute http(s) URL whose host is NOT a metadata / link-local / loopback
// address. Used to tell "reads ambient credentials" (one endpoint, the SDK
// shape) apart from "reads ambient credentials and ships them somewhere" (two
// endpoints, the harvest shape).
const ABSOLUTE_URL_HOST_RE = /https?:\/\/([A-Za-z0-9._-]+(?::\d+)?)/gi;
const NON_EXTERNAL_HOST_RE =
  /^(?:169\.254\.|metadata\.google\.internal|localhost|127\.|0\.0\.0\.0|\[?::1)/i;

function hasExternalNetworkDestination(content) {
  ABSOLUTE_URL_HOST_RE.lastIndex = 0;
  let m;
  while ((m = ABSOLUTE_URL_HOST_RE.exec(content)) !== null) {
    if (!NON_EXTERNAL_HOST_RE.test(m[1])) return true;
  }
  return false;
}

module.exports = { inspectCloudMetadataAccess };
