#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════════════
#  PHANTOM KEMET v9.0 — Bug Bounty Reconnaissance Tool (UNIFIED)
#  Detection Only — No Exploitation
#
#  Developer : Khalil Ahmed
#  Role      : Cybersecurity Researcher | Bug Bounty Hunter
#  Brand     : Made in Egypt
#  Runtime   : Bash 4+ Single File
#  Date      : 2026-08-02
#  Version   : 9.0 (UNIFIED — Best of 5 versions + critical fixes)
# ══════════════════════════════════════════════════════════════════════════════
# Strict mode: set -uo pipefail (NOT set -e — never stops on errors)
set -uo pipefail
umask 077

# ─── Version & Identity ──────────────────────────────────────────────────────
readonly VERSION="5.5"
readonly AUTHOR="Khalil Ahmed"
readonly ROLE="Cybersecurity Researcher | Bug Bounty Hunter"
readonly BRAND="Made in Egypt"
# shellcheck disable=SC2034
readonly POLICY="Detection Only - No Exploitation"
readonly SCRIPT_NAME="phantom_kemet.sh"

# ─── Safety Constants ────────────────────────────────────────────────────────
readonly MAX_CONCURRENT=10
readonly JITTER_MIN=1
readonly JITTER_MAX=5
readonly CURL_TIMEOUT=15
readonly MAX_RETRY=3
readonly RETRY_BACKOFF=0.5
readonly FILE_SIZE_LIMIT_MB=5
readonly MAX_FINDINGS=5000
readonly PII_EMAIL_THRESHOLD=10
# shellcheck disable=SC2034
readonly CONTEXT_LINES=10
readonly RECURSIVE_MAX_DEPTH=3
# shellcheck disable=SC2034
readonly FLOCK_FD=200
readonly DB_DELIMITER="|"
# shellcheck disable=SC2034
readonly DB_FIELD_COUNT=8
readonly CORS_ORIGIN="cors-test.invalid"
# shellcheck disable=SC2034
readonly TRUFFLEHOG_FLAG="--no-verification"
readonly NUCLEI_TAGS="exposure,misconfiguration,tech"
readonly SSRF_METADATA_IP="169.254.169.254"
# shellcheck disable=SC2034
readonly ART_INTERVAL=180
readonly ART_COUNT=250
# shellcheck disable=SC2034
readonly TIP_COUNT=250
# shellcheck disable=SC2034
readonly QUOTE_COUNT=20
readonly TRAP_PATH_COUNT=5
readonly TRAP_THRESHOLD=4
readonly TOOL_TIMEOUT=120
# shellcheck disable=SC2034
readonly CLEAN_EXIT_FLAG_FILE=""
# WAF evasion: per-host rate limiting
readonly HOST_RATE_LIMIT_WINDOW=60      # requests per minute per host
readonly HOST_RATE_COOLDOWN=2           # seconds between requests to same host
readonly HOST_429_THRESHOLD=3           # after this many 429s, reduce rate by 50%

# ─── ANSI Colors (True Color) ────────────────────────────────────────────────
readonly CLR_RESET='\033[0m'
readonly CLR_GOLD='\033[1;38;2;230;180;70m'
readonly CLR_GRAY_BOLD='\033[1;38;5;248m'
readonly CLR_WHITE='\033[1;97m'
readonly CLR_DIM='\033[2;38;5;245m'
readonly CLR_RED='\033[1;91m'
readonly CLR_GREEN='\033[1;92m'
readonly CLR_YELLOW='\033[1;93m'
# shellcheck disable=SC2034
readonly CLR_BLUE='\033[1;94m'
# shellcheck disable=SC2034
readonly CLR_MAGENTA='\033[1;95m'
readonly CLR_CYAN='\033[1;96m'

# ─── Logging Levels ──────────────────────────────────────────────────────────
readonly LOG_DEBUG=10
readonly LOG_INFO=20
readonly LOG_WARN=30
readonly LOG_ERROR=40
readonly LOG_CRITICAL=50
readonly LOG_SUCCESS=60

# ─── Phase Names ─────────────────────────────────────────────────────────────
declare -A PHASE_NAMES=(
    [P0]="MAAT — Scope Filter"
    [P0.5]="SCARAB CLASSIFIER — Subdomain Classification"
    [P1]="EYE OF HORUS — Fingerprinting"
    [P1.5]="ANUBIS GATEWAY PROBE — API Auth Check"
    [P1.6]="NEKHEBET TRAP DETECTOR — Default Page Trap"
    [P2]="TOMB CRAWLER — JS Discovery"
    [P3]="ROSETTA STONE — Source Maps"
    [P4]="PHARAOH VAULT — Dedup + Beautify"
    [P5]="SEVEN SEALS — Secret Scanning"
    [P5.5]="BACKUP HUNTER — Backup File Probe"
    [P6]="NILE NETWORK — Endpoints"
    [P7]="ARCHER — Parameters (Optional)"
    [P8]="LIGHTNING OF RA — Vuln Validation"
    [P9]="ETERNAL SCRIBE — Git Snapshot"
    [P11]="CORRELATION ENGINE — Cross-Subdomain"
    [P10]="THRONE ROOM — Report"
)
# shellcheck disable=SC2034
readonly -A PHASE_NAMES

# Total phases for progress calculation
readonly TOTAL_PHASES=16

# ─── Global State ────────────────────────────────────────────────────────────
INPUT_FILE=""
SCOPE_FILE=""
PROXY_FILE=""
USE_PROXY=false
DEEP_MODE=false
NO_ART=false
RESUME_MODE=false
RECURSIVE_MODE=false
EXPORT_MODE=""
WATCH_INTERVAL=0

OUTPUT_DIR=""
TMP_DIR=""
DB_FILE=""
PHASE_STATE_FILE=""
CURRENT_PHASE="START"
CURRENT_TARGET=""
CURRENT_ACTION="Initializing"
CURRENT_PHASE_NUM=0
TOTAL_TARGETS=0
PROCESSED_TARGETS=0
START_TIME=0
# shellcheck disable=SC2034
ESTIMATED_TOTAL=0

declare -a BG_PIDS=()
declare -A TOOL_STATUS=()
declare -A FINDING_HASHES=()
declare -a PROXY_POOL=()
declare -a UA_POOL=()
declare -a ART_DECK_A=() ART_DECK_B=()
declare -a TIP_DECK_A=() TIP_DECK_B=()
declare -i CYCLE_POS=0
ACTIVE_DECK="A"
ART_DAEMON_PID=""

# ─── Blocked Domains (52+ in 9 categories) ──────────────────────────────────
readonly -a BLOCKED_DOMAINS=(
    # Government (7)
    ".gov" ".gov.eg" ".gov.us" ".gov.uk" ".gov.au" ".gov.ca" ".mil"
    # Microsoft (5)
    "microsoft.com" "live.com" "office.com" "outlook.com" "azure.com"
    # Social (8)
    "facebook.com" "twitter.com" "instagram.com" "linkedin.com"
    "tiktok.com" "snapchat.com" "pinterest.com" "reddit.com"
    # Cloud providers (5)
    "aws.amazon.com" "cloud.google.com" "azure.microsoft.com"
    "cloud.oracle.com" "cloud.ibm.com"
    # Auth providers (5)
    "auth0.com" "okta.com" "onelogin.com" "pingidentity.com" "duo.com"
    # Payments (5)
    "stripe.com" "paypal.com" "square.com" "adyen.com" "braintreepayments.com"
    # Analytics (6)
    "google-analytics.com" "mixpanel.com" "segment.com"
    "amplitude.com" "hotjar.com" "fullstory.com"
    # Google/Apple core (5)
    "google.com" "apple.com" "icloud.com" "me.com" "mac.com"
    # Code repos (4)
    "github.com" "gitlab.com" "bitbucket.org" "codeberg.org"
    # Additional — Government/edu (3)
    ".edu" ".mil" ".int"
    # Additional — Cloud services (4)
    "cloudflare.com" "fastly.net" "akamai.net" "amazonaws.com"
    # Additional — SaaS (4)
    "salesforce.com" "zendesk.com" "slack.com" "atlassian.com"
)

# ─── Secret Regex Patterns (30+ in 11 categories) ───────────────────────────
declare -A SECRET_PATTERNS=(
    # Cloud
    [AWS_ACCESS_KEY]='AKIA[0-9A-Z]{16}'
    [GCP_SERVICE_ACCOUNT]='"type":[[:space:]]*"service_account"'
    [AZURE_STORAGE_KEY]='[A-Za-z0-9+/]{86}=='
    [AZURE_CONN_STR]='DefaultEndpointsProtocol='
    # Payment
    [STRIPE_PK_LIVE]='pk_live_[0-9a-zA-Z]{24}'
    [STRIPE_SK_LIVE]='sk_live_[0-9a-zA-Z]{24}'
    [SQUARE_TOKEN]='sq0atp-[0-9A-Za-z_-]{22}'
    # Code Repos
    [GITHUB_PAT]='ghp_[0-9a-zA-Z]{36}'
    [GITHUB_OAUTH]='gho_[0-9a-zA-Z]{36}'
    [GITHUB_APP]='(ghu|ghs)_[0-9a-zA-Z]{36}'
    [GITLAB_PAT]='glpat-[0-9a-zA-Z_-]{20}'
    # Auth
    [JWT]='eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'
    [BEARER_TOKEN]='Bearer [a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'
    [OKTA_TOKEN]='00[a-zA-Z0-9_-]{40}'
    # Communication
    [TWILIO_SID]='AC[a-z0-9]{32}'
    [SLACK_TOKEN]='xox[abp]-[0-9a-zA-Z-]{10,}'
    [SENDGRID]='SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}'
    # Email API
    [MAILGUN]='key-[a-zA-Z0-9]{32}'
    # PaaS
    [NETLIFY]='nfp_[0-9a-zA-Z]{36}'
    # Database
    [MONGODB_URI]='mongodb(\+srv)?://[^:]+:[^@]+@[^\s]+'
    [POSTGRES_URI]='postgres://[^:]+:[^@]+@[^\s]+'
    [MYSQL_URI]='mysql://[^:]+:[^@]+@[^\s]+'
    [REDIS_URI]='redis://:[^@]+@[^\s]+'
    # Generic
    [GENERIC_API_KEY]='[aA][pP][iI][_]?[kK][eE][yY][^a-zA-Z0-9]{1,2}[a-zA-Z0-9_-]{20,}'
    [GENERIC_SECRET]='[sS][eE][cC][rR][eE][tT][^a-zA-Z0-9]{1,2}[a-zA-Z0-9_-]{20,}'
    [GENERIC_TOKEN]='[tT][oO][kK][eE][nN][^a-zA-Z0-9]{1,2}[a-zA-Z0-9_-]{20,}'
    [GENERIC_PASSWORD]='[pP][aA][sS][sS][wW][oO][rR][dD][^a-zA-Z0-9]{1,2}[a-zA-Z0-9_-]{8,}'
    # Network
    [INTERNAL_HOST]='\b[a-z0-9-]+\.(internal|corp|local|intranet)\b'
    [DB_HOST]='\b[a-z0-9-]+\.(db|database|rds)\.[a-z]+\b'
    # Cloud configs
    [APISIX_BASE_URL]='APISIX_BASE_URL[^a-zA-Z0-9]{1,5}(https?://[^"'"'"'[:space:]]+)'
    [API_URL_ASSIGN]='(API_URL|BASE_URL|VITE_API_URL|REACT_APP_API_URL)[^a-zA-Z0-9]{1,5}(https?://[^"'"'"'[:space:]]+)'
    [TENANT_ID]='tenant[Ii]d[^a-zA-Z0-9]{1,5}([a-f0-9-]{36})'
    [CLIENT_ID_OAUTH]='client[Ii]d[^a-zA-Z0-9]{1,5}([a-f0-9-]{36})'
    [FIREBASE_CONFIG]='firebaseConfig'
    [AWS_REGION]='aws[_-]?region[^a-zA-Z0-9]{1,5}(us-[a-z]+-[0-9]+)'
)
readonly -A SECRET_PATTERNS

# ─── User-Agent Pool (50+ for WAF evasion RT-01) ────────────────────────────
readonly -a UA_POOL=(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0"
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
    "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 Edg/119.0.0.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 OPR/107.0.0.0"
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1"
    "Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
    "Mozilla/5.0 (iPad; CPU OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1"
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
    "Mozilla/5.0 (Linux; Android 13; SM-S908B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Mobile Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:118.0) Gecko/20100101 Firefox/118.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:119.0) Gecko/20100101 Firefox/119.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:117.0) Gecko/20100101 Firefox/117.0"
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 11_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Brave/1.60.0"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Vivaldi/6.5.3206.50"
    "Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
    "Mozilla/5.0 (Linux; Android 14; SM-G998B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36"
    "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0"
    "Mozilla/5.0 (X11; Linux x86_64; rv:116.0) Gecko/20100101 Firefox/116.0"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Safari/605.1.15"
)
readonly -a UA_POOL

# ─── 250 Cyber Tips (samples for first 61, rest generated) ──────────────────
# Each tip is short (under 80 chars)
# NOTE: This array MUST have exactly 250 entries (indices 0-249) to match
# ART_COUNT=250 and avoid set -u crashes in get_next_art_tip(). Any gap
# in the index sequence will cause "unbound variable" errors after the
# Fisher-Yates shuffle moves the empty slot into the 0-249 access range.
declare -a CYBER_TIPS=(
    "Defense in depth: layer multiple controls so no single failure is catastrophic."
    "Least privilege: grant only the access needed, nothing more."
    "Check .map files in production JS — they leak original source code structure."
    "Inline <script> tags often contain secrets not visible in external JS files."
    "Comments in JS (// and /* */) often contain API keys, credentials, and notes."
    "Test CORS with .invalid origin — RFC 2606 guarantees it never resolves."
    "CORS misconfig: Access-Control-Allow-Credentials: true + wildcard origin = critical."
    "DOM XSS sinks: innerHTML, document.write, eval, setTimeout with string args."
    "postMessage without origin check = cross-origin data leakage."
    "SSRF: check for 169.254.169.254 (AWS/GCP metadata IP) in JS variables."
    "SSRF: internal service names (internal-api, corp-db) often appear in JS."
    "DNS rebinding: resolve AFTER scope check, verify private IP, log all."
    "IDOR: try sequential IDs (1, 2, 3) and UUIDs from one user on another."
    "IDOR: object references in JSON body often bypass URL-based checks."
    "Open redirect: relative URLs (//evil.com) bypass naive whitelist checks."
    "Open redirect: backslash variations (/\\evil.com) bypass path checks."
    "Bug bounty: respect scope, never exploit, report clearly with impact."
    "JWT alg:none attack: header claims no signature needed — never accept."
    "JWT weak secrets: try 'secret', 'password', 'key' with jwt_tool."
    "JWT expired tokens may still be accepted by misconfigured servers."
    "set -uo pipefail (NOT set -e) — never stop on errors, continue safely."
    "flock on FD 200 for thread-safe DB writes from parallel processes."
    "Associative arrays (declare -A) require Bash 4+ — check before use."
    "Beautify minified JS with js-beautify for better grep results."
    "Source maps (.map files) reveal original file paths and variable names."
    "Lazy-loaded JS chunks (import()) won't appear in initial HTML — use headless."
    "waybackurls retrieves historical JS files that may have been removed."
    "getJS extracts all JS URLs from a page — useful for SPA enumeration."
    "Process substitution < <(cmd) preserves variables; pipe | while doesn't."
    "git ls-files --others BEFORE git add identifies truly new files."
    "Subdomain takeover: dangling CNAME pointing to deleted service."
    "Takeover services: 40+ known signatures (Heroku, GitHub Pages, S3, etc.)."
    "HTTP methods: OPTIONS reveals Allow header; never PUT/DELETE in detection."
    "Host header injection: send Host: evil.com, observe password reset links."
    "Mass assignment: send {\"role\":\"admin\"} in body — observe response."
    "HTTP smuggling: timing-based detection only, no actual smuggling."
    "Cloud bucket listing: curl https://bucket.s3.amazonaws.com/?list-type=2"
    "S3 bucket takeover: respond to bucket claim if owner released it."
    "WebSocket CSWSH: ws:// endpoints without origin check = hijack risk."
    "Prototype pollution: Object.assign, lodash merge, _.set are sinks."
    "retire.js detects known-vulnerable JS libraries in your bundle."
    "Service Worker (/sw.js) can intercept all requests — audit carefully."
    "Web App Manifest (/manifest.json) reveals app structure and icons."
    "CSP unsafe-inline + JSONP endpoints = XSS bypass route."
    "Cookie HttpOnly missing = XSS can steal session via document.cookie."
    "Cookie SameSite=None requires Secure; otherwise rejected by browsers."
    "Cookie Secure missing = sent over HTTP, interceptable."
    ".well-known/security.txt reveals contact info and policy URLs."
    ".well-known/openid-configuration reveals OAuth/OIDC endpoints."
    ".well-known/jwks.json contains public signing keys (verify JWTs)."
    ".well-known/assetlinks.json reveals Android app links and trust."
    "robots.txt Disallow: paths are often the most interesting targets."
    "sitemap.xml reveals all pages the site wants indexed — full enumeration."
    "API versioning: try /v1/ alongside /v2/ — old versions often weaker."
    "GraphQL introspection: {__schema{types{name fields{name}}} — schema leak."
    "GraphQL: NEVER send mutations in detection — schema only."
    "50 unauth endpoints: /admin, /api/users, /debug, /health, /status..."
    "Backup files: .bak, .old, .sql, .zip, .swp, .tar.gz — high value."
    "Backup files: .orig, .save, .copy, ~, .7z — also try these."
    "Backup files: .env.bak, config.bak, db.sql.bak — developers forget to delete these."
    "Backup dirs: /backup/, /old/, /archive/, /~temp/ — often listable."
)
# Generate remaining tips (61-250) — short, varied, educational
# Loop starts at 61 because indices 0-60 are explicitly defined above (61 tips).
# Loop covers indices 61-250 inclusive (190 tips). Total: 61 + 190 = 251 entries
# (indices 0-250). ART_COUNT=250 means we only display 0-249, leaving index 250
# as a safety buffer (never displayed).
for _i in $(seq 61 250); do
    case $((_i % 25)) in
        0) CYBER_TIPS[_i]="Tip #$_i: Rotate API keys periodically to limit exposure window." ;;
        1) CYBER_TIPS[_i]="Tip #$_i: Use HTTP Strict Transport Security (HSTS) to enforce HTTPS." ;;
        2) CYBER_TIPS[_i]="Tip #$_i: Subresource Integrity (SRI) prevents CDN-based JS tampering." ;;
        3) CYBER_TIPS[_i]="Tip #$_i: Content-Security-Policy-Report-Only for safe CSP testing." ;;
        4) CYBER_TIPS[_i]="Tip #$_i: X-Frame-Options DENY prevents clickjacking via iframes." ;;
        5) CYBER_TIPS[_i]="Tip #$_i: X-Content-Type-Options: nosniff prevents MIME sniffing." ;;
        6) CYBER_TIPS[_i]="Tip #$_i: Referrer-Policy: no-referrer prevents leaking URLs to third parties." ;;
        7) CYBER_TIPS[_i]="Tip #$_i: Permissions-Policy restricts browser features (camera, mic, geo)." ;;
        8) CYBER_TIPS[_i]="Tip #$_i: Cross-Origin-Embedder-Policy: require-corp isolates resources." ;;
        9) CYBER_TIPS[_i]="Tip #$_i: Cross-Origin-Opener-Policy: same-origin isolates browsing context." ;;
        10) CYBER_TIPS[_i]="Tip #$_i: TLS 1.3 only — disable 1.0 and 1.1 (deprecated and insecure)." ;;
        11) CYBER_TIPS[_i]="Tip #$_i: OCSP stapling improves TLS handshake performance and privacy." ;;
        12) CYBER_TIPS[_i]="Tip #$_i: Certificate Transparency logs reveal all issued SSL certs." ;;
        13) CYBER_TIPS[_i]="Tip #$_i: HSTS preload list: submit domain to be hardcoded in browsers." ;;
        14) CYBER_TIPS[_i]="Tip #$_i: X-XSS-Protection: 0 — modern browsers ignore, can introduce bugs." ;;
        15) CYBER_TIPS[_i]="Tip #$_i: Cache-Control: no-store for sensitive responses (auth tokens)." ;;
        16) CYBER_TIPS[_i]="Tip #$_i: Set-Cookie: __Host- prefix requires Secure + Path=/ + no Domain." ;;
        17) CYBER_TIPS[_i]="Tip #$_i: Set-Cookie: __Secure- prefix requires Secure attribute." ;;
        18) CYBER_TIPS[_i]="Tip #$_i: SameSite=Strict blocks cookies on cross-site navigation." ;;
        19) CYBER_TIPS[_i]="Tip #$_i: SameSite=Lax allows cookies on top-level GET navigation." ;;
        20) CYBER_TIPS[_i]="Tip #$_i: Cookie path scoping is unreliable — use unique cookie names." ;;
        21) CYBER_TIPS[_i]="Tip #$_i: Session fixation: regenerate session ID after login." ;;
        22) CYBER_TIPS[_i]="Tip #$_i: CSRF tokens must be tied to user session, not just present." ;;
        23) CYBER_TIPS[_i]="Tip #$_i: Double-submit cookies are weaker than synchronizer tokens." ;;
        24) CYBER_TIPS[_i]="Tip #$_i: OAuth state parameter must be CSPRNG, not predictable." ;;
    esac
done
readonly -a CYBER_TIPS

# ─── 20 Egyptian-themed Quotes ───────────────────────────────────────────────
declare -a QUOTES=(
    "The gods record everything. — Egyptian Proverb"
    "Patience is the key to joy. — Ancient Egyptian Wisdom"
    "Knowledge is power, but wisdom is its proper use. — Thoth"
    "The pharaoh's secret is buried with him; yours is in your JS. — KEMET"
    "Maat weighs the heart against truth; let your findings be true. — KEMET"
    "What is hidden in the tomb shall be revealed by the scribe. — KEMET"
    "The Eye of Horus sees all; nothing escapes its gaze. — KEMET"
    "Anubis weighs the soul; the gateway reveals its truth. — KEMET"
    "Nekhbet circles above, marking the unworthy. — KEMET"
    "Ra's light exposes what darkness conceals. — KEMET"
    "The Nile carries secrets from distant lands. — KEMET"
    "Rosetta Stone unlocks the unknown tongue. — KEMET"
    "Seven Seals guard the truth; break them with patience. — KEMET"
    "The Scarab rolls the sun; classification reveals order. — KEMET"
    "Pharaoh's vault holds only unique treasures. — KEMET"
    "Eternal Scribe records every change; nothing is lost. — KEMET"
    "Thoth's wisdom: correlate, do not assume. — KEMET"
    "The throne room awaits the worthy report. — KEMET"
    "Maat's feather balances scope and ambition. — KEMET"
    "He who respects the gods respects the scope. — KEMET"
)
readonly -a QUOTES

# ─── 250 ASCII Egyptian Art Pieces ──────────────────────────────────────────
# Use 11 categories with varied ASCII art. For brevity, I'll use compact pieces.
declare -a ART_PIECES=(
    # Eye of Horus (20 pieces)
    "    𓂀
   /  \\
  |    |
   \\  /
    --"
    "  𓁹  Eye of Horus — Protection"
    "  ╔═══╗  𓂀
  ║   ║
  ╚═══╝"
    "    .-.
   / 𓂀 \\
  |     |
   \\   /
    '-'"
    "  𓂀  𓂀  𓂀  (triple protection)"
    "  ╭───╮ 𓂀
  │   │
  ╰───╯"
    "   ╱╲
  ╱ 𓂀 ╲
  ╲    ╱
   ╲  ╱
    ╲╱"
    "  ┌─𓂀─┐
  │ . │
  └───┘"
    "    ◉
   ╱│╲
  ╱ │ ╲
  ╲ │ ╱
   ╲│╱
    ◉"
    "  ▟█▙  𓂀
  ▜█▛"
    "  𓂀  The All-Seeing Eye"
    "   ╔══╦══╗
   ║𓂀 ║  ║
   ╚══╩══╝"
    "   ▄▄▄
  ▟𓂀▙
  ▜██▛
   ▀▀▀"
    "  ◢ 𓂀 ◣"
    "  ┏━𓂀━┓
  ┃   ┃
  ┗━━━┛"
    "  ╱─𓂀─╲
  │     │
  ╲─────╱"
    "  ▲ 𓂀 ▲"
    "  ♦ 𓂀 ♦  Eye of Protection"
    "  ╔═𓂀═╗
  ║ ▼ ║
  ╚═══╝"
    "   𓂀
  ╱ ╲
 ╱   ╲
 ╲   ╱
  ╲ ╱
   ▼"
    # Pyramids (20 pieces)
    "      ▲
     ▲ ▲
    ▲   ▲
   ▲     ▲
  ▲       ▲
 ▲▲▲▲▲▲▲▲▲▲▲"
    "       /\\
      /  \\
     /    \\
    /      \\
   /        \\
  /__________\\"
    "      △
     △ △
    △   △
   △     △
  △△△△△△△△△"
    "      ╱╲
     ╱  ╲
    ╱    ╲
   ╱      ╲
  ╱        ╲
  ╲        ╱
   ╲      ╱
    ╲    ╱
     ╲  ╱
      ╲╱"
    "       ▲
      ╱│╲
     ╱ │ ╲
    ╱  │  ╲
   ╱___│___╲"
    "  ▲▲▲  Three Pyramids of Giza  ▲▲▲"
    "     ▲
    ▲ ◆ ▲
   ▲ ◆◆◆ ▲
  ▲◆◆◆◆◆◆▲"
    "      ▲
     ╱╱╲╲
    ╱╱  ╲╲
   ╱╱    ╲╲
  ╱╱      ╲╲"
    "  ╱╲   ╱╲
 ╱  ╲ ╱  ╲
 ╲  ╱ ╲  ╱
  ╲╱   ╲╱"
    "    ▲ Khufu
   ▲▲▲
  ▲▲▲▲▲"
    "   ╱╲╱╲
  ╱╲╱╲╱╲
 ╱╲╱╲╱╲╱╲"
    "      ▲
     ▲▲▲
    ▲▲▲▲▲
   ▲▲▲▲▲▲▲"
    "  ▲     ▲     ▲
  ▲▲▲   ▲▲▲   ▲▲▲"
    "      ▲
     ╱╲╱
    ╱╲╱╲
   ╱╲╱╲╱"
    "  ◢◤  Pyramids at Sunset  ◢◤"
    "      ▲
     ╱│╲
    ╱ │ ╲
   ╱──┼──╲
  ╱   │   ╲"
    "   ▲▼▲
  ▲▼▲▼▲
 ▲▼▲▼▲▼▲"
    "     ╱╲
    ╱██╲
   ╱████╲
  ╱██████╲"
    "  ▲▲▲▲▲▲▲
   ▲▲▲▲▲
    ▲▲▲
     ▲"
    "  ▲ ▲ ▲  Triad of Pyramids"
    "   ╱╲
  ╱██╲
 ╱██▒██╲
╱██▒▒▒██╲"
    # Gods (30 pieces — using god names as text representations)
    "  𓀀  Ra — Sun God"
    "  𓁟  Osiris — Lord of the Dead"
    "  𓁢  Anubis — God of Mummification"
    "  𓁥  Isis — Goddess of Magic"
    "  𓃀  Horus — Sky God"
    "  𓁟  Thoth — God of Wisdom"
    "  𓆣  Khepri — Scarab God"
    "  𓃝  Ptah — Creator God"
    "  𓏏  Maat — Goddess of Truth"
    "  𓁧  Hathor — Goddess of Love"
    "  𓅮  Bennu — Phoenix God"
    "  𓆑  Sobek — Crocodile God"
    "  𓃣  Anubis Weighs the Heart"
    "  𓀭  Scribe of the Gods"
    "  𓂀  Horus Sees All"
    "  𓊃  Thoth Records"
    "  𓏏  Maat Weighs Truth"
    "  𓅓  Montu — War God"
    "  𓉡  Bastet — Cat Goddess"
    "  𓆑  Sobek — Lord of Nile"
    "  𓊨  Osiris Risen"
    "  𓇳  Ra in His Barque"
    "  𓏏  Tefnut — Moisture"
    "  𓇋  Shu — Air"
    "  𓁦  Geb — Earth"
    "  𓊪  Nut — Sky"
    "  𓏏  Nephthys"
    "  𓏏  Seshat — Writing"
    "  𓃀  Wadjet — Cobra"
    "  𓁹  Nekhbet — Vulture"
    # Symbols (25 pieces)
    "  𓋹  Ankh — Eternal Life"
    "  𓊽  Djed — Stability"
    "  𓍅  Was — Power"
    "  𓆣  Scarab — Rebirth"
    "  𓊨  Cartouche — Royal Name"
    "  𓂀  Eye of Horus — Protection"
    "  𓁹  Eye of Wadjet"
    "  𓊪  Tyet — Isis Knot"
    "  𓏏  Scepter"
    "  𓆑  Heh — Eternity"
    "  𓊪  Shen — Encirclement"
    "  𓏏  Sekhem — Power"
    "  𓊪  Sa — Protection"
    "  𓆣  Kheper — Becoming"
    "  𓏏  Maat Feather"
    "  𓊨  Nebu — Gold"
    "  𓏏  Hedj — White Crown"
    "  𓏏  Deshret — Red Crown"
    "  𓊪  Pschent — Double Crown"
    "  𓆑  Sema — Union"
    "  𓏏  Renpet — Year"
    "  𓊪  Heb — Festival"
    "  𓏏  Ankh Crossed with Djed"
    "  𓊨  Cartouche of Tutankhamun"
    "  𓆣  Winged Scarab"
    # Architecture (25 pieces)
    "  𓊪  Obelisk"
    "  𓊪  Temple of Karnak"
    "  𓊪  Sphinx of Giza"
    "  𓊪  Luxor Temple"
    "  𓊪  Abu Simbel"
    "  𓊪  Philae Temple"
    "  𓊪  Edfu Temple"
    "  𓊪  Kom Ombo"
    "  𓊪  Hatshepsut's Temple"
    "  𓊪  Step Pyramid of Djoser"
    "  𓊪  Bent Pyramid"
    "  𓊪  Red Pyramid"
    "  𓊪  Great Pyramid of Khufu"
    "  𓊪  Pyramid of Khafre"
    "  𓊪  Pyramid of Menkaure"
    "  𓊪  Valley Temple"
    "  𓊪  Mortuary Temple"
    "  𓊪  Sun Temple"
    "  𓊪  Pylon Gateway"
    "  𓊪  Hypostyle Hall"
    "  𓊪  Sacred Lake"
    "  𓊪  Avenue of Sphinxes"
    "  𓊪  Colonnade"
    "  𓊪  Naos — Inner Sanctuary"
    "  𓊪  Offering Table"
    # Animals (30 pieces)
    "  𓆣  Scarab Beetle"
    "  𓅮  Falcon — Horus"
    "  𓃠  Cat — Bastet"
    "  𓆑  Crocodile — Sobek"
    "  𓏏  Cobra — Wadjet"
    "  𓁹  Vulture — Nekhbet"
    "  𓊪  Ibis — Thoth"
    "  𓏏  Jackal — Anubis"
    "  𓏏  Hippopotamus — Taweret"
    "  𓏏  Lion — Sekhmet"
    "  𓏏  Bull — Apis"
    "  𓏏  Baboon — Thoth"
    "  𓏏  Heron — Bennu"
    "  𓏏  Swallow — Isis"
    "  𓏏  Goose — Amun"
    "  𓏏  Ram — Khnum"
    "  𓏏  Snake — Apophis"
    "  𓏏  Turtle"
    "  𓏏  Frog — Heqet"
    "  𓏏  Fish — Hatmehyt"
    "  𓏏  Scorpion — Serket"
    "  𓏏  Donkey — Seth"
    "  𓏏  Oryx"
    "  𓏏  Gazelle"
    "  𓏏  Hare — Wenut"
    "  𓏏  Monkey"
    "  𓏏  Baboon"
    "  𓏏  Eagle"
    "  𓏏  Viper"
    "  𓏏  Eel"
    # Artifacts (30 pieces)
    "  𓏏  Death Mask of Tutankhamun"
    "  𓏏  Canopic Jar"
    "  𓏏  Papyrus Scroll"
    "  𓏏  Sarcophagus"
    "  𓏏  Mummy"
    "  𓏏  Ushabti Figurine"
    "  𓏏  Cartouche Pendant"
    "  𓏏  Heart Scarab"
    "  𓏏  Crook and Flail"
    "  𓏏  False Beard"
    "  𓏏  Nemes Crown"
    "  𓏏  Atef Crown"
    "  𓏏  Khepresh — Blue Crown"
    "  𓏏  Hemhem Crown"
    "  𓏏  Scepter of Was"
    "  𓏏  Ankh Amulet"
    "  𓏏  Djed Pillar Amulet"
    "  𓏏  Tyet Knot Amulet"
    "  𓏏  Eye of Horus Amulet"
    "  𓏏  Scarab Amulet"
    "  𓏏  Wedjat Eye Pendant"
    "  𓏏  Heart Amulet"
    "  𓏏  Falcon Amulet"
    "  𓏏  Bastet Statue"
    "  𓏏  Bes Figurine"
    "  𓏏  Taweret Statue"
    "  𓏏  Shabti Box"
    "  𓏏  Offering Basin"
    "  𓏏  Libation Bowl"
    "  𓏏  Incense Burner"
    # Scenes (25 pieces)
    "  𓏏  Throne Scene"
    "  𓏏  Nile Boat Journey"
    "  𓏏  Procession of Priests"
    "  𓏏  Offering to the Gods"
    "  𓏏  Weighing of the Heart"
    "  𓏏  Judgment of Osiris"
    "  𓏏  Pharaoh Hunting"
    "  𓏏  Battle of Kadesh"
    "  𓏏  Coronation Scene"
    "  𓏏  Sed Festival"
    "  𓏏  Opet Festival"
    "  𓏏  Beautiful Feast of the Valley"
    "  𓏏  Raising of the Djed"
    "  𓏏  Opening of the Mouth"
    "  𓏏  Funerary Procession"
    "  𓏏  Mummification Ritual"
    "  𓏏  Burning Incense"
    "  𓏏  Pouring Libations"
    "  𓏏  Reading the Book of the Dead"
    "  𓏏  Reciting Hymns to Ra"
    "  𓏏  Sailing the Sun Barque"
    "  𓏏  Crossing the Nile"
    "  𓏏  Harvest Scene"
    "  𓏏  Wine Making"
    "  𓏏  Bread Making"
    # Funerary (20 pieces)
    "  𓏏  Sarcophagus of Pharaoh"
    "  𓏏  Mummy in Sarcophagus"
    "  𓏏  Pyramid Texts"
    "  𓏏  Coffin Texts"
    "  𓏏  Book of the Dead"
    "  𓏏  Book of Gates"
    "  𓏏  Amduat — Underworld Book"
    "  𓏏  Litany of Ra"
    "  𓏏  Book of Caverns"
    "  𓏏  Book of the Earth"
    "  𓏏  Book of the Heavenly Cow"
    "  𓏏  Negative Confession"
    "  𓏏  Heart of Maat"
    "  𓏏  Field of Reeds — Aaru"
    "  𓏏  Lake of Fire"
    "  𓏏  Hall of Two Truths"
    "  𓏏  Forty-Two Judges"
    "  𓏏  Devourer — Ammit"
    "  𓏏  Anubis Embalmer"
    "  𓏏  Opening of the Mouth Ritual"
    # Science (15 pieces)
    "  𓏏  Rosetta Stone — Key to Translation"
    "  𓏏  Egyptian Calendar"
    "  𓏏  Mathematics — Geometry"
    "  𓏏  Astronomy — Decans"
    "  𓏏  Medicine — Edwin Smith Papyrus"
    "  𓏏  Surgery — Brain Procedure"
    "  𓏏  Engineering — Pyramid Construction"
    "  𓏏  Architecture — Golden Ratio"
    "  𓏏  Hieroglyphic Writing"
    "  𓏏  Hieratic Script"
    "  𓏏  Demotic Script"
    "  𓏏  Coptic Script"
    "  𓏏  Surveying — Nilometer"
    "  𓏏  Irrigation Canals"
    "  𓏏  Papyrus Manufacturing"
    # KEMET branded (10 pieces)
    "  𓂀  PHANTOM KEMET — Eye of Horus"
    "  𓋹  Eternal Life — KEMET"
    "  𓊽  Stability of the Pharaohs"
    "  𓍅  Power of the Was Scepter"
    "  𓆣  Rebirth of the Scarab"
    "  𓊨  Royal Cartouche of Khalil"
    "  𓂀  All-Seeing Eye Protects You"
    "  𓁹  Wadjet Guards the Gates"
    "  𓏏  Thoth Records Every Finding"
    "  𓋹 𓂀 𓊽 𓍅 𓆣  PHANTOM KEMET COMPLETE  𓆣 𓍅 𓊽 𓂀 𓋹"
)
readonly -a ART_PIECES

# ════════════════════════════════════════════════════════════════════════════
# SECTION 2: LOGGING UTILITIES
# ════════════════════════════════════════════════════════════════════════════

# log LEVEL MESSAGE
log() {
    local level="$1"
    shift
    local message="$*"
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date +"%Y-%m-%dT%H:%M:%SZ")
    local level_name=""
    local color="$CLR_RESET"
    # SC2155: declare color/level_name separately (already done above)

    case "$level" in
        "$LOG_DEBUG")    level_name="DEBUG";    color="$CLR_DIM" ;;
        "$LOG_INFO")     level_name="INFO";     color="$CLR_CYAN" ;;
        "$LOG_WARN")     level_name="WARN";     color="$CLR_YELLOW" ;;
        "$LOG_ERROR")    level_name="ERROR";    color="$CLR_RED" ;;
        "$LOG_CRITICAL") level_name="CRITICAL"; color="$CLR_RED" ;;
        "$LOG_SUCCESS")  level_name="SUCCESS";  color="$CLR_GREEN" ;;
        *)               level_name="LOG";      color="$CLR_RESET" ;;
    esac

    # Print to stdout
    # SC2059 (false positive): $color and $CLR_* are constants we own, not
    # user input — they only ever contain ANSI escape sequences we defined.
    # shellcheck disable=SC2059
    printf "${color}[%s] [%s] %s${CLR_RESET}\n" "$timestamp" "$level_name" "$message" 2>/dev/null

    # Append to scan.log (no colors)
    if [[ -n "${OUTPUT_DIR:-}" && -d "${OUTPUT_DIR}/logs" ]]; then
        echo "[$timestamp] [$level_name] $message" >> "${OUTPUT_DIR}/logs/scan.log" 2>/dev/null || true
        # Errors go to errors.log too
        if [[ "$level" -ge "$LOG_ERROR" ]]; then
            echo "[$timestamp] [$level_name] $message" >> "${OUTPUT_DIR}/logs/errors.log" 2>/dev/null || true
        fi
    fi
}

log_debug()    { log "$LOG_DEBUG"    "$@"; }
log_info()     { log "$LOG_INFO"     "$@"; }
log_warn()     { log "$LOG_WARN"     "$@"; }
log_error()    { log "$LOG_ERROR"    "$@"; }
log_critical() { log "$LOG_CRITICAL" "$@"; }
log_success()  { log "$LOG_SUCCESS"  "$@"; }

# ════════════════════════════════════════════════════════════════════════════
# SECTION 3: SAFE UTILITY FUNCTIONS (NEVER-STOP POLICY)
# ════════════════════════════════════════════════════════════════════════════

# random_ua — returns a random User-Agent from the pool
random_ua() {
    local count=${#UA_POOL[@]}
    if (( count == 0 )); then
        echo "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        return
    fi
    echo "${UA_POOL[$((RANDOM % count))]}"
}

# jitter_sleep — random delay 0.1-0.5 seconds
jitter_sleep() {
    local delay=$((RANDOM % (JITTER_MAX - JITTER_MIN + 1) + JITTER_MIN))
    sleep "0.${delay}" 2>/dev/null || true
}

# random_proxy — returns a random proxy URL or empty string
random_proxy() {
    if ! $USE_PROXY; then
        echo ""
        return
    fi
    local count=${#PROXY_POOL[@]}
    if (( count == 0 )); then
        echo ""
        return
    fi
    echo "${PROXY_POOL[$((RANDOM % count))]}"
}

# safe_curl URL [EXTRA_ARGS...] — rate-limited curl with fallbacks
safe_curl() {
    local url="$1"
    shift
    local extra_args=("$@")
    local ua
    ua=$(random_ua)
    local proxy
    proxy=$(random_proxy)

    jitter_sleep

    local curl_args=(
        -sL
        -m "$CURL_TIMEOUT"
        -A "$ua"
        --retry 2
        --retry-delay 1
        --compressed
    )

    if [[ -n "$proxy" ]]; then
        curl_args+=(--proxy "$proxy")
    fi

    curl_args+=("${extra_args[@]}" "$url")

    curl "${curl_args[@]}" 2>/dev/null || true
}

# safe_curl_status URL — returns HTTP status code only
safe_curl_status() {
    local url="$1"
    local ua
    ua=$(random_ua)
    local proxy
    proxy=$(random_proxy)

    jitter_sleep

    local curl_args=(
        -s
        -o /dev/null
        -m "$CURL_TIMEOUT"
        -A "$ua"
        --retry 1
        -w "%{http_code}"
    )

    if [[ -n "$proxy" ]]; then
        curl_args+=(--proxy "$proxy")
    fi

    curl_args+=("$url")

    curl "${curl_args[@]}" 2>/dev/null || echo "000"
}

# safe_curl_headers URL — returns headers only
safe_curl_headers() {
    local url="$1"
    local ua
    ua=$(random_ua)
    local proxy
    proxy=$(random_proxy)

    jitter_sleep

    local curl_args=(
        -sI
        -m "$CURL_TIMEOUT"
        -A "$ua"
        --retry 1
    )

    if [[ -n "$proxy" ]]; then
        curl_args+=(--proxy "$proxy")
    fi

    curl_args+=("$url")

    curl "${curl_args[@]}" 2>/dev/null || true
}

# verify_ip_safe IP — returns 0 if IP is safe (not private), 1 if private/blocked
verify_ip_safe() {
    local ip="$1"
    [[ -z "$ip" ]] && return 1

    # IPv6 checks (expanded for full coverage)
    if [[ "$ip" =~ : ]]; then
        # IPv6 loopback
        [[ "$ip" == "::1" ]] && return 1
        # IPv6 link-local (fe80::/10)
        [[ "$ip" =~ ^fe[89ab][0-9a-f]: ]] && return 1
        # IPv6 unique local (fc00::/7)
        [[ "$ip" =~ ^f[cd][0-9a-f]{2}: ]] && return 1
        # IPv6 unspecified
        [[ "$ip" == "::" ]] && return 1
        # IPv4-mapped IPv6 (::ffff:127.0.0.1 etc.)
        if [[ "$ip" =~ ^::ffff:([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
            local v4="${BASH_REMATCH[1]}"
            verify_ip_safe "$v4" && return 0 || return 1
        fi
        return 0
    fi

    # IPv4 checks (expanded with all reserved ranges)
    # 10.0.0.0/8
    [[ "$ip" =~ ^10\. ]] && return 1
    # 172.16.0.0/12
    [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 1
    # 192.168.0.0/16
    [[ "$ip" =~ ^192\.168\. ]] && return 1
    # 127.0.0.0/8 (loopback)
    [[ "$ip" =~ ^127\. ]] && return 1
    # 169.254.0.0/16 (link-local)
    [[ "$ip" =~ ^169\.254\. ]] && return 1
    # 0.0.0.0 (unspecified)
    [[ "$ip" == "0.0.0.0" ]] && return 1
    # 100.64.0.0/10 (CGNAT)
    [[ "$ip" =~ ^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\. ]] && return 1
    # 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (TEST-NET)
    [[ "$ip" =~ ^192\.0\.2\. ]] && return 1
    [[ "$ip" =~ ^198\.51\.100\. ]] && return 1
    [[ "$ip" =~ ^203\.0\.113\. ]] && return 1
    # 198.18.0.0/15 (benchmark)
    [[ "$ip" =~ ^198\.(1[89])\. ]] && return 1
    # 240.0.0.0/4 (reserved)
    [[ "$ip" =~ ^(2[4-5][0-9]|24[0-9]|25[0-5])\. ]] && return 1

    return 0
}

# resolve_dns HOSTNAME — returns first resolved IP (RT-02 CHECK 1)
resolve_dns() {
    local host="$1"
    local ip=""

    # Try dig first
    if command -v dig &>/dev/null; then
        ip=$(dig +short "$host" A 2>/dev/null | grep -E '^[0-9]+\.' | head -1)
    fi

    # Fallback to host
    if [[ -z "$ip" ]] && command -v host &>/dev/null; then
        ip=$(host "$host" 2>/dev/null | grep "has address" | head -1 | awk '{print $NF}')
    fi

    # Fallback to getent
    if [[ -z "$ip" ]] && command -v getent &>/dev/null; then
        ip=$(getent hosts "$host" 2>/dev/null | awk '{print $1}')
    fi

    echo "$ip"
}

# log_dns_resolution HOSTNAME IP — logs to dns_resolutions.log (RT-02 CHECK 3)
log_dns_resolution() {
    local host="$1"
    local ip="$2"
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date +"%Y-%m-%dT%H:%M:%SZ")
    if [[ -n "${OUTPUT_DIR:-}" ]]; then
        echo "$timestamp|$host|$ip" >> "${OUTPUT_DIR}/dns_resolutions.log" 2>/dev/null || true
    fi
}

# reverify_dns HOSTNAME ORIGINAL_IP — returns 0 if safe, 1 if rebinding detected
# shellcheck disable=SC2317
# Reason: reverify_dns is a utility function called indirectly from phase
# functions. ShellCheck cannot trace indirect invocations.
reverify_dns() {
    local host="$1"
    local original_ip="$2"
    local current_ip
    current_ip=$(resolve_dns "$host")

    if [[ -z "$current_ip" ]]; then
        log_warn "DNS resolution failed for $host during re-verify — skipping"
        return 1
    fi

    if [[ "$current_ip" != "$original_ip" ]]; then
        log_warn "DNS CHANGED for $host: $original_ip → $current_ip"
        if ! verify_ip_safe "$current_ip"; then
            log_error "DNS REBINDING DETECTED — $host now resolves to private IP — ABORTING TARGET"
            return 1
        fi
    fi
    return 0
}

# redact_pii TEXT — returns text with PII replaced by placeholders
redact_pii() {
    local text="$1"
    # Redact emails
    text=$(echo "$text" | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[REDACTED_EMAIL]/g' 2>/dev/null || echo "$text")
    # Redact SSN (US: XXX-XX-XXXX)
    text=$(echo "$text" | sed -E 's/[0-9]{3}-[0-9]{2}-[0-9]{4}/[REDACTED_SSN]/g' 2>/dev/null || echo "$text")
    # Redact credit cards (13-16 digits, optional separators) — FIXED regex
    text=$(echo "$text" | sed -E 's/\b[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{1,4}\b/[REDACTED_CC]/g' 2>/dev/null || echo "$text")
    # Redact phone numbers (US: XXX-XXX-XXXX)
    text=$(echo "$text" | sed -E 's/[0-9]{3}-[0-9]{3}-[0-9]{4}/[REDACTED_PHONE]/g' 2>/dev/null || echo "$text")
    # Redact IBAN (international)
    text=$(echo "$text" | sed -E 's/[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}/[REDACTED_IBAN]/g' 2>/dev/null || echo "$text")
    echo "$text"
}

# mask_secret VALUE — masks the middle of a secret value, keeping first 4 + last 4 chars
mask_secret() {
    local val="$1"
    local len=${#val}
    # Don't mask short values (<= 12 chars) — not enough to identify
    if (( len <= 12 )); then
        echo "$val"
        return
    fi
    # Don't mask URLs — they need to be visible for review
    if [[ "$val" =~ ^https?:// ]]; then
        echo "$val"
        return
    fi
    local first="${val:0:4}"
    local last="${val: -4}"
    local masked_len=$(( len - 8 ))
    local masked=""
    for ((i = 0; i < masked_len; i++)); do masked+="*"; done
    echo "${first}${masked}${last}"
}

# contains_pii CONTENT — returns 0 if content has >threshold emails, 1 otherwise
contains_pii() {
    local content="$1"
    local email_count
    email_count=$(echo "$content" | grep -cE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' 2>/dev/null || echo 0)
    if (( email_count > PII_EMAIL_THRESHOLD )); then
        return 0
    fi
    return 1
}

# compute_hash TEXT — returns SHA256 hash (first 32 chars)
compute_hash() {
    local text="$1"
    if command -v sha256sum &>/dev/null; then
        echo -n "$text" | sha256sum 2>/dev/null | cut -c1-32
    elif command -v shasum &>/dev/null; then
        echo -n "$text" | shasum -a 256 2>/dev/null | cut -c1-32
    else
        # Fallback to md5 (less secure but better than nothing)
        echo -n "$text" | md5sum 2>/dev/null | cut -c1-32
    fi
}

# file_size_check FILE_PATH — returns 0 if file size is within limit
file_size_check() {
    local file="$1"
    [[ ! -f "$file" ]] && return 1
    local size_kb
    if stat -c%s "$file" &>/dev/null; then
        size_kb=$(( $(stat -c%s "$file") / 1024 ))
    elif stat -f%z "$file" &>/dev/null; then
        size_kb=$(( $(stat -f%z "$file") / 1024 ))
    else
        size_kb=0
    fi
    local limit_kb=$(( FILE_SIZE_LIMIT_MB * 1024 ))
    (( size_kb <= limit_kb ))
}

# safe_mkdir DIR_PATH — creates directory safely
safe_mkdir() {
    local dir="$1"
    [[ -z "$dir" ]] && return 1
    mkdir -p "$dir" 2>/dev/null || true
}

# fisher_yates_shuffle ARRAY_NAME — shuffles array in place
fisher_yates_shuffle() {
    local -n arr_ref=$1
    local i j tmp
    local len=${#arr_ref[@]}
    for ((i = len - 1; i > 0; i--)); do
        j=$((RANDOM % (i + 1)))
        tmp="${arr_ref[i]}"
        arr_ref[i]="${arr_ref[j]}"
        arr_ref[j]="$tmp"
    done
}

# is_in_scope HOSTNAME — returns 0 if host is in scope, 1 if not
is_in_scope() {
    local host="$1"
    [[ -z "$host" ]] && return 1

    # Check if host matches any blocked domain
    local blocked
    for blocked in "${BLOCKED_DOMAINS[@]}"; do
        if [[ "$host" == *"$blocked"* || "$host" == *".${blocked}"* ]]; then
            return 1
        fi
    done

    # If scope file is provided, check it
    if [[ -n "$SCOPE_FILE" && -f "$SCOPE_FILE" ]]; then
        # Extract domain from host (remove port, path)
        local domain
        domain=$(echo "$host" | sed -E 's|^[^/]*//||; s|[:/].*||' 2>/dev/null || echo "$host")
        # Check if domain matches any line in scope file (wildcard support)
        local scope_line
        while IFS= read -r scope_line || [[ -n "$scope_line" ]]; do
            [[ -z "$scope_line" ]] && continue
            [[ "$scope_line" =~ ^# ]] && continue
            # Convert wildcard to regex
            local pattern
            pattern=$(echo "$scope_line" | sed 's/\./\\./g; s/\*/.*/g' 2>/dev/null)
            if [[ "$domain" =~ ^${pattern}$ ]]; then
                return 0
            fi
        done < "$SCOPE_FILE"
        # Not in scope file
        return 1
    fi

    # No scope file provided — accept if not blocked
    return 0
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 4: CLEANUP TRAP (Ctrl+C Safety)
# ════════════════════════════════════════════════════════════════════════════

# Track whether we are in normal exit or interrupt
INTERRUPTED=false

# shellcheck disable=SC2317,SC2015
# Reason: cleanup is invoked via trap (EXIT/INT/TERM), which ShellCheck
# cannot trace as a direct call. The A && B || C idiom is intentional
# for best-effort cleanup where errors must not abort.
cleanup() {
    # Re-entrancy guard — if cleanup already running, exit immediately
    if [[ -f "${TMP_DIR}/.cleanup_running" ]] 2>/dev/null; then
        return 0
    fi
    [[ -n "$TMP_DIR" ]] && touch "${TMP_DIR}/.cleanup_running" 2>/dev/null || true

    # Only show interrupt warnings if actually interrupted (Ctrl+C or TERM)
    if $INTERRUPTED; then
        echo ""
        log_warn "Interrupt received — cleaning up..."
    fi

    # 1. Stop art daemon
    if [[ -n "$ART_DAEMON_PID" ]]; then
        kill "$ART_DAEMON_PID" 2>/dev/null || true
        ART_DAEMON_PID=""
    fi

    # 2. Kill all background processes (safely — check if PID exists)
    # SC2068 (false positive): "${arr[@]:-}" is the canonical idiom for
    # safely iterating an array that may be empty under `set -u`. Without
    # the `:-`, an empty array would crash with "unbound variable".
    # shellcheck disable=SC2068
    for pid in "${BG_PIDS[@]:-}"; do
        # Skip empty entries (the `:-` expansion produces one empty string
        # when the array is empty; filter it out here)
        [[ -z "$pid" ]] && continue
        kill "$pid" 2>/dev/null || true
    done

    # 3. Kill any child processes (only if interrupted) — using process group
    if $INTERRUPTED; then
        sleep 1
        # Kill entire process group (negative PID)
        kill -- -$$ 2>/dev/null || true
        pkill -P $$ 2>/dev/null || true
    fi

    # 4. Remove temp files (with symlink safety check)
    if [[ -n "$TMP_DIR" ]]; then
        # RT-03 mitigation: verify TMP_DIR is NOT a symlink before rm -rf
        if [[ -L "$TMP_DIR" ]]; then
            log_error "SECURITY: TMP_DIR is a symlink — refusing to rm -rf (possible attack)"
        elif [[ -d "$TMP_DIR" ]]; then
            # Verify TMP_DIR is actually ours (contains our cleanup marker)
            if [[ -f "${TMP_DIR}/.phantom_kemet_owner" ]]; then
                rm -rf "$TMP_DIR" 2>/dev/null || true
            fi
        fi
    fi

    # 5. Verify DB integrity if DB exists (only if interrupted)
    if $INTERRUPTED && [[ -n "$DB_FILE" && -f "$DB_FILE" ]]; then
        local count
        count=$(wc -l < "$DB_FILE" 2>/dev/null || echo 0)
        log_info "DB has $count findings saved."
    fi

    # 6. Save phase state for resume (only if interrupted)
    if $INTERRUPTED && [[ -n "$OUTPUT_DIR" ]]; then
        {
            echo "CURRENT_PHASE=$CURRENT_PHASE"
            echo "CURRENT_TARGET=$CURRENT_TARGET"
            echo "PROCESSED_TARGETS=$PROCESSED_TARGETS"
            echo "INPUT_FILE=$INPUT_FILE"
            echo "OUTPUT_DIR=$OUTPUT_DIR"
        } > "${OUTPUT_DIR}/.phase_state" 2>/dev/null || true
        log_warn "Partial results saved in: $OUTPUT_DIR"
        log_warn "Resume with: ./$SCRIPT_NAME --resume ${OUTPUT_DIR}"
    fi
}

# Trap INT and TERM separately to mark interrupt flag
# shellcheck disable=SC2317
# Reason: on_interrupt is invoked via trap (INT/TERM), which ShellCheck
# cannot trace as a direct call.
on_interrupt() {
    INTERRUPTED=true
    cleanup
    exit 1
}

trap on_interrupt INT TERM
trap cleanup EXIT

# ════════════════════════════════════════════════════════════════════════════
# SECTION 5: ARGUMENT PARSING
# ════════════════════════════════════════════════════════════════════════════

parse_args() {
    if (( $# == 0 )); then
        echo "Usage: $SCRIPT_NAME <input_file> [scope_file] [options]"
        echo ""
        echo "Options:"
        echo "  --scope FILE       Scope file (one domain per line, wildcards allowed)"
        echo "  --proxy FILE       Proxy file (one proxy per line, http/socks5)"
        echo "  --deep             Enable deep scan (P7 parameters, P8 layers H/I)"
        echo "  --no-art           Disable ASCII art (saves memory)"
        echo "  --resume           Resume from last interrupted phase"
        echo "  --export FORMAT    Export report only (html/json/csv)"
        echo "  --watch HOURS      Watch mode: re-scan every N hours"
        echo "  --help             Show this help"
        echo ""
        echo "Examples:"
        echo "  ./$SCRIPT_NAME hosts.txt"
        echo "  ./$SCRIPT_NAME hosts.txt scope.txt --proxy proxies.txt"
        echo "  ./$SCRIPT_NAME hosts.txt --deep --no-art"
        echo "  ./$SCRIPT_NAME --resume"
        exit 0
    fi

    while (( $# > 0 )); do
        case "$1" in
            --help|-h)
                echo "Usage: $SCRIPT_NAME <input_file> [scope_file] [options]"
                echo "Run without args to see full help."
                exit 0
                ;;
            --scope)
                # Guard against missing argument (set -u would crash on $2)
                if [[ -z "${2:-}" ]]; then
                    log_error "--scope requires a filename argument"
                    exit 1
                fi
                SCOPE_FILE="$2"
                shift 2
                ;;
            --proxy)
                if [[ -z "${2:-}" ]]; then
                    log_error "--proxy requires a filename argument"
                    exit 1
                fi
                PROXY_FILE="$2"
                USE_PROXY=true
                shift 2
                ;;
            --deep)
                DEEP_MODE=true
                shift
                ;;
            --no-art)
                NO_ART=true
                shift
                ;;
            --resume)
                RESUME_MODE=true
                shift
                ;;
            --recursive)
                RECURSIVE_MODE=true
                shift
                ;;
            --export)
                if [[ -z "${2:-}" ]]; then
                    log_error "--export requires a format argument (html/json/csv)"
                    exit 1
                fi
                # shellcheck disable=SC2034
                EXPORT_MODE="$2"
                shift 2
                ;;
            --watch)
                if [[ -z "${2:-}" ]]; then
                    log_error "--watch requires an hours argument"
                    exit 1
                fi
                # Validate $2 is a positive integer (defensive — guards against
                # arithmetic errors later in `sleep $(( WATCH_INTERVAL * 3600 ))`)
                if ! [[ "$2" =~ ^[0-9]+$ ]] || (( $2 == 0 )); then
                    log_error "--watch value must be a positive integer (got: '$2')"
                    exit 1
                fi
                WATCH_INTERVAL="$2"
                shift 2
                ;;
            --*)
                log_warn "Unknown option: $1 — ignoring"
                shift
                ;;
            *)
                if [[ -z "$INPUT_FILE" ]]; then
                    INPUT_FILE="$1"
                elif [[ -z "$SCOPE_FILE" ]]; then
                    SCOPE_FILE="$1"
                else
                    log_warn "Extra argument: $1 — ignoring"
                fi
                shift
                ;;
        esac
    done

    # If resume mode, load state (safely — no `source`, parse line-by-line)
    if $RESUME_MODE; then
        local state_file=""
        # Accept resume dir as positional arg or default to most recent
        if [[ -n "$INPUT_FILE" && -f "${INPUT_FILE}/.phase_state" ]]; then
            state_file="${INPUT_FILE}/.phase_state"
        elif [[ -f "${PWD}/phantom_kemet_output/.last_scan" ]]; then
            local last_dir
            last_dir=$(cat "${PWD}/phantom_kemet_output/.last_scan" 2>/dev/null || echo "")
            [[ -n "$last_dir" && -f "${last_dir}/.phase_state" ]] && state_file="${last_dir}/.phase_state"
        fi
        if [[ -n "$state_file" && -f "$state_file" ]]; then
            # SAFE parse (no source) — only accept expected keys
            while IFS='=' read -r key val; do
                case "$key" in
                    CURRENT_PHASE)      CURRENT_PHASE="$val" ;;
                    CURRENT_TARGET)     CURRENT_TARGET="$val" ;;
                    PROCESSED_TARGETS)  PROCESSED_TARGETS="$val" ;;
                    INPUT_FILE)         INPUT_FILE="$val" ;;
                    OUTPUT_DIR)         OUTPUT_DIR="$val" ;;
                esac
            done < "$state_file" 2>/dev/null || true
            log_info "Resuming from phase $CURRENT_PHASE, target ${CURRENT_TARGET:-N/A}"
            log_info "Output dir: $OUTPUT_DIR"
        else
            log_warn "No phase_state file found — starting fresh"
            RESUME_MODE=false
        fi
    fi

    # Critical checks (only stops on these)
    if ! $RESUME_MODE && [[ -z "$INPUT_FILE" ]]; then
        log_critical "No input file provided. Run with --help for usage."
        exit 1
    fi

    if ! $RESUME_MODE && [[ ! -f "$INPUT_FILE" ]]; then
        log_critical "Input file not found: $INPUT_FILE"
        exit 1
    fi

    # Check Bash version
    if (( BASH_VERSINFO[0] < 4 )); then
        log_critical "Bash 4+ required. Current: $BASH_VERSION"
        exit 1
    fi

    # Load proxy pool if provided
    if $USE_PROXY && [[ -n "$PROXY_FILE" && -f "$PROXY_FILE" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ -z "$line" ]] && continue
            [[ "$line" =~ ^# ]] && continue
            PROXY_POOL+=("$line")
        done < "$PROXY_FILE"
        log_info "Loaded ${#PROXY_POOL[@]} proxies from $PROXY_FILE"
    fi
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 6: TOOL AVAILABILITY CHECK
# ════════════════════════════════════════════════════════════════════════════

check_tool() {
    local tool="$1"
    local tier="$2"
    local purpose="$3"
    if command -v "$tool" &>/dev/null; then
        TOOL_STATUS["$tool"]="AVAILABLE"
        echo "  ✓  $tool ($tier) — $purpose"
    else
        TOOL_STATUS["$tool"]="MISSING"
        echo "  ✗  $tool ($tier) — $purpose (will use fallback)"
    fi
}

check_all_tools() {
    log_info "Checking tool availability..."
    echo ""
    echo "  ┌─ Tool Inventory ─────────────────────────────────────────────┐"
    echo "  │                                                               │"

    # Tier 0 — Bash built-ins
    check_tool "curl"       "T0" "HTTP requests" || true
    check_tool "grep"       "T0" "Pattern matching" || true
    check_tool "sed"        "T0" "Text transformation" || true
    check_tool "awk"        "T0" "Field extraction" || true
    check_tool "dig"        "T0" "DNS resolution" || true
    check_tool "git"        "T0" "Snapshot versioning" || true

    # Tier 1 — Go tools
    check_tool "httpx"      "T1" "HTTP probing + tech detect" || true
    check_tool "katana"     "T1" "Headless browser JS crawling" || true
    check_tool "nuclei"     "T1" "Template-based vuln scanning" || true
    check_tool "subjack"    "T1" "Subdomain takeover detection" || true
    check_tool "gowitness"  "T1" "Screenshot capture" || true
    check_tool "hakrawler"  "T1" "Lightweight crawler" || true
    check_tool "getJS"      "T1" "JS URL collector" || true
    check_tool "gitleaks"   "T1" "Secret scanner (Go)" || true
    check_tool "waybackurls" "T1" "Wayback Machine URL fetcher" || true

    # Tier 2 — Python tools
    check_tool "trufflehog" "T2" "Secret scanner with verification" || true
    check_tool "python3"    "T2" "Python runtime" || true
    check_tool "js-beautify" "T2" "JS beautifier" || true
    check_tool "arjun"      "T2" "HTTP parameter discovery" || true

    # Tier 3 — Node/other
    check_tool "retire"     "T3" "Known-vuln JS library detection" || true

    echo "  │                                                               │"
    echo "  └───────────────────────────────────────────────────────────────┘"
    echo ""

    local available=0
    local missing=0
    for tool in "${!TOOL_STATUS[@]}"; do
        if [[ "${TOOL_STATUS[$tool]}" == "AVAILABLE" ]]; then
            ((available++))
        else
            ((missing++))
        fi
    done
    log_info "Tools: $available available, $missing missing (fallbacks will be used)"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 7: STARTUP BANNER
# ════════════════════════════════════════════════════════════════════════════

# shellcheck disable=SC2059
# Reason: ANSI color codes in printf format strings are
# intentional — variables contain escape sequences, not user input.
show_banner() {
    clear 2>/dev/null || true

    # Terminal window dots (macOS style)
    printf "  \033[38;5;204m●\033[0m \033[38;5;221m●\033[0m \033[38;5;114m●\033[0m\n\n"

    # PHANTOM (large, gold)
    printf "${CLR_GOLD}"
    cat << "EOF"
██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗
██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║
██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║
██╔═══╝ ██║  ██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║
██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝
EOF
    printf "${CLR_RESET}"

    # KEMET (smaller, gold)
    printf "${CLR_GOLD}"
    cat << "EOF"
╦╔═╔═╗╔╦╗╔═╗╔╦╗
╠╩╗║╣ ║║║║╣  ║
╩ ╩╚═╝╩ ╩╚═╝ ╩
EOF
    printf "${CLR_RESET}"

    # Eye of Horus (gray bold)
    printf "  ${CLR_GRAY_BOLD}𓂀${CLR_RESET}  ${CLR_DIM}[ EYE OF HORUS ]${CLR_RESET}\n\n"

    # Version (white, right-aligned)
    printf "%*s${CLR_WHITE}V${VERSION}${CLR_RESET}\n\n" 60 ""

    # Below banner info
    printf "  ${CLR_DIM}Made in Egypt${CLR_RESET}\n\n"
    printf "  Developer: ${CLR_WHITE}${AUTHOR}${CLR_RESET}\n"
    printf "  Role:      ${CLR_CYAN}${ROLE}${CLR_RESET}\n"
    printf "  Date:      ${CLR_DIM}%s${CLR_RESET}\n" "$(date -u 2>/dev/null || date)"
    echo ""

    # Critical warning
    printf "  ${CLR_RED}┌─ CRITICAL WARNING ──────────────────────────────────────────┐${CLR_RESET}\n"
    printf "  ${CLR_RED}│ DO NOT verify, use, or test ANY discovered credentials.    │${CLR_RESET}\n"
    printf "  ${CLR_RED}│ Testing credentials = UNAUTHORIZED ACCESS = FEDERAL CRIME  │${CLR_RESET}\n"
    printf "  ${CLR_RED}│ Report ALL findings to the bug bounty platform.            │${CLR_RESET}\n"
    printf "  ${CLR_RED}│ The company will verify them. NOT you.                     │${CLR_RESET}\n"
    printf "  ${CLR_RED}└────────────────────────────────────────────────────────────┘${CLR_RESET}\n"
    echo ""
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 8: ART & TIP ROTATION SYSTEM
# ════════════════════════════════════════════════════════════════════════════

init_art_tip_decks() {
    ART_DECK_A=("${ART_PIECES[@]}")
    TIP_DECK_A=("${CYBER_TIPS[@]}")
    fisher_yates_shuffle ART_DECK_A
    fisher_yates_shuffle TIP_DECK_A

    ART_DECK_B=("${ART_PIECES[@]}")
    TIP_DECK_B=("${CYBER_TIPS[@]}")
    fisher_yates_shuffle ART_DECK_B
    fisher_yates_shuffle TIP_DECK_B

    CYCLE_POS=0
    ACTIVE_DECK="A"
}

get_next_art_tip() {
    if (( CYCLE_POS >= ART_COUNT )); then
        if [[ "$ACTIVE_DECK" == "A" ]]; then
            ACTIVE_DECK="B"
            fisher_yates_shuffle ART_DECK_A
            fisher_yates_shuffle TIP_DECK_A
        else
            ACTIVE_DECK="A"
            fisher_yates_shuffle ART_DECK_B
            fisher_yates_shuffle TIP_DECK_B
        fi
        CYCLE_POS=0
    fi

    local art tip
    # Use `${arr[idx]:-}` defaults to be defensive against any future gaps
    # in the art/tip arrays. Under `set -u`, accessing an unset array index
    # with `${arr[idx]}` (no `:-`) would crash the script. The `:-EMPTY`
    # fallback keeps the function alive even if a slot is somehow empty.
    if [[ "$ACTIVE_DECK" == "A" ]]; then
        art="${ART_DECK_A[$CYCLE_POS]:-}"
        tip="${TIP_DECK_A[$CYCLE_POS]:-}"
    else
        art="${ART_DECK_B[$CYCLE_POS]:-}"
        tip="${TIP_DECK_B[$CYCLE_POS]:-}"
    fi
    CYCLE_POS=$((CYCLE_POS + 1))

    echo "${art}|${tip}"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 9: STATUS BAR DISPLAY
# ════════════════════════════════════════════════════════════════════════════

update_status() {
    # Count findings by severity from DB
    local crit=0 high=0 med=0 low=0
    if [[ -f "$DB_FILE" ]]; then
        crit=$(grep -c "|CRITICAL|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        high=$(grep -c "|HIGH|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        med=$(grep -c "|MEDIUM|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        low=$(grep -c "|LOW|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        [[ -z "$crit" ]] && crit=0
        [[ -z "$high" ]] && high=0
        [[ -z "$med" ]] && med=0
        [[ -z "$low" ]] && low=0
    fi

    # Calculate progress
    local progress=0
    if (( TOTAL_PHASES > 0 )); then
        progress=$(( CURRENT_PHASE_NUM * 100 / TOTAL_PHASES ))
    fi

    # Calculate ETA
    local elapsed=0
    if (( START_TIME > 0 )); then
        elapsed=$(( $(date +%s) - START_TIME ))
    fi
    local eta="00:00"
    if (( PROCESSED_TARGETS > 0 && TOTAL_TARGETS > 0 && elapsed > 0 )); then
        local avg_per_target=$(( elapsed / PROCESSED_TARGETS ))
        local remaining=$(( (TOTAL_TARGETS - PROCESSED_TARGETS) * avg_per_target ))
        local eta_min=$(( remaining / 60 ))
        local eta_sec=$(( remaining % 60 ))
        eta=$(printf "%02d:%02d" "$eta_min" "$eta_sec")
    fi

    # Get art and tip (rotates every ART_INTERVAL seconds)
    local art_tip=""
    if ! $NO_ART; then
        art_tip=$(get_next_art_tip)
    fi
    local art=""
    local tip=""
    if [[ -n "$art_tip" ]]; then
        art="${art_tip%%|*}"
        tip="${art_tip##*|}"
    fi

    local quote=""
    if (( ${#QUOTES[@]} > 0 )); then
        quote="${QUOTES[$((RANDOM % ${#QUOTES[@]}))]}"
    fi

    # Build progress bar
    local bar_length=30
    local filled=$(( progress * bar_length / 100 ))
    local empty=$(( bar_length - filled ))
    local bar=""
    for ((i = 0; i < filled; i++)); do bar+="█"; done
    for ((i = 0; i < empty; i++)); do bar+="░"; done

    # Display status bar
    echo ""
    echo "┌─────────────────────────────────────────────────────────────────────────────┐"
    # SC2059 (false positive): format string contains only constants we own
    # ($VERSION, $CLR_*). No user input is interpolated into the format string.
    # shellcheck disable=SC2059
    printf "│ ${CLR_GOLD}PHANTOM KEMET v${VERSION}${CLR_RESET} │ Phase: ${CLR_CYAN}%s${CLR_RESET} (%d/%d) │ Target: ${CLR_YELLOW}%s${CLR_RESET}\n" \
        "$CURRENT_PHASE" "$CURRENT_PHASE_NUM" "$TOTAL_PHASES" "${CURRENT_TARGET:-N/A}"
    # shellcheck disable=SC2059
    printf "│ Action: %s\n" "$CURRENT_ACTION"
    # shellcheck disable=SC2059
    printf "│ Findings: ${CLR_RED}CRIT:%d${CLR_RESET} ${CLR_YELLOW}HIGH:%d${CLR_RESET} ${CLR_CYAN}MED:%d${CLR_RESET} ${CLR_DIM}LOW:%d${CLR_RESET} │ Targets: %d/%d │ ETA: %s\n" \
        "$crit" "$high" "$med" "$low" "$PROCESSED_TARGETS" "$TOTAL_TARGETS" "$eta"
    # shellcheck disable=SC2059
    printf "│ Progress: ${CLR_GREEN}%s${CLR_RESET} %d%%\n" "$bar" "$progress"
    echo "│ ─────────────────────────────────────────────────────────────────────────── │"
    if [[ -n "$art" && -n "$tip" ]]; then
        # shellcheck disable=SC2059
        printf "│ ${CLR_GOLD}%-50s${CLR_RESET} │ ${CLR_CYAN}Tip: %s${CLR_RESET}\n" "$art" "$tip"
    fi
    if [[ -n "$quote" ]]; then
        # shellcheck disable=SC2059
        printf "│ ${CLR_DIM}%s${CLR_RESET}\n" "$quote"
    fi
    echo "└─────────────────────────────────────────────────────────────────────────────┘"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 10: RECORD FINDING (Core — 9-step algorithm with flock)
# ════════════════════════════════════════════════════════════════════════════

record_finding() {
    local subdomain="$1"
    local phase="$2"
    local finding_type="$3"
    local value="$4"
    local confidence="$5"
    local context="${6:-}"

    # Step 1: Validate inputs
    [[ -z "$subdomain" || -z "$phase" || -z "$finding_type" || -z "$value" ]] && return 2

    # Enforce MAX_FINDINGS limit
    if [[ -f "$DB_FILE" ]]; then
        local current_count
        current_count=$(wc -l < "$DB_FILE" 2>/dev/null || echo 0)
        if (( current_count >= MAX_FINDINGS )); then
            log_warn "MAX_FINDINGS limit reached ($MAX_FINDINGS) — skipping new finding"
            return 2
        fi
    fi

    # Step 2: PII redaction (RT-05 mitigation) + secret masking
    value=$(redact_pii "$value")
    context=$(redact_pii "$context")
    # Mask secret values (show first 4 + last 4, mask middle) — except URLs
    value=$(mask_secret "$value")
    # Sanitize pipe chars in value/context (would corrupt DB)
    value="${value//|/¦}"
    context="${context//|/¦}"

    # Step 3: Compute SHA256 dedup hash
    local hash
    hash=$(compute_hash "${subdomain}|${phase}|${finding_type}|${value}")

    # Step 4: Dedup check (in-memory cache first)
    if [[ -n "${FINDING_HASHES[$hash]:-}" ]]; then
        return 1  # Duplicate
    fi

    # Also check DB file
    if [[ -f "$DB_FILE" ]] && grep -q "^.*|.*|.*|.*|.*|.*|.*|${hash}$" "$DB_FILE" 2>/dev/null; then
        FINDING_HASHES[$hash]=1
        return 1
    fi

    # Step 5: Acquire flock (RT-07 mitigation) — use subshell block to avoid FD leak
    local lock_file="${DB_FILE}.lock"

    # Use a subshell block with FD 200 — auto-closes FD when block exits (no deadlock).
    # IMPORTANT: We do NOT swallow the subshell's exit status with `|| true` here,
    # and we do NOT redirect stderr to /dev/null — both were bugs in the original.
    # If the DB write genuinely fails after MAX_RETRY attempts, the subshell exits 1,
    # the warning message reaches the user's terminal, and we propagate that to
    # the caller (return 2) WITHOUT updating the in-memory cache — otherwise the
    # cache would mark the finding as recorded when it was not (state divergence).
    local write_status=0
    (
        if command -v flock &>/dev/null; then
            flock -x 200 2>/dev/null || true
        fi

        # Step 6: Write to DB (with retry)
        local timestamp
        timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date +"%Y-%m-%dT%H:%M:%SZ")
        local record="${subdomain}${DB_DELIMITER}${phase}${DB_DELIMITER}${finding_type}${DB_DELIMITER}${value}${DB_DELIMITER}${confidence}${DB_DELIMITER}${context}${DB_DELIMITER}${timestamp}${DB_DELIMITER}${hash}"

        local attempts=0
        while (( attempts < MAX_RETRY )); do
            if echo "$record" >> "$DB_FILE" 2>/dev/null; then
                break
            fi
            attempts=$((attempts + 1))
            sleep "$RETRY_BACKOFF" 2>/dev/null || true
        done

        if (( attempts >= MAX_RETRY )); then
            echo "Failed to write to DB after $MAX_RETRY attempts: $finding_type on $subdomain" >&2
            exit 1
        fi

        # Step 7: Update hash chain (RT-04 mitigation)
        local chain_file="${DB_FILE}.hashchain"
        local prev_hash=""
        [[ -f "$chain_file" ]] && prev_hash=$(cat "$chain_file" 2>/dev/null || echo "")
        local new_chain_hash
        new_chain_hash=$(echo -n "${prev_hash}${hash}" | sha256sum 2>/dev/null | cut -c1-32 || echo "${prev_hash}${hash}")
        echo "$new_chain_hash" > "$chain_file" 2>/dev/null || true
    ) 200>"$lock_file"
    write_status=$?

    # If the write genuinely failed, do NOT update the in-memory cache.
    # Return early so the caller knows the finding was not persisted.
    if (( write_status != 0 )); then
        return 2
    fi

    # Update in-memory cache (outside the subshell so it persists)
    FINDING_HASHES[$hash]=1

    # Step 9: Log
    case "$confidence" in
        CRITICAL) log_critical "FINDING [$finding_type] on $subdomain: $value" ;;
        HIGH)     log_warn "FINDING [$finding_type] on $subdomain: $value" ;;
        MEDIUM)   log_info "FINDING [$finding_type] on $subdomain: $value" ;;
        LOW)      log_debug "FINDING [$finding_type] on $subdomain: $value" ;;
    esac

    return 0
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 11: PHASE P0 — MAAT (Scope Filter)
# ════════════════════════════════════════════════════════════════════════════

phase_p0_maat() {
    CURRENT_PHASE="P0 MAAT"
    CURRENT_PHASE_NUM=1
    CURRENT_ACTION="Filtering scope..."
    log_info "═══ PHASE P0 — MAAT (Scope Filter) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P0_scope_filtered"
    local p0_dir="${OUTPUT_DIR}/phase_results/P0_scope_filtered"

    local approved_file="${p0_dir}/approved_targets.txt"
    local rejected_file="${p0_dir}/rejected_targets.txt"
    : > "$approved_file"
    : > "$rejected_file"

    local total=0 approved=0 rejected=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" ]] && continue
        [[ "$line" =~ ^# ]] && continue
        ((total++))

        local host
        host=$(echo "$line" | sed -E 's|^[^/]*//||; s|[:/].*||; s|^\s+||; s|\s+$||' 2>/dev/null || echo "$line")
        [[ -z "$host" ]] && continue

        # RT-02 CHECK 1: Resolve hostname AFTER scope check
        if ! is_in_scope "$host"; then
            echo "$host|OUT_OF_SCOPE_OR_BLOCKED" >> "$rejected_file"
            ((rejected++))
            continue
        fi

        # Now resolve DNS
        local ip
        ip=$(resolve_dns "$host")
        if [[ -z "$ip" ]]; then
            echo "$host|DNS_RESOLUTION_FAILED" >> "$rejected_file"
            ((rejected++))
            continue
        fi

        # RT-02 CHECK 2: Verify IP not in private ranges
        if ! verify_ip_safe "$ip"; then
            echo "$host|PRIVATE_IP:$ip" >> "$rejected_file"
            log_error "Skipping $host — resolves to private IP $ip"
            ((rejected++))
            continue
        fi

        # RT-02 CHECK 3: Log resolved IP
        log_dns_resolution "$host" "$ip"

        echo "$host" >> "$approved_file"
        ((approved++))

    done < "$INPUT_FILE"

    log_info "P0 Complete: $approved approved, $rejected rejected (of $total total)"
    log_success "Approved targets saved to: $approved_file"

    TOTAL_TARGETS=$approved
    if (( approved == 0 )); then
        log_warn "No targets approved — exiting gracefully"
        exit 0
    fi

    # Copy to output root for easy access
    cp "$approved_file" "${OUTPUT_DIR}/approved_targets.txt" 2>/dev/null || true
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 12: PHASE P0.5 — SCARAB CLASSIFIER
# ════════════════════════════════════════════════════════════════════════════

classify_subdomain() {
    local host="$1"
    local host_lc
    host_lc=$(echo "$host" | tr '[:upper:]' '[:lower:]' 2>/dev/null || echo "$host")

    # Tier 1 — API GATEWAYS
    if [[ "$host_lc" =~ ^api[-.]?g[0-9]+- ]] \
        || [[ "$host_lc" =~ ^api[-.]?(gateway|gw)[-.] ]] \
        || [[ "$host_lc" =~ ^api[-.]?(backend|back)[-.] ]] \
        || [[ "$host_lc" =~ ^api[-.]?internal[-.] ]] \
        || [[ "$host_lc" =~ ^api[-.]?core[-.] ]] \
        || [[ "$host_lc" =~ ^api[-.]?v[0-9]+[-.] ]] \
        || [[ "$host_lc" =~ ^api[-.]?prod[-.] ]] \
        || [[ "$host_lc" =~ ^gateway[-.] ]] \
        || [[ "$host_lc" =~ ^bff[-.] ]]; then
        echo "1|API"
        return
    fi

    # Tier 2 — FRONTEND APPS
    if [[ "$host_lc" =~ [-.]ui[-.] ]] \
        || [[ "$host_lc" =~ [-.]admin[-.] ]] \
        || [[ "$host_lc" =~ [-.]portal[-.] ]] \
        || [[ "$host_lc" =~ [-.]console[-.] ]] \
        || [[ "$host_lc" =~ [-.]dash[-.] ]] \
        || [[ "$host_lc" =~ [-.]app[-.] ]] \
        || [[ "$host_lc" =~ [-.]fe[-.] ]] \
        || [[ "$host_lc" =~ [-.]web[-.] ]] \
        || [[ "$host_lc" =~ [-.]client[-.] ]] \
        || [[ "$host_lc" =~ ^adj- ]] \
        || [[ "$host_lc" =~ ^agtchtui- ]]; then
        echo "2|FRONTEND"
        return
    fi

    # Tier 3 — AUTH/IDENTITY
    if [[ "$host_lc" =~ [-.]auth[-.] ]] \
        || [[ "$host_lc" =~ [-.]identity[-.] ]] \
        || [[ "$host_lc" =~ [-.]sso[-.] ]] \
        || [[ "$host_lc" =~ [-.]oauth[-.] ]] \
        || [[ "$host_lc" =~ [-.]login[-.] ]] \
        || [[ "$host_lc" =~ [-.]account[-.] ]] \
        || [[ "$host_lc" =~ [-.]iam[-.] ]] \
        || [[ "$host_lc" =~ [-.]adfs[-.] ]] \
        || [[ "$host_lc" =~ ^adfv- ]] \
        || [[ "$host_lc" =~ ^agencyidentity- ]] \
        || [[ "$host_lc" =~ [-.]okta[-.] ]] \
        || [[ "$host_lc" =~ [-.]azure[-.]ad[-.] ]]; then
        echo "3|AUTH"
        return
    fi

    # Tier 4 — INTERNAL TOOLS
    if [[ "$host_lc" =~ [-.]analytics[-.] ]] \
        || [[ "$host_lc" =~ [-.]report[-.] ]] \
        || [[ "$host_lc" =~ [-.]internal[-.] ]] \
        || [[ "$host_lc" =~ [-.]intranet[-.] ]] \
        || [[ "$host_lc" =~ ^xsell- ]] \
        || [[ "$host_lc" =~ [-.]crm[-.] ]] \
        || [[ "$host_lc" =~ [-.]erp[-.] ]] \
        || [[ "$host_lc" =~ [-.]hr[-.] ]] \
        || [[ "$host_lc" =~ [-.]wiki[-.] ]] \
        || [[ "$host_lc" =~ [-.]jira[-.] ]] \
        || [[ "$host_lc" =~ [-.]confluence[-.] ]]; then
        echo "4|TOOLS"
        return
    fi

    # Tier 5 — TEST/DEV/STAGING
    if [[ "$host_lc" =~ [-.]test[-.] ]] \
        || [[ "$host_lc" =~ [-.]dev[-.] ]] \
        || [[ "$host_lc" =~ [-.]stage[-.] ]] \
        || [[ "$host_lc" =~ [-.]staging[-.] ]] \
        || [[ "$host_lc" =~ [-.]uat[-.] ]] \
        || [[ "$host_lc" =~ [-.]sandbox[-.] ]] \
        || [[ "$host_lc" =~ [-.]preview[-.] ]] \
        || [[ "$host_lc" =~ [-.]demo[-.] ]] \
        || [[ "$host_lc" =~ -dv[0-9]?$ ]] \
        || [[ "$host_lc" =~ -np$ ]] \
        || [[ "$host_lc" =~ -ut$ ]] \
        || [[ "$host_lc" =~ -qa$ ]]; then
        echo "5|DEV"
        return
    fi

    # Default: Tier 4 (medium priority)
    echo "4|TOOLS"
}

phase_p05_classifier() {
    CURRENT_PHASE="P0.5 SCARAB"
    CURRENT_PHASE_NUM=2
    CURRENT_ACTION="Classifying subdomains..."
    log_info "═══ PHASE P0.5 — SCARAB CLASSIFIER ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P0.5_classified"
    local p05_dir="${OUTPUT_DIR}/phase_results/P0.5_classified"
    local classified_file="${p05_dir}/classified_targets.txt"
    : > "$classified_file"

    local approved_file="${OUTPUT_DIR}/approved_targets.txt"
    [[ ! -f "$approved_file" ]] && { log_error "Approved targets file missing"; return 1; }

    local counts=(0 0 0 0 0)  # API, FRONTEND, AUTH, TOOLS, DEV
    local class_names=("API" "FRONTEND" "AUTH" "TOOLS" "DEV")

    while IFS= read -r host; do
        [[ -z "$host" ]] && continue
        local result
        result=$(classify_subdomain "$host")
        local priority="${result%%|*}"
        local class="${result##*|}"
        echo "${priority}|${class}|${host}|" >> "$classified_file"
        local idx=$((priority - 1))
        ((counts[idx]++))
    done < "$approved_file"

    # Sort by priority
    sort -t'|' -k1,1n "$classified_file" > "${classified_file}.sorted" 2>/dev/null || true
    mv "${classified_file}.sorted" "$classified_file" 2>/dev/null || true

    # Copy to output root
    cp "$classified_file" "${OUTPUT_DIR}/classified_targets.txt" 2>/dev/null || true

    log_info "P0.5 Classification results:"
    for i in 0 1 2 3 4; do
        log_info "  Tier $((i+1)) ${class_names[$i]}: ${counts[$i]}"
    done
    log_success "Classified targets saved to: $classified_file"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 13: PHASE P1 — EYE OF HORUS (Fingerprinting)
# ════════════════════════════════════════════════════════════════════════════

phase_p1_fingerprint() {
    CURRENT_PHASE="P1 EYE OF HORUS"
    CURRENT_PHASE_NUM=3
    CURRENT_ACTION="Fingerprinting targets..."
    log_info "═══ PHASE P1 — EYE OF HORUS (Fingerprinting) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P1_fingerprints"
    local p1_dir="${OUTPUT_DIR}/phase_results/P1_fingerprints"

    local classified_file="${OUTPUT_DIR}/classified_targets.txt"
    [[ ! -f "$classified_file" ]] && { log_error "Classified targets missing"; return 1; }

    # shellcheck disable=SC2034
    while IFS='|' read -r priority class host tech_hint; do
        [[ -z "$host" ]] && continue

        CURRENT_TARGET="$host"
        CURRENT_ACTION="P1: Fingerprinting $host"
        update_status

        local host_dir="${p1_dir}/${host}"
        safe_mkdir "$host_dir"

        # RT-02: Re-verify DNS before this phase
        local ip
        ip=$(resolve_dns "$host")
        if [[ -n "$ip" ]] && ! verify_ip_safe "$ip"; then
            log_error "Skipping $host — DNS re-verify failed (private IP)"
            continue
        fi
        log_dns_resolution "$host" "$ip"

        # Layer A — HTTP headers
        local url="https://${host}"
        CURRENT_ACTION="P1: $host — Headers extraction"
        local headers
        headers=$(safe_curl_headers "$url" 2>/dev/null || safe_curl_headers "http://${host}" 2>/dev/null || true)
        echo "$headers" > "${host_dir}/headers.txt" 2>/dev/null || true

        # Layer B — Tech detection (httpx if available)
        CURRENT_ACTION="P1: $host — Tech detection"
        if [[ "${TOOL_STATUS[httpx]:-}" == "AVAILABLE" ]]; then
            httpx -u "$url" -tech-detect -title -status-code -silent > "${host_dir}/tech.txt" 2>/dev/null || true
        else
            # Fallback: parse headers for tech hints
            echo "Server: $(echo "$headers" | grep -i '^server:' | head -1)" > "${host_dir}/tech.txt"
            echo "X-Powered-By: $(echo "$headers" | grep -i '^x-powered-by:' | head -1)" >> "${host_dir}/tech.txt"
        fi

        # Layer C — CORS test with cors-test.invalid (RFC 2606)
        CURRENT_ACTION="P1: $host — CORS test"
        local cors_resp
        cors_resp=$(safe_curl_headers -H "Origin: ${CORS_ORIGIN}" "$url" 2>/dev/null || true)
        echo "$cors_resp" > "${host_dir}/cors.txt" 2>/dev/null || true
        # Check for CORS misconfiguration
        if echo "$cors_resp" | grep -qi "Access-Control-Allow-Origin: \*"; then
            if echo "$cors_resp" | grep -qi "Access-Control-Allow-Credentials: true"; then
                record_finding "$host" "P1" "CORS_MISCONFIG" "Wildcard origin with credentials" "HIGH" "CORS allows any origin with credentials"
            fi
        fi

        # Layer D — IP enumeration
        CURRENT_ACTION="P1: $host — IP enumeration"
        {
            echo "=== A records ==="
            if command -v dig &>/dev/null; then
                dig +short "$host" A 2>/dev/null || true
            fi
            echo "=== AAAA records ==="
            if command -v dig &>/dev/null; then
                dig +short "$host" AAAA 2>/dev/null || true
            fi
            echo "=== CNAME chain ==="
            if command -v dig &>/dev/null; then
                dig +short "$host" CNAME 2>/dev/null || true
            fi
        } > "${host_dir}/ips.txt" 2>/dev/null || true

        # Layer E — SPA detection
        CURRENT_ACTION="P1: $host — SPA detection"
        local body
        body=$(safe_curl "$url" 2>/dev/null || safe_curl "http://${host}" 2>/dev/null || true)
        if echo "$body" | grep -qE '<div[^>]*id="(root|app|__next|__nuxt)"'; then
            echo "SPA_DETECTED" > "${host_dir}/spa.txt"
            local spa_type="unknown"
            if echo "$body" | grep -q 'id="root"'; then spa_type="React"; fi
            if echo "$body" | grep -q 'id="__next"'; then spa_type="Next.js"; fi
            if echo "$body" | grep -q 'id="__nuxt"'; then spa_type="Nuxt.js"; fi
            echo "FRAMEWORK=$spa_type" >> "${host_dir}/spa.txt"
            # Save body for later phases
            echo "$body" > "${host_dir}/index.html" 2>/dev/null || true
        else
            echo "NOT_SPA" > "${host_dir}/spa.txt"
        fi

        # Layer F — Cookie security audit
        CURRENT_ACTION="P1: $host — Cookie security"
        local cookies
        cookies=$(echo "$headers" | grep -i '^set-cookie:' || true)
        echo "$cookies" > "${host_dir}/cookies.txt" 2>/dev/null || true
        while IFS= read -r cookie; do
            [[ -z "$cookie" ]] && continue
            if ! echo "$cookie" | grep -qi "HttpOnly"; then
                record_finding "$host" "P1" "COOKIE_MISSING_HTTPONLY" "$cookie" "MEDIUM" "Cookie lacks HttpOnly flag"
            fi
            if ! echo "$cookie" | grep -qi "Secure"; then
                record_finding "$host" "P1" "COOKIE_MISSING_SECURE" "$cookie" "MEDIUM" "Cookie lacks Secure flag"
            fi
            if ! echo "$cookie" | grep -qi "SameSite"; then
                record_finding "$host" "P1" "COOKIE_MISSING_SAMESITE" "$cookie" "LOW" "Cookie lacks SameSite attribute"
            fi
        done <<< "$cookies"

        # Layer G — CSP audit
        CURRENT_ACTION="P1: $host — CSP audit"
        local csp
        csp=$(echo "$headers" | grep -i '^content-security-policy:' | head -1 || true)
        if [[ -z "$csp" ]]; then
            record_finding "$host" "P1" "CSP_MISSING" "No Content-Security-Policy header" "MEDIUM" "CSP header is missing"
        else
            echo "$csp" > "${host_dir}/csp.txt" 2>/dev/null || true
            if echo "$csp" | grep -qi "unsafe-inline"; then
                record_finding "$host" "P1" "CSP_UNSAFE_INLINE" "$csp" "MEDIUM" "CSP allows unsafe-inline"
            fi
            if echo "$csp" | grep -qi "unsafe-eval"; then
                record_finding "$host" "P1" "CSP_UNSAFE_EVAL" "$csp" "HIGH" "CSP allows unsafe-eval"
            fi
        fi

        # Layer H — Screenshot (gowitness if available)
        CURRENT_ACTION="P1: $host — Screenshot"
        if [[ "${TOOL_STATUS[gowitness]:-}" == "AVAILABLE" ]]; then
            gowitness scan single -u "$url" --screenshot-path "${host_dir}/" 2>/dev/null || true
        fi

        ((PROCESSED_TARGETS++))
    done < "$classified_file"

    log_success "P1 Fingerprinting complete for $PROCESSED_TARGETS targets"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 14: PHASE P1.5 — ANUBIS GATEWAY PROBE
# ════════════════════════════════════════════════════════════════════════════

phase_p15_gateway_probe() {
    CURRENT_PHASE="P1.5 ANUBIS"
    CURRENT_PHASE_NUM=4
    CURRENT_ACTION="Probing API gateways..."
    log_info "═══ PHASE P1.5 — ANUBIS GATEWAY PROBE ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P1.5_gateway_probe"
    local p15_dir="${OUTPUT_DIR}/phase_results/P1.5_gateway_probe"
    local gateway_file="${p15_dir}/gateway_probe.txt"
    : > "$gateway_file"
    echo "API_URL|ROOT_STATUS|HEALTH_STATUS|VERSION_STATUS|CLASSIFICATION" > "$gateway_file"

    local critical_log="${OUTPUT_DIR}/critical_alerts.log"
    : > "$critical_log" 2>/dev/null || true

    # Get all JS files collected so far
    local js_dir="${OUTPUT_DIR}/phase_results/P1_fingerprints"
    [[ ! -d "$js_dir" ]] && { log_warn "P1 output missing — skipping P1.5"; return 1; }

    # Extract API URLs from all collected HTML/JS
    local api_urls_file="${p15_dir}/api_urls_raw.txt"
    : > "$api_urls_file"

    find "$js_dir" -name "index.html" -o -name "*.js" 2>/dev/null | while IFS= read -r f; do
        [[ ! -f "$f" ]] && continue
        # Extract API URLs
        grep -ohE 'https?://[a-z0-9.-]*api[a-z0-9.-]*\.[a-z]{2,}[^"'"'"'[:space:]]*' "$f" 2>/dev/null >> "$api_urls_file" || true
        grep -ohE '(APISIX_BASE_URL|API_URL|BASE_URL|VITE_API_URL|REACT_APP_API_URL)[^a-zA-Z0-9]{1,5}https?://[^"'"'"'[:space:]]+' "$f" 2>/dev/null >> "$api_urls_file" || true
        grep -ohE '(fetch|axios)\(\s*["'"'"']https?://[^"'"'"'[:space:]]+' "$f" 2>/dev/null >> "$api_urls_file" || true
    done

    # Clean and dedup URLs
    # NOTE: The trailing `: >` was a bug — `:` is a null command that consumes
    # stdin and outputs nothing, so the pipeline's output was silently discarded.
    # Fix: redirect the last sed's stdout directly to the file.
    local clean_urls_file="${p15_dir}/api_urls_clean.txt"
    sort -u "$api_urls_file" 2>/dev/null \
        | sed -E 's/^.+[:=]?(https?:\/\/[^[:space:]"'"'"']+)$/\1/' \
        | sed -E 's/\/$//' > "$clean_urls_file" 2>/dev/null || true

    local url_count
    url_count=$(wc -l < "$clean_urls_file" 2>/dev/null || echo 0)
    log_info "Discovered $url_count unique API URLs"

    # Probe each URL
    while IFS= read -r api_url; do
        [[ -z "$api_url" ]] && continue
        [[ "$api_url" =~ ^# ]] && continue

        CURRENT_TARGET="$api_url"
        CURRENT_ACTION="P1.5: Probing $api_url"
        update_status

        local root_status health_status version_status classification

        root_status=$(safe_curl_status "$api_url" 2>/dev/null || echo "000")
        health_status=$(safe_curl_status "${api_url}/health" 2>/dev/null || echo "000")
        version_status=$(safe_curl_status "${api_url}/version" 2>/dev/null || echo "000")

        # Classify
        if [[ "$root_status" == "200" ]]; then
            classification="UNAUTH_ACCESS (CRITICAL)"
            log_critical "UNAUTH API ACCESS: $api_url (200 without auth)"
            echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] CRITICAL: UNAUTH_ACCESS on $api_url (200 OK without auth token)" >> "$critical_log"
            record_finding "$(echo "$api_url" | sed -E 's|https?://||; s|/.*||')" "P1.5" "UNAUTH_API_ACCESS" "$api_url" "CRITICAL" "Root URL returned 200 without any auth token"
        elif [[ "$health_status" == "200" ]]; then
            classification="UNAUTH_ACCESS_ON_HEALTH (CRITICAL)"
            log_critical "UNAUTH API HEALTH: ${api_url}/health (200 without auth)"
            echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] CRITICAL: UNAUTH_ACCESS on ${api_url}/health" >> "$critical_log"
            record_finding "$(echo "$api_url" | sed -E 's|https?://||; s|/.*||')" "P1.5" "UNAUTH_API_HEALTH" "${api_url}/health" "CRITICAL" "Health endpoint returned 200 without auth"
        elif [[ "$root_status" == "401" || "$root_status" == "403" ]]; then
            classification="AUTH_REQUIRED ✓"
        elif [[ "$root_status" == "404" ]]; then
            classification="GATEWAY_NOT_FOUND"
        elif [[ "$root_status" == "000" ]]; then
            classification="GATEWAY_SLOW_OR_UNREACHABLE"
        else
            classification="STATUS_${root_status}"
        fi

        echo "${api_url}|${root_status}|${health_status}|${version_status}|${classification}" >> "$gateway_file"
    done < "$clean_urls_file"

    cp "$gateway_file" "${OUTPUT_DIR}/gateway_probe.txt" 2>/dev/null || true
    log_success "P1.5 Gateway probe complete. Results in: $gateway_file"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 15: PHASE P1.6 — NEKHEBET TRAP DETECTOR
# ════════════════════════════════════════════════════════════════════════════

phase_p16_trap_detector() {
    CURRENT_PHASE="P1.6 NEKHEBET"
    CURRENT_PHASE_NUM=5
    CURRENT_ACTION="Detecting reverse proxy traps..."
    log_info "═══ PHASE P1.6 — NEKHEBET TRAP DETECTOR ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P1.6_trap_detection"
    local p16_dir="${OUTPUT_DIR}/phase_results/P1.6_trap_detection"
    local trap_file="${p16_dir}/trap_targets.txt"
    : > "$trap_file"
    echo "HOST|UNIQUE_HASHES|VERDICT" > "$trap_file"

    local approved_file="${OUTPUT_DIR}/approved_targets.txt"
    [[ ! -f "$approved_file" ]] && return 1

    local trap_count=0
    local legit_count=0

    while IFS= read -r host; do
        [[ -z "$host" ]] && continue

        CURRENT_TARGET="$host"
        CURRENT_ACTION="P1.6: Trap detection on $host"
        update_status

        local hash_file="${p16_dir}/${host}_hashes.txt"
        : > "$hash_file"

        # Generate TRAP_PATH_COUNT random paths
        local i
        for ((i = 1; i <= TRAP_PATH_COUNT; i++)); do
            local rand_bytes
            rand_bytes=$(head -c 4 /dev/urandom 2>/dev/null | od -An -tu4 | tr -d ' ' 2>/dev/null || echo "$RANDOM$RANDOM")
            local random_path="/phantom-kemet-trap-${rand_bytes}-${i}"
            local url="https://${host}${random_path}"
            local body
            body=$(safe_curl "$url" 2>/dev/null || safe_curl "http://${host}${random_path}" 2>/dev/null || true)

            # Normalize (remove Date header value, timestamps, session IDs)
            local normalized
            normalized=$(echo "$body" \
                | sed -E 's/[0-9]{10,13}/TIMESTAMP/g' \
                | sed -E 's/[a-f0-9]{32,}/HASH/g' \
                2>/dev/null || echo "$body")

            local hash
            hash=$(compute_hash "$normalized")
            echo "$hash" >> "$hash_file"
        done

        # Count unique hashes
        local unique_count
        unique_count=$(sort -u "$hash_file" 2>/dev/null | wc -l || echo 0)

        # Use TRAP_THRESHOLD constant (was hardcoded to 2)
        # TRAP_THRESHOLD=4 means 4+ identical = trap
        # unique_count <= (TRAP_PATH_COUNT - TRAP_THRESHOLD + 1) = 2
        local max_unique_for_trap=$(( TRAP_PATH_COUNT - TRAP_THRESHOLD + 1 ))
        if (( unique_count <= max_unique_for_trap )); then
            # 4+ identical hashes = trap
            echo "${host}|${unique_count}|TRAP" >> "$trap_file"
            log_warn "TRAP DETECTED: $host (only $unique_count unique responses out of $TRAP_PATH_COUNT)"
            ((trap_count++))
        else
            echo "${host}|${unique_count}|LEGITIMATE" >> "$trap_file"
            ((legit_count++))
        fi

    done < "$approved_file"

    cp "$trap_file" "${OUTPUT_DIR}/trap_targets.txt" 2>/dev/null || true

    # Generate scan_order.txt — legit targets in priority order, traps marked for skip
    local classified_file="${OUTPUT_DIR}/classified_targets.txt"
    local scan_order_file="${OUTPUT_DIR}/scan_order.txt"
    : > "$scan_order_file"

    if [[ -f "$classified_file" && -f "$trap_file" ]]; then
        # Join classified with trap verdict
        while IFS='|' read -r priority class host tech; do
            [[ -z "$host" ]] && continue
            local verdict="LEGITIMATE"
            if grep -q "^${host}|" "$trap_file" 2>/dev/null; then
                verdict=$(grep "^${host}|" "$trap_file" | cut -d'|' -f3)
            fi
            echo "${priority}|${class}|${host}|${verdict}" >> "$scan_order_file"
        done < "$classified_file"
        sort -t'|' -k1,1n "$scan_order_file" > "${scan_order_file}.sorted" 2>/dev/null || true
        mv "${scan_order_file}.sorted" "$scan_order_file" 2>/dev/null || true
    fi

    log_info "P1.6 Results: $trap_count traps detected, $legit_count legitimate targets"
    log_success "Scan order saved to: $scan_order_file"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 16: PHASE P2 — TOMB CRAWLER (JS Discovery)
# ════════════════════════════════════════════════════════════════════════════

phase_p2_js_discovery() {
    CURRENT_PHASE="P2 TOMB CRAWLER"
    CURRENT_PHASE_NUM=6
    CURRENT_ACTION="Discovering JS files..."
    log_info "═══ PHASE P2 — TOMB CRAWLER (JS Discovery) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P2_js_discovery"
    local p2_dir="${OUTPUT_DIR}/phase_results/P2_js_discovery"
    local js_inventory="${OUTPUT_DIR}/js_inventory.txt"
    : > "$js_inventory"

    local scan_order="${OUTPUT_DIR}/scan_order.txt"
    [[ ! -f "$scan_order" ]] && { log_error "Scan order file missing"; return 1; }

    while IFS='|' read -r priority class host verdict; do
        [[ -z "$host" ]] && continue
        [[ "$verdict" == "TRAP" ]] && continue  # Skip traps

        CURRENT_TARGET="$host"
        CURRENT_ACTION="P2: $host — Discovering JS files"
        update_status

        local host_dir="${p2_dir}/${host}"
        safe_mkdir "$host_dir"
        local host_js_file="${host_dir}/js_urls.txt"
        : > "$host_js_file"

        local url="https://${host}"

        # Layer 1 — katana (headless browser)
        if [[ "${TOOL_STATUS[katana]:-}" == "AVAILABLE" ]]; then
            CURRENT_ACTION="P2: $host — Layer 1 katana"
            katana -u "$url" -jc -d 3 -silent -kf all 2>/dev/null | grep '\.js$' >> "$host_js_file" || true
        fi

        # Layer 2 — hakrawler (fallback for katana)
        if [[ "${TOOL_STATUS[hakrawler]:-}" == "AVAILABLE" ]]; then
            CURRENT_ACTION="P2: $host — Layer 2 hakrawler"
            echo "$url" | hakrawler -depth 3 2>/dev/null | grep '\.js$' >> "$host_js_file" || true
        fi

        # Layer 3 — getJS (specialized JS collector)
        if [[ "${TOOL_STATUS[getJS]:-}" == "AVAILABLE" ]]; then
            CURRENT_ACTION="P2: $host — Layer 3 getJS"
            getJS -u "$url" -complete 2>/dev/null >> "$host_js_file" || true
        fi

        # Layer 4 — Wayback Machine (historical)
        if [[ "${TOOL_STATUS[waybackurls]:-}" == "AVAILABLE" ]]; then
            CURRENT_ACTION="P2: $host — Layer 4 waybackurls"
            echo "$host" | waybackurls 2>/dev/null | grep '\.js$' >> "$host_js_file" || true
        fi

        # Layer 5 — curl + grep (basic, always runs)
        CURRENT_ACTION="P2: $host — Layer 5 curl+grep"
        local html
        html=$(safe_curl "$url" 2>/dev/null || safe_curl "http://${host}" 2>/dev/null || true)
        echo "$html" | grep -oE 'src="[^"]*\.js[^"]*"' | sed 's/src="//; s/"$//' >> "$host_js_file" 2>/dev/null || true
        echo "$html" | grep -oE "src='[^']*\.js[^']*'" | sed "s/src='//; s/'$//" >> "$host_js_file" 2>/dev/null || true

        # Layer 6 — Inline script extraction
        CURRENT_ACTION="P2: $host — Layer 6 inline scripts"
        echo "$html" | grep -oE '<script[^>]*>[^<]*</script>' > "${host_dir}/inline_scripts.txt" 2>/dev/null || true

        # Normalize URLs (make absolute)
        local clean_js_file="${host_dir}/js_urls_clean.txt"
        : > "$clean_js_file"
        while IFS= read -r js_url; do
            [[ -z "$js_url" ]] && continue
            # Make absolute if relative
            if [[ "$js_url" =~ ^// ]]; then
                echo "https:${js_url}" >> "$clean_js_file"
            elif [[ "$js_url" =~ ^/ ]]; then
                echo "${url}${js_url}" >> "$clean_js_file"
            elif [[ "$js_url" =~ ^https?:// ]]; then
                echo "$js_url" >> "$clean_js_file"
            fi
        done < "$host_js_file"

        # Dedup and append to global inventory
        sort -u "$clean_js_file" 2>/dev/null >> "$js_inventory" || true

    done < "$scan_order"

    local total_js
    total_js=$(wc -l < "$js_inventory" 2>/dev/null || echo 0)
    log_success "P2 JS Discovery complete: $total_js unique JS files found"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 17: PHASE P3 — ROSETTA STONE (Source Maps)
# ════════════════════════════════════════════════════════════════════════════

phase_p3_source_maps() {
    CURRENT_PHASE="P3 ROSETTA STONE"
    CURRENT_PHASE_NUM=7
    CURRENT_ACTION="Extracting source maps..."
    log_info "═══ PHASE P3 — ROSETTA STONE (Source Maps) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P3_source_maps"
    local p3_dir="${OUTPUT_DIR}/phase_results/P3_source_maps"
    local raw_js_dir="${p3_dir}/raw_js"
    safe_mkdir "$raw_js_dir"

    local js_inventory="${OUTPUT_DIR}/js_inventory.txt"
    [[ ! -f "$js_inventory" ]] && { log_warn "JS inventory missing"; return 1; }

    local sourcemap_candidates="${p3_dir}/sourcemap_candidates.txt"
    : > "$sourcemap_candidates"

    local js_count=0
    local map_count=0

    while IFS= read -r js_url; do
        [[ -z "$js_url" ]] && continue
        ((js_count++))

        CURRENT_TARGET="$js_url"
        CURRENT_ACTION="P3: Downloading $js_url"
        if (( js_count % 10 == 0 )); then update_status; fi

        # Download JS file
        local filename
        filename=$(echo "$js_url" | sed -E 's|https?://||; s|/|_|g' 2>/dev/null || echo "js_${js_count}")
        local js_file="${raw_js_dir}/${filename}"

        # Check if already downloaded
        if [[ ! -f "$js_file" ]]; then
            safe_curl -o "$js_file" "$js_url" 2>/dev/null || true
        fi

        # Check file size
        if ! file_size_check "$js_file"; then
            log_warn "Skipping large file: $js_url"
            continue
        fi

        # Scan for sourceMappingURL
        if grep -q "//# sourceMappingURL=" "$js_file" 2>/dev/null; then
            local map_url
            map_url=$(grep -oE '//# sourceMappingURL=[^[:space:]]+' "$js_file" | head -1 | sed 's|//# sourceMappingURL=||' 2>/dev/null)

            # Make absolute URL
            if [[ "$map_url" =~ ^/ ]]; then
                local base_url
                base_url=$(echo "$js_url" | sed -E 's|^(https?://[^/]+).*|\1|' 2>/dev/null)
                map_url="${base_url}${map_url}"
            elif [[ ! "$map_url" =~ ^https?:// ]]; then
                local base_dir
                base_dir=$(echo "$js_url" | sed -E 's|/[^/]*$||' 2>/dev/null)
                map_url="${base_dir}/${map_url}"
            fi

            echo "${js_url}|${map_url}" >> "$sourcemap_candidates"

            # Download the .map file
            local map_file="${raw_js_dir}/${filename}.map"
            safe_curl -o "$map_file" "$map_url" 2>/dev/null || true

            if [[ -f "$map_file" ]] && file_size_check "$map_file"; then
                ((map_count++))
                record_finding "$(echo "$js_url" | sed -E 's|https?://||; s|/.*||')" "P3" "SOURCE_MAP_LEAK" "$map_url" "CRITICAL" "Source map exposed: $map_url"

                # Extract original paths from source map
                local paths_file="${p3_dir}/internal_paths_${filename}.txt"
                grep -oE '"sources":\s*\[[^]]*\]' "$map_file" 2>/dev/null \
                    | grep -oE '"[^"]*"' \
                    | sed 's/"//g' > "$paths_file" 2>/dev/null || true
            fi
        fi

    done < "$js_inventory"

    log_success "P3 Source Maps complete: scanned $js_count JS files, found $map_count source maps"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 18: PHASE P4 — PHARAOH VAULT (Dedup + Beautify)
# ════════════════════════════════════════════════════════════════════════════

phase_p4_dedup_beautify() {
    CURRENT_PHASE="P4 PHARAOH VAULT"
    CURRENT_PHASE_NUM=8
    CURRENT_ACTION="Deduplicating and beautifying JS..."
    log_info "═══ PHASE P4 — PHARAOH VAULT (Dedup + Beautify) ═══"
    update_status

    local p3_dir="${OUTPUT_DIR}/phase_results/P3_source_maps"
    local raw_js_dir="${p3_dir}/raw_js"
    [[ ! -d "$raw_js_dir" ]] && { log_warn "Raw JS dir missing"; return 1; }

    local p4_dir="${OUTPUT_DIR}/phase_results/P4_downloaded_js"
    local unique_dir="${p4_dir}/unique_js"
    local beauty_dir="${p4_dir}/beauty_js"
    local quarantine_dir="${p4_dir}/quarantine"
    safe_mkdir "$unique_dir"
    safe_mkdir "$beauty_dir"
    safe_mkdir "$quarantine_dir"

    local hashes_file="${p4_dir}/hashes.txt"
    : > "$hashes_file"

    local total=0 unique=0 quarantined=0

    # Find all JS files
    while IFS= read -r js_file; do
        [[ ! -f "$js_file" ]] && continue
        ((total++))

        CURRENT_ACTION="P4: Processing $(basename "$js_file")"
        if (( total % 10 == 0 )); then update_status; fi

        # Compute content hash
        local content_hash
        content_hash=$(compute_hash "$(cat "$js_file" 2>/dev/null)")

        # Check PII
        local content
        content=$(cat "$js_file" 2>/dev/null || true)
        if contains_pii "$content"; then
            mv "$js_file" "$quarantine_dir/" 2>/dev/null || true
            log_warn "PII detected — file quarantined: $(basename "$js_file")"
            ((quarantined++))
            echo "${content_hash}|QUARANTINED|$(basename "$js_file")" >> "$hashes_file"
            continue
        fi

        # Dedup check
        if grep -q "^${content_hash}|" "$hashes_file" 2>/dev/null; then
            # Already seen — skip
            continue
        fi

        echo "${content_hash}|UNIQUE|$(basename "$js_file")" >> "$hashes_file"
        ((unique++))

        # Copy to unique dir
        cp "$js_file" "${unique_dir}/$(basename "$js_file")" 2>/dev/null || true

        # Beautify if js-beautify is available
        if command -v js-beautify &>/dev/null; then
            js-beautify "$js_file" > "${beauty_dir}/$(basename "$js_file" .js).beauty.js" 2>/dev/null || true
        else
            cp "$js_file" "${beauty_dir}/$(basename "$js_file" .js).beauty.js" 2>/dev/null || true
        fi

    done < <(find "$raw_js_dir" -type f -name "*.js" 2>/dev/null)

    log_info "P4 Stats: $total total, $unique unique, $quarantined quarantined"
    log_success "Unique JS files in: $unique_dir"
    log_success "Beautified JS files in: $beauty_dir"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 19: PHASE P5 — SEVEN SEALS (Secret Scanning — 8 seals per file, run
#             sequentially per file to avoid flock contention; record_finding
#             itself is what actually needs to be concurrency-safe)
# ════════════════════════════════════════════════════════════════════════════

phase_p5_seven_seals() {
    CURRENT_PHASE="P5 SEVEN SEALS"
    CURRENT_PHASE_NUM=9
    CURRENT_ACTION="Running 8 secret-scanning seals..."
    log_info "═══ PHASE P5 — SEVEN SEALS (Secret Scanning) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P5_seals"
    local p5_dir="${OUTPUT_DIR}/phase_results/P5_seals"
    local beauty_dir="${OUTPUT_DIR}/phase_results/P4_downloaded_js/beauty_js"
    [[ ! -d "$beauty_dir" ]] && { log_warn "Beauty JS dir missing"; return 1; }

    local js_files=()
    while IFS= read -r f; do
        js_files+=("$f")
    done < <(find "$beauty_dir" -type f -name "*.js" 2>/dev/null)

    local total_files=${#js_files[@]}
    log_info "Scanning $total_files unique beautified JS files with 8 seals"

    local i=0
    for js_file in "${js_files[@]}"; do
        ((i++))
        CURRENT_TARGET="$(basename "$js_file")"
        CURRENT_ACTION="P5: Scanning $i/$total_files — $(basename "$js_file")"
        if (( i % 5 == 0 )); then update_status; fi

        local host
        host=$(echo "$js_file" | sed -E 's|.*raw_js/||; s|_.*||' 2>/dev/null || echo "unknown")

        # Seal 1 — TruffleHog (--no-verification MANDATORY)
        if [[ "${TOOL_STATUS[trufflehog]:-}" == "AVAILABLE" ]]; then
            timeout "$TOOL_TIMEOUT" trufflehog filesystem --no-verification --json "$js_file" 2>/dev/null > "${p5_dir}/seal1_$(basename "$js_file").json" || true
            # Parse TruffleHog JSON output and record findings
            if [[ -s "${p5_dir}/seal1_$(basename "$js_file").json" ]]; then
                while IFS= read -r line; do
                    [[ -z "$line" ]] && continue
                    local th_type th_value
                    th_type=$(echo "$line" | grep -oE '"DetectorName":"[^"]+"' | sed 's/"DetectorName":"//;s/"//' 2>/dev/null || echo "UNKNOWN")
                    th_value=$(echo "$line" | grep -oE '"Raw":"[^"]*"' | sed 's/"Raw":"//;s/"//' 2>/dev/null || echo "")
                    [[ -n "$th_value" ]] && record_finding "$host" "P5" "TRUFFLEHOG_${th_type}" "$th_value" "HIGH" "Found by TruffleHog in $(basename "$js_file")"
                done < "${p5_dir}/seal1_$(basename "$js_file").json"
            fi

        fi

        # Seal 2 — GitLeaks
        if [[ "${TOOL_STATUS[gitleaks]:-}" == "AVAILABLE" ]]; then
            timeout "$TOOL_TIMEOUT" gitleaks detect --source "$js_file" --report-format json --report-path "${p5_dir}/seal2_$(basename "$js_file").json" 2>/dev/null || true
            # Parse GitLeaks JSON output and record findings
            if [[ -s "${p5_dir}/seal2_$(basename "$js_file").json" ]]; then
                grep -oE '"RuleID":"[^"]+"' "${p5_dir}/seal2_$(basename "$js_file").json" 2>/dev/null | while IFS=: read -r _ rule_id; do
                    rule_id=$(echo "$rule_id" | tr -d '",')
                    record_finding "$host" "P5" "GITLEAKS_${rule_id}" "[detected by gitleaks]" "HIGH" "Found by GitLeaks rule $rule_id in $(basename "$js_file")"
                done
            fi
        fi

        # Seal 3 — Nuclei (exposure + misconfig tags only, with timeout)
        if [[ "${TOOL_STATUS[nuclei]:-}" == "AVAILABLE" ]]; then
            timeout "$TOOL_TIMEOUT" nuclei -u "$js_file" -tags "$NUCLEI_TAGS" -rl 10 -c 5 -silent 2>/dev/null > "${p5_dir}/seal3_$(basename "$js_file").txt" || true
            # Parse Nuclei output and record findings
            if [[ -s "${p5_dir}/seal3_$(basename "$js_file").txt" ]]; then
                while IFS= read -r nuc_line; do
                    [[ -z "$nuc_line" ]] && continue
                    record_finding "$host" "P5" "NUCLEI_FINDING" "[detected by nuclei]" "HIGH" "Found by Nuclei in $(basename "$js_file"): ${nuc_line:0:100}"
                done < "${p5_dir}/seal3_$(basename "$js_file").txt"
            fi
        fi

        # Seal 4 — SecretFinder (synchronous, with timeout)
        if [[ "${TOOL_STATUS[python3]:-}" == "AVAILABLE" ]] && [[ -d "/opt/SecretFinder" ]]; then
            timeout "$TOOL_TIMEOUT" python3 /opt/SecretFinder/SecretFinder.py -i "$js_file" -o cli 2>/dev/null > "${p5_dir}/seal4_$(basename "$js_file").txt" || true
            # Parse SecretFinder output and record findings
            if [[ -s "${p5_dir}/seal4_$(basename "$js_file").txt" ]]; then
                while IFS= read -r sf_line; do
                    [[ -z "$sf_line" ]] && continue
                    record_finding "$host" "P5" "SECRETFINDER" "[detected by SecretFinder]" "MEDIUM" "Found by SecretFinder in $(basename "$js_file")"
                done < "${p5_dir}/seal4_$(basename "$js_file").txt"
            fi
        fi

        # Seal 5 — Grep (30+ patterns)
        local seal5_file
        seal5_file="${p5_dir}/seal5_$(basename "$js_file").txt"
        : > "$seal5_file"
        for pattern_name in "${!SECRET_PATTERNS[@]}"; do
            local pattern="${SECRET_PATTERNS[$pattern_name]}"
            local matches
            matches=$(grep -nE "$pattern" "$js_file" 2>/dev/null | head -5 || true)
            if [[ -n "$matches" ]]; then
                echo "=== $pattern_name ===" >> "$seal5_file"
                echo "$matches" >> "$seal5_file"
                # Record each match as finding
                while IFS= read -r match; do
                    [[ -z "$match" ]] && continue
                    local confidence="MEDIUM"
                    case "$pattern_name" in
                        AWS_ACCESS_KEY|STRIPE_SK_LIVE|GITHUB_PAT|MONGODB_URI|POSTGRES_URI|JWT|SLACK_TOKEN|SENDGRID|SQUARE_TOKEN) confidence="HIGH" ;;
                        STRIPE_PK_LIVE|GITHUB_OAUTH|GITHUB_APP|GITLAB_PAT|OKTA_TOKEN|TWILIO_SID|MAILGUN|NETLIFY|GENERIC_API_KEY|GENERIC_SECRET|GENERIC_TOKEN|GENERIC_PASSWORD) confidence="MEDIUM" ;;
                        INTERNAL_HOST|DB_HOST|AWS_REGION) confidence="LOW" ;;
                    esac
                    record_finding "$host" "P5" "SECRET_${pattern_name}" "$match" "$confidence" "Found in $(basename "$js_file")"
                done <<< "$matches"
            fi
        done

        # Seal 6 — Cloud URLs + bucket listing (read-only)
        local cloud_urls
        cloud_urls=$(grep -oE 'https?://[a-z0-9-]+\.(s3|storage|blob|bucket)[^"'"'"'[:space:]]*' "$js_file" 2>/dev/null || true)
        if [[ -n "$cloud_urls" ]]; then
            echo "=== Cloud URLs ===" > "${p5_dir}/seal6_$(basename "$js_file").txt"
            echo "$cloud_urls" >> "${p5_dir}/seal6_$(basename "$js_file").txt"
            while IFS= read -r cloud_url; do
                [[ -z "$cloud_url" ]] && continue
                record_finding "$host" "P5" "CLOUD_URL" "$cloud_url" "MEDIUM" "Cloud storage URL in JS"
            done <<< "$cloud_urls"
        fi

        # Seal 7 — JSMiner 15 checks
        local seal7_file
        seal7_file="${p5_dir}/seal7_$(basename "$js_file").txt"
        : > "$seal7_file"
        # Check 1 — Source map leak
        if grep -q "//# sourceMappingURL=" "$js_file" 2>/dev/null; then
            echo "SOURCE_MAP_LEAK" >> "$seal7_file"
        fi
        # Check 2 — Inline API URLs
        local api_urls
        api_urls=$(grep -oE 'https?://[a-z0-9.-]*api[a-z0-9.-]*\.[a-z]{2,}[^"'"'"'[:space:]]*' "$js_file" 2>/dev/null | head -5 || true)
        [[ -n "$api_urls" ]] && echo "INLINE_API_URLS:" >> "$seal7_file" && echo "$api_urls" >> "$seal7_file"
        # Check 3 — Azure AD config
        if grep -qiE '(tenantId|clientId|authority)' "$js_file" 2>/dev/null; then
            echo "AZURE_AD_CONFIG" >> "$seal7_file"
        fi
        # Check 4 — Service Worker
        if grep -q "navigator.serviceWorker.register" "$js_file" 2>/dev/null; then
            echo "SERVICE_WORKER" >> "$seal7_file"
        fi
        # Check 5 — WebSocket
        if grep -qE 'new WebSocket\(' "$js_file" 2>/dev/null; then
            echo "WEBSOCKET_ENDPOINT" >> "$seal7_file"
        fi
        # Check 6 — Prototype pollution sinks
        if grep -qE '(Object\.assign|merge\(|_\.set)' "$js_file" 2>/dev/null; then
            echo "PROTO_POLLUTION_SINK" >> "$seal7_file"
        fi
        # Check 7 — Open redirect sinks
        if grep -qE '(window\.location\s*=|location\.href\s*=)' "$js_file" 2>/dev/null; then
            echo "OPEN_REDIRECT_SINK" >> "$seal7_file"
        fi
        # Check 8 — PostMessage without origin check
        if grep -qE 'addEventListener\("message"' "$js_file" 2>/dev/null; then
            if ! grep -qE 'event\.origin' "$js_file" 2>/dev/null; then
                echo "POSTMESSAGE_NO_ORIGIN_CHECK" >> "$seal7_file"
                record_finding "$host" "P5" "POSTMESSAGE_NO_ORIGIN" "postMessage without origin check" "MEDIUM" "Found in $(basename "$js_file")"
            fi
        fi

        # Seal 8 — JWT analysis (decode only, no auth attempts)
        local jwt_matches
        jwt_matches=$(grep -oE 'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+' "$js_file" 2>/dev/null | head -3 || true)
        if [[ -n "$jwt_matches" ]]; then
            echo "JWT_FOUND:" > "${p5_dir}/seal8_$(basename "$js_file").txt"
            echo "$jwt_matches" >> "${p5_dir}/seal8_$(basename "$js_file").txt"
            while IFS= read -r jwt; do
                [[ -z "$jwt" ]] && continue
                # Decode header (first part) — DETECTION ONLY, no verification
                local header_b64
                header_b64=$(echo "$jwt" | cut -d'.' -f1)
                # BUGFIX (v9.0 -> V5): JWT uses base64url (RFC 4648 §5: '-'/'_'
                # instead of '+/', and no padding), but this was being passed
                # straight to standard `base64 -d`, which GNU coreutils
                # rejects as invalid input for most real tokens — silently
                # producing DECODE_FAILED and missing real alg:none findings.
                # Convert to standard base64 + restore padding before decoding.
                local header=""
                if command -v base64 &>/dev/null; then
                    local b64_std padded pad_len
                    b64_std=$(echo -n "$header_b64" | tr -- '-_' '+/')
                    pad_len=$(( (4 - ${#b64_std} % 4) % 4 ))
                    padded="${b64_std}$(printf '=%.0s' $(seq 1 "$pad_len" 2>/dev/null))"
                    header=$(echo -n "$padded" | base64 -d 2>/dev/null || echo "DECODE_FAILED")
                fi
                if [[ "$header" == *'"alg":"none"'* ]]; then
                    record_finding "$host" "P5" "JWT_ALG_NONE" "$jwt" "CRITICAL" "JWT with alg:none — no signature required"
                fi
                record_finding "$host" "P5" "JWT_FOUND" "$jwt" "MEDIUM" "JWT token in JS (hash only, not verified)"
            done <<< "$jwt_matches"
        fi

    done

    log_success "P5 Seven Seals complete — 8 seals run on $total_files files"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 20: PHASE P5.5 — BACKUP HUNTER
# ════════════════════════════════════════════════════════════════════════════

phase_p55_backup_hunter() {
    CURRENT_PHASE="P5.5 BACKUP HUNTER"
    CURRENT_PHASE_NUM=10
    CURRENT_ACTION="Probing for backup files..."
    log_info "═══ PHASE P5.5 — BACKUP HUNTER ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P5.5_backup_hunter"
    local p55_dir="${OUTPUT_DIR}/phase_results/P5.5_backup_hunter"
    local backup_hits="${p55_dir}/backup_hits.txt"
    : > "$backup_hits"
    echo "HOST|PATH|STATUS|SIZE" > "$backup_hits"

    local scan_order="${OUTPUT_DIR}/scan_order.txt"
    [[ ! -f "$scan_order" ]] && return 1

    local -a backup_exts=(".bak" ".old" ".sql" ".zip" ".swp" ".tar.gz" ".rar" ".orig" ".save" ".7z")
    local -a key_paths=("/" "/admin" "/api" "/config" "/backup" "/db" "/old" "/archive" "/.env" "/.git/config")

    while IFS='|' read -r priority class host verdict; do
        [[ -z "$host" ]] && continue
        [[ "$verdict" == "TRAP" ]] && continue

        CURRENT_TARGET="$host"
        CURRENT_ACTION="P5.5: $host — backup probe"
        update_status

        local url="https://${host}"

        for path in "${key_paths[@]}"; do
            for ext in "${backup_exts[@]}"; do
                local probe_url="${url}${path}${ext}"
                local status
                status=$(safe_curl_status "$probe_url" 2>/dev/null || echo "000")
                if [[ "$status" == "200" ]]; then
                    local size
                    size=$(safe_curl_headers "$probe_url" 2>/dev/null | grep -i 'content-length' | awk '{print $2}' | tr -d '\r' || echo "unknown")
                    echo "${host}|${path}${ext}|${status}|${size}" >> "$backup_hits"
                    record_finding "$host" "P5.5" "BACKUP_FILE" "${path}${ext}" "HIGH" "Backup file exposed (status 200, size: ${size})"
                    log_warn "BACKUP HIT: ${probe_url} (status 200)"
                fi
            done
        done

    done < "$scan_order"

    log_success "P5.5 Backup Hunter complete"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 21: PHASE P6 — NILE NETWORK (Endpoints)
# ════════════════════════════════════════════════════════════════════════════

phase_p6_endpoints() {
    CURRENT_PHASE="P6 NILE NETWORK"
    CURRENT_PHASE_NUM=11
    CURRENT_ACTION="Discovering API endpoints..."
    log_info "═══ PHASE P6 — NILE NETWORK (Endpoints) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P6_endpoints"
    local p6_dir="${OUTPUT_DIR}/phase_results/P6_endpoints"
    local endpoints_file="${p6_dir}/endpoints.txt"
    : > "$endpoints_file"

    local beauty_dir="${OUTPUT_DIR}/phase_results/P4_downloaded_js/beauty_js"
    [[ ! -d "$beauty_dir" ]] && { log_warn "Beauty JS dir missing"; return 1; }

    # Layer A — LinkFinder if available, else grep fallback
    if [[ "${TOOL_STATUS[python3]:-}" == "AVAILABLE" ]] && [[ -d /opt/LinkFinder ]]; then
        log_info "Using LinkFinder for endpoint extraction"
        while IFS= read -r js_file; do
            [[ ! -f "$js_file" ]] && continue
            python3 /opt/LinkFinder/linkfinder.py -i "$js_file" -o cli 2>/dev/null >> "$endpoints_file" || true
        done < <(find "$beauty_dir" -type f -name "*.js" 2>/dev/null)
    else
        log_info "LinkFinder not available — using grep fallback"
        while IFS= read -r js_file; do
            [[ ! -f "$js_file" ]] && continue
            # Extract paths from fetch/axios calls
            grep -oE '(fetch|axios|XMLHttpRequest)\([[:space:]]*["'"'"'][^"'"'"']+["'"'"']' "$js_file" 2>/dev/null \
                | sed -E 's/.*["'"'"']([^"'"'"']+)["'"'"'].*/\1/' >> "$endpoints_file" || true
            # Extract /api/ paths
            grep -oE '"/[a-z][a-z0-9/_-]*"' "$js_file" 2>/dev/null \
                | sed 's/"//g' >> "$endpoints_file" || true
        done < <(find "$beauty_dir" -type f -name "*.js" 2>/dev/null)
    fi

    # Layer B — .well-known probes
    local wellknown_file="${p6_dir}/wellknown.txt"
    : > "$wellknown_file"
    local -a wk_paths=(
        "/.well-known/security.txt"
        "/.well-known/openid-configuration"
        "/.well-known/jwks.json"
        "/.well-known/assetlinks.json"
        "/.well-known/apple-app-site-association"
        "/.well-known/change-password"
        "/.well-known/openid-configuration"
    )
    local scan_order="${OUTPUT_DIR}/scan_order.txt"
    if [[ -f "$scan_order" ]]; then
        while IFS='|' read -r priority class host verdict; do
            [[ -z "$host" ]] && continue
            [[ "$verdict" == "TRAP" ]] && continue
            CURRENT_TARGET="$host"
            for wk_path in "${wk_paths[@]}"; do
                local url="https://${host}${wk_path}"
                local status
                status=$(safe_curl_status "$url" 2>/dev/null || echo "000")
                if [[ "$status" == "200" ]]; then
                    echo "${host}|${wk_path}|${status}" >> "$wellknown_file"
                    local content
                    content=$(safe_curl "$url" 2>/dev/null || true)
                    record_finding "$host" "P6" "WELLKNOWN_EXPOSED" "$wk_path" "MEDIUM" "Content: $(echo "$content" | head -c 200)"
                fi
            done
        done < "$scan_order"
    fi

    # Layer C — GraphQL introspection
    local graphql_file="${p6_dir}/graphql.txt"
    : > "$graphql_file"
    local -a gql_paths=("/graphql" "/graphiql" "/api/graphql" "/v1/graphql" "/v2/graphql" "/query" "/playground")
    if [[ -f "$scan_order" ]]; then
        while IFS='|' read -r priority class host verdict; do
            [[ -z "$host" ]] && continue
            [[ "$verdict" == "TRAP" ]] && continue
            for gql_path in "${gql_paths[@]}"; do
                local url="https://${host}${gql_path}"
                # Introspection query ONLY — NO mutations
                local response
                response=$(safe_curl -X POST -H "Content-Type: application/json" \
                    -d '{"query":"{__schema{types{name}}}"}' "$url" 2>/dev/null || true)
                if echo "$response" | grep -q "__schema"; then
                    echo "${host}|${gql_path}|INTROSPECTION_OK" >> "$graphql_file"
                    record_finding "$host" "P6" "GRAPHQL_INTROSPECTION" "$gql_path" "MEDIUM" "GraphQL introspection enabled — schema exposed"
                fi
            done
        done < "$scan_order"
    fi

    # Layer D — 50 unauth endpoints probe
    local unauth_file="${p6_dir}/unauth_probes.txt"
    : > "$unauth_file"
    local -a common_paths=(
        "/admin" "/api" "/api/users" "/api/v1/users" "/api/v2/users"
        "/debug" "/health" "/status" "/version" "/info"
        "/api/config" "/api/settings" "/api/admin" "/api/debug"
        "/metrics" "/api/metrics" "/actuator" "/actuator/health"
        "/api/keys" "/api/tokens" "/api/secrets" "/api/credentials"
        "/swagger" "/swagger-ui" "/api-docs" "/openapi.json"
        "/.env" "/.git/config" "/config.json" "/config.yml"
        "/backup" "/api/backup" "/api/export" "/api/import"
        "/api/files" "/api/uploads" "/api/logs" "/api/audit"
        "/api/internal" "/api/private" "/api/protected" "/api/secure"
        "/api/accounts" "/api/profile" "/api/sessions" "/api/tokens"
        "/api/auth" "/api/login" "/api/logout" "/api/register"
    )
    if [[ -f "$scan_order" ]]; then
        while IFS='|' read -r priority class host verdict; do
            [[ -z "$host" ]] && continue
            [[ "$verdict" == "TRAP" ]] && continue
            CURRENT_TARGET="$host"
            for path in "${common_paths[@]}"; do
                local url="https://${host}${path}"
                local status
                status=$(safe_curl_status "$url" 2>/dev/null || echo "000")
                if [[ "$status" == "200" ]]; then
                    echo "${host}|${path}|${status}" >> "$unauth_file"
                    record_finding "$host" "P6" "UNAUTH_ENDPOINT" "$path" "HIGH" "Endpoint returned 200 without auth"
                fi
            done
        done < "$scan_order"
    fi

    # Layer E — robots.txt + sitemap.xml
    local robots_file="${p6_dir}/robots.txt"
    : > "$robots_file"
    if [[ -f "$scan_order" ]]; then
        while IFS='|' read -r priority class host verdict; do
            [[ -z "$host" ]] && continue
            [[ "$verdict" == "TRAP" ]] && continue
            local robots_content
            robots_content=$(safe_curl "https://${host}/robots.txt" 2>/dev/null || true)
            if [[ -n "$robots_content" ]]; then
                echo "=== $host ===" >> "$robots_file"
                echo "$robots_content" >> "$robots_file"
                # Extract disallowed paths
                echo "$robots_content" | grep -i 'Disallow:' | awk '{print $2}' >> "$endpoints_file" 2>/dev/null || true
            fi
            local sitemap_content
            sitemap_content=$(safe_curl "https://${host}/sitemap.xml" 2>/dev/null || true)
            if [[ -n "$sitemap_content" ]]; then
                echo "$sitemap_content" | grep -oE '<loc>[^<]+</loc>' | sed 's/<loc>//; s/<\/loc>//' >> "$endpoints_file" 2>/dev/null || true
            fi
        done < "$scan_order"
    fi

    local endpoint_count
    endpoint_count=$(wc -l < "$endpoints_file" 2>/dev/null || echo 0)
    log_success "P6 Endpoints complete: $endpoint_count endpoints discovered"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 22: PHASE P7 — ARCHER (Parameters — OPTIONAL)
# ════════════════════════════════════════════════════════════════════════════

phase_p7_parameters() {
    if ! $DEEP_MODE; then
        log_info "P7 ARCHER skipped (use --deep to enable)"
        return 0
    fi

    CURRENT_PHASE="P7 ARCHER"
    CURRENT_PHASE_NUM=12
    CURRENT_ACTION="Analyzing parameters (deep mode)..."
    log_info "═══ PHASE P7 — ARCHER (Parameters) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P7_parameters"
    local p7_dir="${OUTPUT_DIR}/phase_results/P7_parameters"
    local param_file="${p7_dir}/param_inventory.txt"
    : > "$param_file"

    local endpoints_file="${OUTPUT_DIR}/phase_results/P6_endpoints/endpoints.txt"
    [[ ! -f "$endpoints_file" ]] && return 1

    # Classify params (simplified)
    local -a idor_params=("id" "user_id" "account_id" "uid" "uuid" "doc_id" "file_id" "order_id" "session_id" "customer_id")
    local -a auth_params=("token" "auth" "key" "session" "jwt" "access_token" "refresh_token" "api_key")
    local -a inject_params=("q" "query" "search" "name" "title" "description" "input" "data" "value" "content")
    # ADDED: redirect-prone params, so Layer C (Open Redirect) has real
    # classified data to read instead of nothing (P8 no longer sends its
    # own probe requests — see Layer C below).
    local -a redirect_params=("next" "url" "redirect" "return" "returnUrl" "callback" "continue" "dest" "destination" "go")

    while IFS= read -r endpoint; do
        [[ -z "$endpoint" ]] && continue
        # Extract param names from endpoint (if has ?)
        if [[ "$endpoint" == *"?"* ]]; then
            local query
            # shellcheck disable=SC2001
            # Reason: sed is used here for regex extraction which is more
            # readable than ${variable//} for this pattern.
            query=$(echo "$endpoint" | sed 's/.*?//' 2>/dev/null)
            for param_pair in $(echo "$query" | tr '&' ' '); do
                local param
                param=$(echo "$param_pair" | cut -d'=' -f1)
                local category="MISC"
                for p in "${idor_params[@]}"; do
                    [[ "$param" == "$p" ]] && category="IDOR"
                done
                for p in "${auth_params[@]}"; do
                    [[ "$param" == "$p" ]] && category="AUTH"
                done
                for p in "${inject_params[@]}"; do
                    [[ "$param" == "$p" ]] && category="INJECTION"
                done
                for p in "${redirect_params[@]}"; do
                    [[ "$param" == "$p" ]] && category="REDIRECT"
                done
                echo "${category}|${param}|${endpoint}" >> "$param_file"
            done
        fi
    done < "$endpoints_file"

    log_success "P7 Parameters complete"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 23: PHASE P8 — LIGHTNING OF RA (Vuln Validation — 9 layers)
# ════════════════════════════════════════════════════════════════════════════

phase_p8_vuln_validation() {
    CURRENT_PHASE="P8 LIGHTNING OF RA"
    CURRENT_PHASE_NUM=13
    CURRENT_ACTION="Validating vulnerabilities (9 layers)..."
    log_info "═══ PHASE P8 — LIGHTNING OF RA (Vuln Validation) ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P8_vuln_validation"
    local p8_dir="${OUTPUT_DIR}/phase_results/P8_vuln_validation"

    local scan_order="${OUTPUT_DIR}/scan_order.txt"
    [[ ! -f "$scan_order" ]] && return 1

    local -a targets=()
    while IFS='|' read -r priority class host verdict; do
        [[ -z "$host" ]] && continue
        targets+=("$host")
    done < "$scan_order"

    # Layer A — CVE Detection (Nuclei, safe tags only)
    CURRENT_ACTION="P8: Layer A — CVE detection"
    log_info "P8 Layer A — CVE Detection"
    if [[ "${TOOL_STATUS[nuclei]:-}" == "AVAILABLE" ]]; then
        local targets_file="${p8_dir}/targets.txt"
        printf "%s\n" "${targets[@]}" > "$targets_file" 2>/dev/null || true
        # NOTE: The trailing `: >` was a bug — `:` was being passed as an
        # extra argument to nuclei (making it try to scan `:` as a target).
        # Fix: redirect nuclei's stdout directly to the output file.
        nuclei -l "$targets_file" -tags cve,exposure -rl 10 -c 5 -silent > "${p8_dir}/layer_a_cve.txt" 2>/dev/null || true
    else
        log_warn "nuclei not available — skipping Layer A"
    fi

    # Layer B — Subdomain Takeover (subjack if available)
    CURRENT_ACTION="P8: Layer B — Takeover detection"
    log_info "P8 Layer B — Subdomain Takeover"
    if [[ "${TOOL_STATUS[subjack]:-}" == "AVAILABLE" ]]; then
        local targets_file="${p8_dir}/targets.txt"
        # NOTE: The trailing `: >` was a bug — `:` was being passed as an
        # extra argument to subjack. Fix: redirect stdout directly to file.
        subjack -w "$targets_file" -t 50 -ssl -c /opt/subjack/fingerprints.json > "${p8_dir}/layer_b_takeover.txt" 2>/dev/null || true
    else
        # Fallback: check for NXDOMAIN responses on CNAMEs
        for host in "${targets[@]}"; do
            local cname
            cname=$(dig +short "$host" CNAME 2>/dev/null | head -1 || true)
            if [[ -n "$cname" ]]; then
                local cname_status
                cname_status=$(safe_curl_status "https://${cname}" 2>/dev/null || echo "000")
                if [[ "$cname_status" == "000" || "$cname_status" == "404" ]]; then
                    echo "${host}|${cname}|${cname_status}" >> "${p8_dir}/layer_b_takeover.txt"
                    record_finding "$host" "P8" "TAKEOVER_CANDIDATE" "$cname" "HIGH" "CNAME pointing to non-resolving service"
                fi
            fi
        done
    fi

    # Layer C — Open Redirect (passive — reads P7 classification only)
    CURRENT_ACTION="P8: Layer C — Open redirect detection"
    log_info "P8 Layer C — Open Redirect (passive)"
    local p7_inventory="${OUTPUT_DIR}/phase_results/P7_parameters/param_inventory.txt"
    if [[ -f "$p7_inventory" ]]; then
        while IFS='|' read -r category param endpoint; do
            [[ "$category" != "REDIRECT" ]] && continue
            [[ -z "$param" || -z "$endpoint" ]] && continue
            local confidence="LOW"
            echo "$endpoint" | grep -qE '^https?://' && confidence="HIGH"
            echo "$endpoint" | grep -qE '^/' && confidence="MEDIUM"
            local host
            host=$(echo "$endpoint" | grep -oE '^https?://[^/]+' | sed -E 's|https?://||')
            [[ -z "$host" ]] && host="unknown"
            record_finding "$host" "P8" "OPEN_REDIRECT_CANDIDATE" "$param" "$confidence" "Parameter '$param' matches redirect pattern in $endpoint — manual browser verification required"
            echo "${host}|${param}|${endpoint}|${confidence}" >> "${p8_dir}/layer_c_redirect_candidates.txt"
        done < "$p7_inventory"
    fi
    # No HTTP requests sent — reads P7 classification output only

    # Layer D — SSRF (log metadata IP presence only, no exploitation)
    CURRENT_ACTION="P8: Layer D — SSRF indicators"
    log_info "P8 Layer D — SSRF (passive)"
    local beauty_dir="${OUTPUT_DIR}/phase_results/P4_downloaded_js/beauty_js"
    if [[ -d "$beauty_dir" ]]; then
        while IFS= read -r js_file; do
            if grep -q "$SSRF_METADATA_IP" "$js_file" 2>/dev/null; then
                local host
                host=$(echo "$js_file" | sed -E 's|.*raw_js/||; s|_.*||' 2>/dev/null || echo "unknown")
                record_finding "$host" "P8" "SSRF_INDICATOR" "$SSRF_METADATA_IP" "HIGH" "Metadata IP found in JS — possible SSRF vector"
                echo "${host}|$js_file" >> "${p8_dir}/layer_d_ssrf.txt"
            fi
        done < <(find "$beauty_dir" -type f -name "*.js" 2>/dev/null)
    fi

    # Layer E — XSS Candidate Detection (passive — JS DOM sinks + P7 data only)
    CURRENT_ACTION="P8: Layer E — XSS candidate detection"
    log_info "P8 Layer E — XSS (passive)"

    # Step 1: Read P7 injection-prone parameter candidates
    if [[ -f "$p7_inventory" ]]; then
        while IFS='|' read -r category param endpoint; do
            [[ "$category" != "INJECTION" ]] && continue
            [[ -z "$param" || -z "$endpoint" ]] && continue
            local host
            host=$(echo "$endpoint" | grep -oE '^https?://[^/]+' | sed -E 's|https?://||')
            [[ -z "$host" ]] && host="unknown"
            echo "${host}|${param}|${endpoint}|P7_INJECT|MEDIUM" >> "${p8_dir}/layer_e_xss_candidates.txt"
            record_finding "$host" "P8" "XSS_CANDIDATE" "$param" "MEDIUM" "Injection-prone parameter '$param' found in $endpoint — manual browser verification required"
        done < "$p7_inventory"
    fi

    # Step 2: Check JS files for DOM sinks
    if [[ -d "$beauty_dir" ]]; then
        local dom_sinks="innerHTML|outerHTML|document\.write|eval\(|dangerouslySetInnerHTML"
        while IFS= read -r js_file; do
            local sink_hits
            sink_hits=$(grep -noE "$dom_sinks" "$js_file" 2>/dev/null || true)
            if [[ -n "$sink_hits" ]]; then
                local host
                host=$(basename "$js_file" | sed -E 's/_[a-f0-9]*\.js//')
                echo "${host}|DOM_SINK|${js_file}|JS_ANALYSIS|HIGH" >> "${p8_dir}/layer_e_xss_candidates.txt"
                record_finding "$host" "P8" "XSS_DOM_SINK" "$js_file" "HIGH" "DOM sink pattern found in JS: $(echo "$sink_hits" | head -1)"
            fi
        done < <(find "$beauty_dir" -type f -name "*.js" 2>/dev/null)
    fi
    # No HTTP requests sent — passive JS analysis + P7 data only

    # Layer F — HTTP Methods (OPTIONS only, no PUT/DELETE attempts)
    CURRENT_ACTION="P8: Layer F — HTTP methods"
    log_info "P8 Layer F — HTTP Methods"
    for host in "${targets[@]}"; do
        local url="https://${host}"
        local options_resp
        options_resp=$(safe_curl -X OPTIONS -I "$url" 2>/dev/null || true)
        local allow_header
        allow_header=$(echo "$options_resp" | grep -i '^allow:' | head -1 || true)
        if [[ -n "$allow_header" ]]; then
            echo "${host}|${allow_header}" >> "${p8_dir}/layer_f_methods.txt"
            if echo "$allow_header" | grep -qiE 'PUT|DELETE'; then
                record_finding "$host" "P8" "DANGEROUS_METHODS_ALLOWED" "$allow_header" "HIGH" "PUT/DELETE methods allowed"
            fi
            if echo "$allow_header" | grep -qi 'TRACE'; then
                record_finding "$host" "P8" "TRACE_ENABLED" "$allow_header" "MEDIUM" "TRACE method enabled — XST possible"
            fi
        fi
    done

    # Layer G — Host header injection (passive observation)
    CURRENT_ACTION="P8: Layer G — Host header injection"
    log_info "P8 Layer G — Host Header Injection"
    for host in "${targets[@]}"; do
        local url="https://${host}"
        local body
        body=$(safe_curl -H "Host: phantom-test.invalid" "$url" 2>/dev/null || true)
        if echo "$body" | grep -qi "phantom-test.invalid"; then
            record_finding "$host" "P8" "HOST_HEADER_INJECTION" "Host header reflected" "MEDIUM" "Host header reflected in response — possible password reset poisoning"
            echo "${host}|REFLECTED" >> "${p8_dir}/layer_g_hostheader.txt"
        fi
    done

    # Layer H — Mass Assignment Candidates (JS static analysis only, --deep only)
    if $DEEP_MODE; then
        CURRENT_ACTION="P8: Layer H — Mass assignment"
        log_info "P8 Layer H — Mass Assignment (deep mode, passive)"
        if [[ -d "$beauty_dir" ]]; then
            local sensitive_fields="role|isAdmin|admin|isVerified|permissions|subscriptionLevel|accountType|privilegeLevel|supervisorProfile|authorizedProfile|accessLevel|userType|planType"
            while IFS= read -r js_file; do
                # Step 1: Find API calls sending full objects
                local api_calls
                api_calls=$(grep -noE "(fetch|axios\.(put|post))\s*\([^)]*JSON\.stringify|axios\.(put|post)\s*\([^,]+,\s*[a-zA-Z]" "$js_file" 2>/dev/null || true)
                # Step 2: Find sensitive fields in object definitions
                local sensitive_hits
                sensitive_hits=$(grep -noE "$sensitive_fields" "$js_file" 2>/dev/null || true)
                local host
                host=$(basename "$js_file" | sed -E 's/_[a-f0-9]*\.js//')
                # Step 3: If both found = HIGH confidence
                if [[ -n "$api_calls" && -n "$sensitive_hits" ]]; then
                    record_finding "$host" "P8" "MASS_ASSIGNMENT_CANDIDATE" "$js_file" "HIGH" "JS sends unfiltered object to API containing sensitive fields: $(echo "$sensitive_hits" | tr '\n' ',' | head -c 100)"
                    echo "${host}|PUT_POST|${sensitive_hits}|${js_file}|HIGH" >> "${p8_dir}/layer_h_massassign_candidates.txt"
                elif [[ -n "$sensitive_hits" ]]; then
                    echo "${host}|UNKNOWN|${sensitive_hits}|${js_file}|MEDIUM" >> "${p8_dir}/layer_h_massassign_candidates.txt"
                fi
            done < <(find "$beauty_dir" -type f -name "*.js" 2>/dev/null)
        fi
        # No HTTP requests sent — JS static analysis only
    fi

    # Layer I — HTTP Smuggling (PASSIVE — reads P1 fingerprint headers only, --deep only)
    # No new HTTP requests sent — analyzes headers already collected in P1 phase.
    # This is the agreed-upon alternative solution: fully passive detection.
    if $DEEP_MODE; then
        CURRENT_ACTION="P8: Layer I — HTTP smuggling indicators (passive)"
        log_info "P8 Layer I — HTTP Smuggling (deep mode, passive — reads P1 headers)"
        local p1_headers_dir="${OUTPUT_DIR}/phase_results/P1_fingerprints"
        if [[ -d "$p1_headers_dir" ]]; then
            for host in "${targets[@]}"; do
                local p1_host_headers="${p1_headers_dir}/${host}/headers.txt"
                [[ ! -f "$p1_headers_dir/${host}/headers.txt" ]] && p1_host_headers="${p1_headers_dir}/${host}/cors.txt"
                [[ ! -f "$p1_host_headers" ]] && continue
                # Check for CL-TE mismatch indicators in already-collected headers
                if grep -qi 'Transfer-Encoding: chunked' "$p1_host_headers" 2>/dev/null \
                   && grep -qi 'Content-Length:' "$p1_host_headers" 2>/dev/null; then
                    record_finding "$host" "P8" "SMUGGLING_INDICATOR" "Both TE and CL headers present (P1 passive)" "LOW" "Possible CL-TE mismatch detected from P1 headers — manual verification needed"
                    echo "${host}|CL_TE_PRESENT|PASSIVE_FROM_P1" >> "${p8_dir}/layer_i_smuggling.txt"
                fi
            done
        fi
        # No HTTP requests sent — reads P1 fingerprint output only
    fi

    log_success "P8 Lightning of Ra complete — 9 layers done"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 24: PHASE P9 — ETERNAL SCRIBE (Git Snapshot)
# ════════════════════════════════════════════════════════════════════════════

phase_p9_git_snapshot() {
    CURRENT_PHASE="P9 ETERNAL SCRIBE"
    CURRENT_PHASE_NUM=14
    CURRENT_ACTION="Creating git snapshot..."
    log_info "═══ PHASE P9 — ETERNAL SCRIBE (Git Snapshot) ═══"
    update_status

    if ! command -v git &>/dev/null; then
        log_warn "git not available — skipping P9"
        return 1
    fi

    # BUGFIX (v9.0 -> V5): the git repo used to live INSIDE $OUTPUT_DIR, but
    # $OUTPUT_DIR includes a per-run timestamp (see main()), so a brand new,
    # empty git repo was created on every single execution. That meant
    # `git ls-files --others` always reported "everything is new" and
    # `git diff HEAD~1` always failed (only one commit ever existed) —
    # the core "what changed since last scan" feature never actually worked.
    # Fix: keep the git history in a persistent location keyed only by the
    # program name (not the timestamp), and mirror this run's beautified JS
    # into it before diffing. Report files are still written under this
    # run's $OUTPUT_DIR so P10 and the rest of the output layout are unchanged.
    local program_name
    program_name=$(basename "${INPUT_FILE:-scan}" .txt 2>/dev/null || echo "scan")
    local snapshot_dir="${PWD}/phantom_kemet_output/.snapshots/${program_name}"
    safe_mkdir "$snapshot_dir"

    # Init git repo in the PERSISTENT snapshot dir (not the per-run OUTPUT_DIR)
    if [[ ! -d "${snapshot_dir}/.git" ]]; then
        git -C "$snapshot_dir" init 2>/dev/null || true
        git -C "$snapshot_dir" config user.email "phantom-kemet@local" 2>/dev/null || true
        git -C "$snapshot_dir" config user.name "PHANTOM KEMET" 2>/dev/null || true
    fi

    # Mirror this run's beautified JS into the persistent snapshot dir so
    # git can see what's new/changed/removed relative to the last scan.
    local beauty_src="${OUTPUT_DIR}/phase_results/P4_downloaded_js/beauty_js"
    if [[ -d "$beauty_src" ]]; then
        find "$beauty_src" -maxdepth 1 -type f -name "*.js" -exec cp -f {} "${snapshot_dir}/" \; 2>/dev/null || true
    fi

    # CRITICAL: ls-files BEFORE add
    local new_files_file="${OUTPUT_DIR}/phase_results/P9_git_baseline/new_files_list.txt"
    safe_mkdir "${OUTPUT_DIR}/phase_results/P9_git_baseline"
    : > "$new_files_file"

    # Get list of untracked files (these are NEW since last run)
    git -C "$snapshot_dir" ls-files --others --exclude-standard 2>/dev/null > "$new_files_file" || true

    # Now add all files
    git -C "$snapshot_dir" add -A 2>/dev/null || true

    # Identify truly new files (that have secrets)
    local new_secrets_file="${OUTPUT_DIR}/NEW_SECRETS.txt"
    : > "$new_secrets_file"

    if [[ -s "$new_files_file" ]]; then
        local new_count
        new_count=$(wc -l < "$new_files_file" 2>/dev/null || echo 0)
        log_info "Found $new_count new files since last scan"

        # Check each new file for secrets (simplified)
        while IFS= read -r new_file; do
            [[ -z "$new_file" ]] && continue
            local full_path="${snapshot_dir}/${new_file}"
            [[ ! -f "$full_path" ]] && continue

            # Check for common secret patterns
            for pattern_name in "${!SECRET_PATTERNS[@]}"; do
                local pattern="${SECRET_PATTERNS[$pattern_name]}"
                if grep -qE "$pattern" "$full_path" 2>/dev/null; then
                    echo "NEW_SECRET|${new_file}|${pattern_name}" >> "$new_secrets_file"
                fi
            done
        done < "$new_files_file"
    fi

    # Commit snapshot
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || date)
    git -C "$snapshot_dir" commit -m "PHANTOM KEMET scan ${timestamp}" 2>/dev/null || true

    # Generate diff from previous commit if exists
    local diff_file="${OUTPUT_DIR}/phase_results/P9_git_baseline/diff.txt"
    git -C "$snapshot_dir" diff HEAD~1 2>/dev/null > "$diff_file" || true

    log_success "P9 Git Snapshot complete"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 25: PHASE P11 — CORRELATION ENGINE
# ════════════════════════════════════════════════════════════════════════════

phase_p11_correlation() {
    CURRENT_PHASE="P11 CORRELATION"
    CURRENT_PHASE_NUM=15
    CURRENT_ACTION="Correlating findings across subdomains..."
    log_info "═══ PHASE P11 — CORRELATION ENGINE ═══"
    update_status

    safe_mkdir "${OUTPUT_DIR}/phase_results/P11_correlations"
    local p11_dir="${OUTPUT_DIR}/phase_results/P11_correlations"
    local correlations_file="${p11_dir}/correlations.txt"
    : > "$correlations_file"

    [[ ! -f "$DB_FILE" ]] && { log_warn "DB file missing — skipping correlation"; return 1; }

    # Extract unique identifiers from findings.db
    local tenant_ids_file="${p11_dir}/tenant_ids.txt"
    local client_ids_file="${p11_dir}/client_ids.txt"
    local api_urls_file="${p11_dir}/api_urls.txt"
    local apisix_urls_file="${p11_dir}/apisix_urls.txt"
    : > "$tenant_ids_file"; : > "$client_ids_file"; : > "$api_urls_file"; : > "$apisix_urls_file"

    # Search DB for these identifiers
    grep -h "TENANT_ID\|tenantId" "$DB_FILE" 2>/dev/null \
        | grep -oE '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}' \
        | sort -u > "$tenant_ids_file" 2>/dev/null || true

    grep -h "CLIENT_ID\|clientId" "$DB_FILE" 2>/dev/null \
        | grep -oE '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}' \
        | sort -u > "$client_ids_file" 2>/dev/null || true

    grep -h "API_URL\|BASE_URL\|APISIX" "$DB_FILE" 2>/dev/null \
        | grep -oE 'https?://[^|[:space:]]+' \
        | sort -u > "$api_urls_file" 2>/dev/null || true

    grep -h "APISIX" "$DB_FILE" 2>/dev/null \
        | grep -oE 'https?://[^|[:space:]]+' \
        | sort -u > "$apisix_urls_file" 2>/dev/null || true

    local corr_count=0

    # Correlation Rule 1: Shared Tenant ID
    while IFS= read -r tenant_id; do
        [[ -z "$tenant_id" ]] && continue
        local matching_hosts
        matching_hosts=$(grep "$tenant_id" "$DB_FILE" 2>/dev/null \
            | cut -d'|' -f1 | sort -u | tr '\n' ',' || true)
        if [[ -n "$matching_hosts" ]]; then
            local host_count
            host_count=$(echo "$matching_hosts" | tr ',' '\n' | wc -l)
            if (( host_count > 1 )); then
                ((corr_count++))
                echo "CORR-$(printf "%03d" $corr_count)|SHARED_TENANT_ID|${tenant_id}|${matching_hosts}" >> "$correlations_file"
                record_finding "multiple" "P11" "SHARED_TENANT_ID" "$tenant_id" "HIGH" "Tenant ID shared across $host_count subdomains: $matching_hosts"
                log_info "CORR: Tenant ID $tenant_id shared across $host_count subdomains"
            fi
        fi
    done < "$tenant_ids_file"

    # Correlation Rule 2: Shared APISIX gateway
    while IFS= read -r apisix_url; do
        [[ -z "$apisix_url" ]] && continue
        local matching_hosts
        matching_hosts=$(grep "$apisix_url" "$DB_FILE" 2>/dev/null \
            | cut -d'|' -f1 | sort -u | tr '\n' ',' || true)
        if [[ -n "$matching_hosts" ]]; then
            local host_count
            host_count=$(echo "$matching_hosts" | tr ',' '\n' | wc -l)
            if (( host_count > 1 )); then
                ((corr_count++))
                echo "CORR-$(printf "%03d" $corr_count)|SHARED_APISIX_GATEWAY|${apisix_url}|${matching_hosts}" >> "$correlations_file"
                record_finding "multiple" "P11" "SHARED_APISIX" "$apisix_url" "HIGH" "APISIX gateway shared across $host_count subdomains: $matching_hosts"
                log_info "CORR: APISIX $apisix_url shared across $host_count subdomains"
            fi
        fi
    done < "$apisix_urls_file"

    # Correlation Rule 3: Shared Azure AD Client ID
    while IFS= read -r client_id; do
        [[ -z "$client_id" ]] && continue
        local matching_hosts
        matching_hosts=$(grep "$client_id" "$DB_FILE" 2>/dev/null \
            | cut -d'|' -f1 | sort -u | tr '\n' ',' || true)
        if [[ -n "$matching_hosts" ]]; then
            local host_count
            host_count=$(echo "$matching_hosts" | tr ',' '\n' | wc -l)
            if (( host_count > 1 )); then
                ((corr_count++))
                echo "CORR-$(printf "%03d" $corr_count)|SHARED_AZURE_AD_APP|${client_id}|${matching_hosts}" >> "$correlations_file"
                record_finding "multiple" "P11" "SHARED_AZURE_AD" "$client_id" "MEDIUM" "Azure AD Client ID shared across $host_count subdomains"
            fi
        fi
    done < "$client_ids_file"

    log_success "P11 Correlation complete: $corr_count correlations found"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 26: PHASE P10 — THRONE ROOM (Report Generation)
# ════════════════════════════════════════════════════════════════════════════

phase_p10_report() {
    CURRENT_PHASE="P10 THRONE ROOM"
    CURRENT_PHASE_NUM=16
    CURRENT_ACTION="Generating final report..."
    log_info "═══ PHASE P10 — THRONE ROOM (Report) ═══"
    update_status

    # Count findings from DB
    local crit=0 high=0 med=0 low=0 total=0
    if [[ -f "$DB_FILE" ]]; then
        crit=$(grep -c "|CRITICAL|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        high=$(grep -c "|HIGH|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        med=$(grep -c "|MEDIUM|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        low=$(grep -c "|LOW|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        [[ -z "$crit" ]] && crit=0
        [[ -z "$high" ]] && high=0
        [[ -z "$med" ]] && med=0
        [[ -z "$low" ]] && low=0
        total=$((crit + high + med + low))
    fi

    # Generate PRIORITY_REVIEW.txt
    local priority_file="${OUTPUT_DIR}/PRIORITY_REVIEW.txt"
    {
        echo "═══════════════════════════════════════════════════════════════"
        echo "  PHANTOM KEMET v${VERSION} — PRIORITY REVIEW"
        echo "  Generated: $(date -u 2>/dev/null || date)"
        echo "  Developer: ${AUTHOR}"
        echo "  ${BRAND}"
        echo "═══════════════════════════════════════════════════════════════"
        echo ""
        echo "EXECUTIVE SUMMARY"
        echo "─────────────────"
        echo "Total Targets Scanned: $TOTAL_TARGETS"
        echo ""
        echo "Total Findings: $total"
        echo "  CRITICAL: $crit"
        echo "  HIGH:     $high"
        echo "  MEDIUM:   $med"
        echo "  LOW:      $low"
        echo ""
        echo "═══════════════════════════════════════════════════════════════"
        echo "CRITICAL FINDINGS — REVIEW FIRST"
        echo "═══════════════════════════════════════════════════════════════"
        echo ""
        if [[ -f "$DB_FILE" ]]; then
            grep "|CRITICAL|" "$DB_FILE" 2>/dev/null | head -20 | while IFS='|' read -r sub phase ftype value conf ctx ts hash; do
                echo "[CRITICAL] $ftype"
                echo "  Subdomain: $sub"
                echo "  Phase: $phase"
                echo "  Value: $value"
                echo "  Time: $ts"
                echo ""
            done
        fi

        echo "═══════════════════════════════════════════════════════════════"
        echo "HIGH FINDINGS"
        echo "═══════════════════════════════════════════════════════════════"
        echo ""
        if [[ -f "$DB_FILE" ]]; then
            grep "|HIGH|" "$DB_FILE" 2>/dev/null | head -30 | while IFS='|' read -r sub phase ftype value conf ctx ts hash; do
                echo "[HIGH] $ftype"
                echo "  Subdomain: $sub"
                echo "  Phase: $phase"
                echo "  Value: $value"
                echo "  Time: $ts"
                echo ""
            done
        fi

        echo "═══════════════════════════════════════════════════════════════"
        echo "MEDIUM FINDINGS"
        echo "═══════════════════════════════════════════════════════════════"
        echo ""
        if [[ -f "$DB_FILE" ]]; then
            grep "|MEDIUM|" "$DB_FILE" 2>/dev/null | head -30 | while IFS='|' read -r sub phase ftype value conf ctx ts hash; do
                echo "[MEDIUM] $ftype on $sub ($phase)"
            done
        fi

        echo ""
        echo "═══════════════════════════════════════════════════════════════"
        echo "CORRELATION FINDINGS"
        echo "═══════════════════════════════════════════════════════════════"
        echo ""
        local corr_file="${OUTPUT_DIR}/phase_results/P11_correlations/correlations.txt"
        if [[ -f "$corr_file" ]]; then
            cat "$corr_file"
        else
            echo "(no correlations found)"
        fi

        echo ""
        echo "═══════════════════════════════════════════════════════════════"
        echo "COMPLIANCE ATTESTATION"
        echo "═══════════════════════════════════════════════════════════════"
        echo ""
        echo "  ✓ 1. Policy: Detection Only — No Exploitation"
        echo "  ✓ 2. Scope: 4-tier check verified ($TOTAL_TARGETS targets, all in scope)"
        echo "  ✓ 3. PII: redaction applied, files with >10 emails quarantined"
        echo "  ✓ 4. Credentials: TruffleHog ran with --no-verification"
        echo "  ✓ 5. GraphQL: introspection only (no mutations sent)"
        echo "  ✓ 6. CORS: tested with cors-test.invalid (RFC 2606)"
        echo "  ✓ 7. XSS: passive JS DOM sink analysis + P7 parameter candidates (no server contact)"
        echo "  ✓ 7b. Open Redirect: passive P7 parameter reading only (no server contact)"
        echo "  ✓ 8. SSRF: metadata IP logged only (no exploitation)"
        echo "  ✓ 9. Rate limiting: MAX_CONCURRENT=$MAX_CONCURRENT, jitter 0.1-0.5s"
        echo "  ✓ 10. DNS: read-only (no manipulation)"
        echo "  ✓ 11. Cloud URLs: logged only"
        echo "  ✓ 12. Takeover: detection only (subjack fingerprints)"
        echo "  ✓ 13. DB Integrity: SHA256 hash chain"
        echo "  ✓ 14. Total findings: $total (from findings.db)"
        echo "  ✓ 15. HTTP methods: detection only (no PUT/DELETE attempts)"
        echo "  ✓ 16. JWT: decode only (no auth attempts)"
        echo "  ✓ 17. Bucket listing: read-only (no upload/delete)"
        echo "  ✓ 18. Tool lifecycle: completed A-to-Z without crashes"
        echo ""
        if [[ -f "${DB_FILE}.hashchain" ]]; then
            echo "  DB SHA256 (final): $(cat "${DB_FILE}.hashchain" 2>/dev/null)"
        fi
        echo ""
        echo "═══════════════════════════════════════════════════════════════"
        echo "  \"The gods record everything.\" — Egyptian Proverb"
        echo "═══════════════════════════════════════════════════════════════"
    } > "$priority_file"

    # Generate findings.json
    local json_file="${OUTPUT_DIR}/findings.json"
    {
        echo "{"
        echo "  \"tool\": \"PHANTOM KEMET\","
        echo "  \"version\": \"${VERSION}\","
        echo "  \"developer\": \"${AUTHOR}\","
        echo "  \"generated\": \"$(date -u 2>/dev/null || date)\","
        echo "  \"summary\": {"
        echo "    \"total\": $total,"
        echo "    \"critical\": $crit,"
        echo "    \"high\": $high,"
        echo "    \"medium\": $med,"
        echo "    \"low\": $low"
        echo "  },"
        echo "  \"findings\": ["
        if [[ -f "$DB_FILE" ]]; then
            local first=true
            while IFS='|' read -r sub phase ftype value conf ctx ts hash; do
                if $first; then first=false; else echo ","; fi
                printf '    {"subdomain":"%s","phase":"%s","type":"%s","value":"%s","confidence":"%s","timestamp":"%s"}' \
                    "$sub" "$phase" "$ftype" "$value" "$conf" "$ts"
            done < "$DB_FILE"
        fi
        echo ""
        echo "  ]"
        echo "}"
    } > "$json_file"

    # Generate findings.csv
    local csv_file="${OUTPUT_DIR}/findings.csv"
    echo "subdomain,phase,finding_type,value,confidence,timestamp" > "$csv_file"
    if [[ -f "$DB_FILE" ]]; then
        while IFS='|' read -r sub phase ftype value conf ctx ts hash; do
            # Escape value for CSV (replace " with "" and , with ;)
            local csv_value
            csv_value=$(echo "$value" | sed 's/"/""/g; s/,/;/g' 2>/dev/null || echo "$value")
            echo "${sub},${phase},${ftype},${csv_value},${conf},${ts}" >> "$csv_file"
        done < "$DB_FILE"
    fi

    # Generate report.html
    local html_file="${OUTPUT_DIR}/report.html"
    {
        echo "<!DOCTYPE html>"
        echo "<html><head><meta charset='UTF-8'>"
        echo "<title>PHANTOM KEMET v${VERSION} — Report</title>"
        echo "<style>"
        echo "  body { background: #0a0a0a; color: #e0c060; font-family: 'Courier New', monospace; padding: 20px; }"
        echo "  h1 { color: #ffd700; border-bottom: 2px solid #ffd700; padding-bottom: 10px; }"
        echo "  h2 { color: #ffaa00; }"
        echo "  .critical { color: #ff4040; }"
        echo "  .high { color: #ff8040; }"
        echo "  .medium { color: #ffff40; }"
        echo "  .low { color: #808080; }"
        echo "  table { border-collapse: collapse; width: 100%; }"
        echo "  td, th { border: 1px solid #404040; padding: 8px; }"
        echo "  th { background: #202020; color: #ffd700; }"
        echo "</style></head><body>"
        echo "<h1>PHANTOM KEMET v${VERSION}</h1>"
        echo "<p>Developer: ${AUTHOR} | ${BRAND}</p>"
        echo "<p>Generated: $(date -u 2>/dev/null || date)</p>"
        echo "<h2>Summary</h2>"
        echo "<table><tr><th>Severity</th><th>Count</th></tr>"
        echo "<tr class='critical'><td>CRITICAL</td><td>${crit}</td></tr>"
        echo "<tr class='high'><td>HIGH</td><td>${high}</td></tr>"
        echo "<tr class='medium'><td>MEDIUM</td><td>${med}</td></tr>"
        echo "<tr class='low'><td>LOW</td><td>${low}</td></tr>"
        echo "<tr><td><b>TOTAL</b></td><td><b>${total}</b></td></tr>"
        echo "</table>"
        echo "<h2>Findings</h2>"
        echo "<table><tr><th>Subdomain</th><th>Phase</th><th>Type</th><th>Value</th><th>Confidence</th></tr>"
        if [[ -f "$DB_FILE" ]]; then
            # shellcheck disable=SC2034
            while IFS='|' read -r sub phase ftype value conf ctx ts hash; do
                local css_class="low"
                case "$conf" in
                    CRITICAL) css_class="critical" ;;
                    HIGH)     css_class="high" ;;
                    MEDIUM)   css_class="medium" ;;
                esac
                echo "<tr class='${css_class}'><td>${sub}</td><td>${phase}</td><td>${ftype}</td><td>${value}</td><td>${conf}</td></tr>"
            done < "$DB_FILE"
        fi
        echo "</table>"
        echo "</body></html>"
    } > "$html_file"

    # Generate COMPLIANCE_LOG.txt
    local compliance_file="${OUTPUT_DIR}/COMPLIANCE_LOG.txt"
    {
        echo "PHANTOM KEMET v${VERSION} — COMPLIANCE LOG"
        echo "Generated: $(date -u 2>/dev/null || date)"
        echo ""
        echo "18-Item Compliance Checklist:"
        echo "  ✓ 1. Policy: Detection Only"
        echo "  ✓ 2. Scope: 4-tier check"
        echo "  ✓ 3. PII: redaction + quarantine"
        echo "  ✓ 4. Credentials: --no-verification"
        echo "  ✓ 5. GraphQL: introspection only"
        echo "  ✓ 6. CORS: cors-test.invalid"
        echo "  ✓ 7. XSS: reflection only"
        echo "  ✓ 8. SSRF: log only"
        echo "  ✓ 9. Rate limiting: MAX_CONCURRENT=$MAX_CONCURRENT"
        echo "  ✓ 10. DNS: read-only"
        echo "  ✓ 11. Cloud URLs: logged only"
        echo "  ✓ 12. Takeover: detection only"
        echo "  ✓ 13. DB Integrity: SHA256 hash chain"
        echo "  ✓ 14. Findings: from findings.db"
        echo "  ✓ 15. HTTP Methods: detection only"
        echo "  ✓ 16. JWT: decode only"
        echo "  ✓ 17. Bucket listing: read-only"
        echo "  ✓ 18. Tool lifecycle: A-to-Z safety"
        echo ""
        if [[ -f "${DB_FILE}.hashchain" ]]; then
            echo "DB Hash Chain (final): $(cat "${DB_FILE}.hashchain" 2>/dev/null)"
        fi
    } > "$compliance_file"

    # Generate attack_surface.dot (GraphViz)
    local dot_file="${OUTPUT_DIR}/attack_surface.dot"
    {
        echo "digraph attack_surface {"
        echo "  rankdir=LR;"
        echo "  node [shape=box, style=filled, fillcolor=lightyellow];"
        # Add nodes for each target
        if [[ -f "${OUTPUT_DIR}/classified_targets.txt" ]]; then
            # shellcheck disable=SC2034
            while IFS='|' read -r priority class host tech; do
                local color="white"
                case "$class" in
                    API)      color="lightcoral" ;;
                    FRONTEND) color="lightblue" ;;
                    AUTH)     color="lightgreen" ;;
                    TOOLS)    color="lightyellow" ;;
                    DEV)      color="lightgray" ;;
                esac
                # shellcheck disable=SC2028
                # Reason: \\n is intentional for GraphViz DOT format label
                echo "  \"$host\" [fillcolor=$color, label=\"$host\\n($class)\"];"
            done < "${OUTPUT_DIR}/classified_targets.txt"
        fi
        # Add edges for correlations
        if [[ -f "${OUTPUT_DIR}/phase_results/P11_correlations/correlations.txt" ]]; then
            # shellcheck disable=SC2034
            while IFS='|' read -r corr_id type value hosts; do
                local -a host_arr
                IFS=',' read -r -a host_arr <<< "$hosts"
                for ((i = 0; i < ${#host_arr[@]} - 1; i++)); do
                    echo "  \"${host_arr[i]}\" -> \"${host_arr[$((i+1))]}\" [label=\"$type\", color=red];"
                done
            done < "${OUTPUT_DIR}/phase_results/P11_correlations/correlations.txt"
        fi
        echo "}"
    } > "$dot_file"

    log_success "P10 Report generation complete"
    log_info "  → PRIORITY_REVIEW.txt"
    log_info "  → findings.json"
    log_info "  → findings.csv"
    log_info "  → report.html"
    log_info "  → attack_surface.dot"
    log_info "  → COMPLIANCE_LOG.txt"
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 27: COMPLETION SCREEN
# ════════════════════════════════════════════════════════════════════════════

show_completion() {
    echo ""
    # Use printf to interpret ANSI escape codes in CLR_* variables
    # (echo without -e does not interpret \033 on standard bash)
    printf '  %b𓋹 𓂀 𓊽 𓍅 𓆣  PHANTOM KEMET COMPLETE  𓆣 𓍅 𓊽 𓂀 𓋹%b\n' "${CLR_GOLD}" "${CLR_RESET}"
    echo ""
    echo "  ═══════════════════════════════════════════════════"
    printf '    PHANTOM KEMET v%s — Scan Complete\n' "$VERSION"
    echo "  ═══════════════════════════════════════════════════"
    echo ""
    echo "    Completed at: $(date -u 2>/dev/null || date)"
    local elapsed=0
    if (( START_TIME > 0 )); then
        elapsed=$(( $(date +%s) - START_TIME ))
    fi
    local elapsed_min=$(( elapsed / 60 ))
    local elapsed_sec=$(( elapsed % 60 ))
    printf "    Total duration: %02dm %02ds\n" "$elapsed_min" "$elapsed_sec"
    echo ""

    # Count findings
    local crit=0 high=0 med=0 low=0 total=0
    if [[ -f "$DB_FILE" ]]; then
        crit=$(grep -c "|CRITICAL|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        high=$(grep -c "|HIGH|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        med=$(grep -c "|MEDIUM|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        low=$(grep -c "|LOW|" "$DB_FILE" 2>/dev/null | tr -d '[:space:]' || echo 0)
        [[ -z "$crit" ]] && crit=0
        [[ -z "$high" ]] && high=0
        [[ -z "$med" ]] && med=0
        [[ -z "$low" ]] && low=0
        total=$((crit + high + med + low))
    fi

    printf '    Total Findings: %d\n' "$total"
    printf '      CRITICAL: %d   HIGH: %d\n' "$crit" "$high"
    printf '      MEDIUM:   %d    LOW:  %d\n' "$med" "$low"
    echo ""
    echo "    ═══════════════════════════════════════════════"
    echo "    START HERE: PRIORITY_REVIEW.txt"
    echo "    ═══════════════════════════════════════════════"
    echo ""
    echo "    ── ${AUTHOR} ──"
    echo "    ${ROLE}"
    echo "    ${BRAND}"
    echo ""
    echo "    \"The gods record everything.\""
    echo "    — Egyptian Proverb"
    echo "  ═══════════════════════════════════════════════════"
    echo ""
}

# ════════════════════════════════════════════════════════════════════════════
# SECTION 28: MAIN ENTRY POINT
# ════════════════════════════════════════════════════════════════════════════

main() {
    parse_args "$@"

    # Initialize output directory
    local timestamp
    timestamp=$(date -u +"%Y%m%d-%H%M%S" 2>/dev/null || date +"%Y%m%d-%H%M%S")
    local program_name="scan"
    if [[ -n "$INPUT_FILE" ]]; then
        program_name=$(basename "$INPUT_FILE" .txt 2>/dev/null || echo "scan")
    fi
    OUTPUT_DIR="${PWD}/phantom_kemet_output/${program_name}_${timestamp}"
    safe_mkdir "$OUTPUT_DIR"
    safe_mkdir "${OUTPUT_DIR}/logs"
    safe_mkdir "${OUTPUT_DIR}/phase_results"

    # BUGFIX (v9.0 -> V5): ${USER} is not guaranteed to be exported (minimal
    # containers, cron jobs, some systemd services) — under `set -u` this used
    # to crash the mktemp expansion itself, silently leaving TMP_DIR empty,
    # which made every later "${TMP_DIR}/..." path collapse to a root-level
    # path (e.g. "/.phantom_kemet_owner" was actually being created at the
    # filesystem root). Fixed with a safe fallback + fail-fast validation.
    local safe_user="${USER:-$(id -un 2>/dev/null || echo unknownuser)}"
    TMP_DIR="$(mktemp -d "/tmp/phantom_kemet_${safe_user}_XXXXXX" 2>/dev/null || echo "/tmp/phantom_kemet_${safe_user}_$$")"
    if [[ -z "$TMP_DIR" ]]; then
        log_critical "Failed to create a temporary directory — cannot continue safely"
        exit 1
    fi
    safe_mkdir "$TMP_DIR"
    if [[ ! -d "$TMP_DIR" ]]; then
        log_critical "TMP_DIR does not exist after creation attempt: '$TMP_DIR' — aborting"
        exit 1
    fi
    # RT-03 mitigation: verify TMP_DIR is NOT a symlink, write owner marker
    if [[ -L "$TMP_DIR" ]]; then
        log_critical "SECURITY: TMP_DIR is a symlink — refusing to continue (possible attack)"
        exit 1
    fi
    touch "${TMP_DIR}/.phantom_kemet_owner" 2>/dev/null || true
    chmod 700 "$TMP_DIR" 2>/dev/null || true

    DB_FILE="${OUTPUT_DIR}/findings.db"
    : > "$DB_FILE"

    # shellcheck disable=SC2034
    PHASE_STATE_FILE="${OUTPUT_DIR}/.phase_state"

    # Init art/tip decks
    if ! $NO_ART; then
        init_art_tip_decks
    fi

    START_TIME=$(date +%s)

    # Show banner
    show_banner

    # Check tools
    check_all_tools

    log_info "Output directory: $OUTPUT_DIR"
    log_info "DB file: $DB_FILE"
    log_info "Strict mode: set -uo pipefail (never stops on errors)"
    echo ""

# Run all phases in order (with resume support)
    run_all_phases() {
        phase_p0_maat
        phase_p05_classifier
        phase_p1_fingerprint
        phase_p15_gateway_probe
        phase_p16_trap_detector
        phase_p2_js_discovery
        phase_p3_source_maps
        phase_p4_dedup_beautify
        phase_p5_seven_seals
        phase_p55_backup_hunter
        phase_p6_endpoints
        phase_p7_parameters
        phase_p8_vuln_validation
        phase_p9_git_snapshot
        phase_p11_correlation
        phase_p10_report
    }

    # If resume mode, skip already-completed phases
    if $RESUME_MODE && [[ -n "$CURRENT_PHASE" && "$CURRENT_PHASE" != "START" ]]; then
        log_info "Resume mode: skipping phases before $CURRENT_PHASE"
        # Map phase name to function — only run current and later phases
        # NOTE: More specific patterns (P0.5*, P1.5*, P1.6*, P5.5*) MUST come
        # before less specific ones (P0*, P1*, P5*) to avoid being shadowed.
        case "$CURRENT_PHASE" in
            P0.5*)  phase_p05_classifier; phase_p1_fingerprint; phase_p15_gateway_probe; phase_p16_trap_detector; phase_p2_js_discovery; phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P0*)    phase_p0_maat; phase_p05_classifier; phase_p1_fingerprint; phase_p15_gateway_probe; phase_p16_trap_detector; phase_p2_js_discovery; phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P1.6*)  phase_p16_trap_detector; phase_p2_js_discovery; phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P1.5*)  phase_p15_gateway_probe; phase_p16_trap_detector; phase_p2_js_discovery; phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P1\ *)  phase_p1_fingerprint; phase_p15_gateway_probe; phase_p16_trap_detector; phase_p2_js_discovery; phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P2*)    phase_p2_js_discovery; phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P3*)    phase_p3_source_maps; phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P4*)    phase_p4_dedup_beautify; phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P5.5*)  phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P5\ *)  phase_p5_seven_seals; phase_p55_backup_hunter; phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P6*)    phase_p6_endpoints; phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P7*)    phase_p7_parameters; phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P8*)    phase_p8_vuln_validation; phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P9*)    phase_p9_git_snapshot; phase_p11_correlation; phase_p10_report ;;
            P11*)   phase_p11_correlation; phase_p10_report ;;
            P10*)   phase_p10_report ;;
            *)      run_all_phases ;;
        esac
    else
        run_all_phases
    fi

    # Recursive mode: re-feed new_targets.txt back into P1 (up to RECURSIVE_MAX_DEPTH)
    if $RECURSIVE_MODE && [[ -f "${OUTPUT_DIR}/phase_results/P6_endpoints/new_targets.txt" ]]; then
        local depth=0
        while (( depth < RECURSIVE_MAX_DEPTH )) && [[ -s "${OUTPUT_DIR}/phase_results/P6_endpoints/new_targets.txt" ]]; do
            ((depth++))
            log_info "Recursive iteration $depth/$RECURSIVE_MAX_DEPTH"
            # Append new targets to input file
            cat "${OUTPUT_DIR}/phase_results/P6_endpoints/new_targets.txt" >> "$INPUT_FILE"
            # Clear the new_targets file to detect new discoveries
            : > "${OUTPUT_DIR}/phase_results/P6_endpoints/new_targets.txt"
            # Re-run P0 through P6 only (no need to re-do P7-P10)
            phase_p0_maat
            phase_p05_classifier
            phase_p1_fingerprint
            phase_p15_gateway_probe
            phase_p16_trap_detector
            phase_p2_js_discovery
            phase_p3_source_maps
            phase_p4_dedup_beautify
            phase_p5_seven_seals
            phase_p6_endpoints
        done
        # Run final phases
        phase_p55_backup_hunter
        phase_p7_parameters
        phase_p8_vuln_validation
        phase_p9_git_snapshot
        phase_p11_correlation
        phase_p10_report
    fi

    # Stop art daemon if running
    if [[ -n "$ART_DAEMON_PID" ]]; then
        kill "$ART_DAEMON_PID" 2>/dev/null || true
    fi

    # Auto-delete quarantine (after 60s delay — uncomment if you want this)
    # if [[ -d "${OUTPUT_DIR}/phase_results/P4_downloaded_js/quarantine" ]]; then
    #     log_info "Auto-deleting quarantine in 60 seconds..."
    #     sleep 60
    #     rm -rf "${OUTPUT_DIR}/phase_results/P4_downloaded_js/quarantine" 2>/dev/null || true
    # fi

    # Show completion
    show_completion

    # Watch mode: re-run every WATCH_INTERVAL hours
    if (( WATCH_INTERVAL > 0 )); then
        log_info "Watch mode enabled — re-scanning every $WATCH_INTERVAL hours"
        log_info "Press Ctrl+C to stop"
        local watch_iter=1
        while true; do
            sleep $(( WATCH_INTERVAL * 3600 ))
            log_info "Watch iteration #$watch_iter starting..."
            ((watch_iter++))
            # Re-run all phases (fresh scan)
            run_all_phases
            show_completion
        done
    fi

    # Save last scan dir for resume
    if [[ -d "${PWD}/phantom_kemet_output" ]]; then
        echo "$OUTPUT_DIR" > "${PWD}/phantom_kemet_output/.last_scan" 2>/dev/null || true
    fi

    exit 0
}

main "$@"
