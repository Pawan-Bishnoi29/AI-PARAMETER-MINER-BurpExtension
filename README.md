# AI Parameter Miner (Burp Suite Extension)

AI Parameter Miner is a Burp Suite extension that analyzes HTTP traffic to automatically detect and fuzz interesting or risky parameters. It uses ML-style scoring plus smart fuzzing to highlight candidates for issues like IDOR, privilege escalation, debug flags, and hidden APIs.

---

## Features

- **Automatic parameter discovery**  
  Discovers parameters from URL query strings, request bodies, cookies, JSON bodies, HTML inputs, JavaScript code, and HTML comments.

- **ML-based parameter scoring**  
  Assigns each parameter a 0–1 confidence score using common security-sensitive patterns (`id`, `user`, `token`, `admin`, `debug`, `csrf`, etc.), n‑gram weights, and history-based boosts.

- **Smart fuzzing engine**  
  Sends multiple payloads (numbers, booleans, special characters, JSON debug payloads, etc.) for each interesting parameter and analyzes response length and reflection.

- **Self-learning**  
  Stores stats for parameters that produce anomalies in Burp’s extension settings so future requests can get boosted scores.

- **Risk classification**  
  Tags parameters with attack potential based on name and location, for example:
  - Privilege escalation  
  - IDOR candidate  
  - Debug/Feature toggle  
  - Hidden/legacy API  
  - Mass assignment / JSON  
  - Interesting parameter

- **Result UI**  
  Provides a dedicated “AI Parameter Miner” tab with a table and logs:
  - Parameter, Confidence, Response Delta, Location Found, Attack Potential, Notes  
  Includes CSV and JSON export buttons.

---

## Installation

1. Build `AIParameterMiner.jar` from the source (or use the provided build in `build/AIParameterMiner.jar`). 
2. Start Burp Suite.  
3. Go to `Extender` → `Extensions` → `Add`:  
   - Extension type: **Java**  
   - File: `AIParameterMiner.jar`  
4. After loading, a new **“AI Parameter Miner”** tab appears in Burp.

---

## Usage

### Basic workflow

1. Configure Burp as your proxy and browse the target application to generate traffic. 
2. Open the **AI Parameter Miner** tab.  
3. Configure thresholds at the top:
   - **ML confidence ≥**  
     - Default: `0.6`  
     - Lower values show more parameters; higher values show only high-confidence ones.
   - **Response delta ≥**  
     - Default: `0.15` (15%)  
     - This is the minimum response-length change considered anomalous. 
4. Click **Scan (Active)**:
   - New traffic and active scans will be analyzed using the current thresholds.  
5. Keep testing in Proxy/Scanner as usual; the extension will:
   - Detect parameters  
   - Compute ML scores  
   - Queue fuzzing jobs  
   - Update the results table automatically

### Understanding the results table

Each row corresponds to a parameter:

- **Parameter**  
  Name extracted from the request/response.

- **Confidence**  
  A 0–1 score; higher means the parameter is more likely security-relevant.

- **Response Delta**  
  Relative change between the base response length and the most different fuzzed response (roughly \(|len_new − len_base| / len_base|\)).

- **Location Found**  
  Where the parameter was found, for example:
  - URL query  
  - Body / Form body  
  - Cookie  
  - JSON body  
  - HTML input / Hidden input  
  - JS variable/param  
  - HTML comment 

- **Attack Potential**  
  Heuristic risk label (IDOR candidate, Privilege escalation, Debug/Feature toggle, Hidden/legacy API, Mass assignment / JSON, Interesting parameter).

- **Notes**  
  Fuzzing summary, for example:
  - `Anomalies=3. payload=true code=200 len=1106 delta=0.19 reflect=true; ...`  
  - `No significant anomalies.

### Actions

- **Scan (Active)**  
  Applies current thresholds and starts using them for new traffic and active scans.

- **Clear**  
  Clears the entire result table and logs.

- **Export CSV**  
  Exports visible results to CSV for reporting or triage.

- **Export JSON**  
  Exports the same data as JSON for integration with other tools.

---

## How it works (high level)

1. **Traffic hook**  
   Implements `IHttpListener` to inspect every outgoing request and uses Burp helper APIs (`IRequestInfo`, `IParameter`, etc.) for parsing.

2. **Candidate extraction**  
   Collects parameter names from requests and responses (query/body/cookies/JSON/HTML/JS/comments).

3. **ML scoring**  
   Combines static wordlists, n‑gram weights, length penalties, and historical stats to calculate a final confidence score.

4. **Async fuzzing**  
   For high-confidence parameters, background threads send crafted payloads, then analyze response length, status code, and reflection.

5. **Self-learning**  
   Updates per-parameter stats and n‑gram adjustments in persistent settings; these influence future scoring.

---

## Best Practices

- Run first on staging or test environments; fuzzing generates extra traffic.  
- Start with conservative thresholds:
  - ML ≥ 0.7  
  - Delta ≥ 0.2  
  Then relax them if you want more coverage.  
- Prioritize rows with high confidence, non‑zero Response Delta, and Attack Potential like “IDOR candidate” or “Privilege escalation” for manual verification in Repeater.

- Use CSV/JSON export as input for bug‑bounty reports or internal tickets.

