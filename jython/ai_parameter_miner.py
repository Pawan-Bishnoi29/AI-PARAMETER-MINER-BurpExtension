# -*- coding: utf-8 -*-
# AI Parameter Miner (Jython) – full ML + self‑learning

from burp import IBurpExtender, IHttpListener, IScannerCheck, ITab
from java.awt import BorderLayout, Dimension
from javax.swing import JPanel, JTable, JScrollPane, JSplitPane, JTextArea, JButton, JLabel, JTextField, JFileChooser, BorderFactory
from javax.swing.table import AbstractTableModel
from java.util.concurrent import Executors
from java.lang import Runnable
import re
import os

# Jython 2.7 has json module (though a bit slow) – good enough for small stats store. [web:74][web:89]
try:
    import json
except ImportError:
    json = None


STATS_FILE = "ai_parameter_miner_stats.json"


class BurpExtender(IBurpExtender, IHttpListener, IScannerCheck, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("AI Parameter Miner (Jython – Full ML)")
        callbacks.printOutput("AI Parameter Miner (Jython – Full ML) loaded.")

        self._executor = Executors.newFixedThreadPool(4)
        self._mlThreshold = 0.6
        self._deltaThreshold = 0.15
        self._seen = set()

        self._stats = MlStatsStore()
        self._ml = FullMlModel(self._stats)

        self._buildUi()
        callbacks.addSuiteTab(self)
        callbacks.registerHttpListener(self)
        callbacks.registerScannerCheck(self)

        self._logMsg("Loaded n‑gram weights from internal defaults.")
        if self._stats.loaded_from_file:
            self._logMsg("Loaded self‑learning stats from %s." % STATS_FILE)

    # ---------- ITab ----------

    def getTabCaption(self):
        return "AI Parameter Miner"

    def getUiComponent(self):
        return self._main

    # ---------- UI ----------

    def _buildUi(self):
        self._main = JPanel(BorderLayout())

        top = JPanel()
        top.add(JLabel("ML confidence \u2265"))
        self._txtMl = JTextField(str(self._mlThreshold), 4)
        top.add(self._txtMl)

        top.add(JLabel("Response delta \u2265"))
        self._txtDelta = JTextField(str(self._deltaThreshold), 4)
        top.add(self._txtDelta)

        self._btnScan = JButton("Scan (Active)", actionPerformed=self._onScan)
        self._btnClear = JButton("Clear", actionPerformed=self._onClear)
        self._btnCsv = JButton("Export CSV", actionPerformed=self._onExportCsv)
        self._btnJson = JButton("Export JSON", actionPerformed=self._onExportJson)

        top.add(self._btnScan)
        top.add(self._btnClear)
        top.add(self._btnCsv)
        top.add(self._btnJson)

        self._main.add(top, BorderLayout.NORTH)

        self._model = ResultModel()
        self._table = JTable(self._model)
        self._table.setPreferredScrollableViewportSize(Dimension(800, 200))
        scrollTable = JScrollPane(self._table)

        self._log = JTextArea()
        self._log.setEditable(False)
        scrollLog = JScrollPane(self._log)
        scrollLog.setBorder(BorderFactory.createTitledBorder("Logs"))

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, scrollTable, scrollLog)
        split.setResizeWeight(0.7)
        self._main.add(split, BorderLayout.CENTER)

    def _onScan(self, e):
        self._refreshConfig()
        self._logMsg("Manual scan toggled – thresholds updated.")

    def _onClear(self, e):
        self._model.clear()
        self._logMsg("Results cleared.")

    def _onExportCsv(self, e):
        self._export(False)

    def _onExportJson(self, e):
        self._export(True)

    def _export(self, jsonMode):
        chooser = JFileChooser()
        if chooser.showSaveDialog(self._main) != JFileChooser.APPROVE_OPTION:
            return
        f = chooser.getSelectedFile()
        try:
            rows = self._model.rows
            fw = open(f.getAbsolutePath(), "w")
            if jsonMode:
                fw.write("[\n")
                for i, r in enumerate(rows):
                    s = '  {"parameter":"%s","confidence":%.2f,"responseDelta":%.2f,"location":"%s","attackPotential":"%s","notes":"%s"}' % (
                        r.name.replace('"', '\\"'),
                        r.conf,
                        r.delta,
                        r.location.replace('"', '\\"'),
                        r.attack.replace('"', '\\"'),
                        r.notes.replace('"', '\\"'))
                    if i < len(rows) - 1:
                        s += ","
                    s += "\n"
                    fw.write(s)
                fw.write("]\n")
            else:
                fw.write("Parameter,Confidence,ResponseDelta,Location,AttackPotential,Notes\n")
                for r in rows:
                    fw.write('"%s",%.2f,%.2f,"%s","%s","%s"\n' % (
                        r.name.replace('"', "'"),
                        r.conf,
                        r.delta,
                        r.location.replace('"', "'"),
                        r.attack.replace('"', "'"),
                        r.notes.replace('"', "'")))
            fw.close()
            self._logMsg(("JSON" if jsonMode else "CSV") + " exported to " + f.getAbsolutePath())
        except Exception, ex:
            self._logMsg("Export error: %s" % ex)

    def _refreshConfig(self):
        try:
            self._mlThreshold = float(self._txtMl.getText().strip())
            self._deltaThreshold = float(self._txtDelta.getText().strip())
        except:
            self._logMsg("Config parse error; keeping old values.")

    def _logMsg(self, msg):
        self._callbacks.printOutput(msg)
        self._log.append(msg + "\n")
        self._log.setCaretPosition(self._log.getDocument().getLength())

    # ---------- IHttpListener ----------

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if not messageIsRequest:
            return
        try:
            reqInfo = self._helpers.analyzeRequest(messageInfo)
            url = reqInfo.getUrl()
            hostKey = "%s://%s:%d" % (url.getProtocol(), url.getHost(), url.getPort())
            reqBytes = messageInfo.getRequest()
            reqStr = str(reqBytes.tostring())

            candidates = extract_candidates(self._helpers, messageInfo, reqStr)
            if not candidates:
                return

            for name, loc in candidates.items():
                key = hostKey + "|" + name
                if key in self._seen:
                    continue
                self._seen.add(key)

                score = self._ml.score(name)
                if score < self._mlThreshold:
                    continue

                risk = classify(name, loc)
                finding = Finding(name, score, 0.0, loc, risk, "Pending fuzz")
                self._model.add(finding)

                self._executor.submit(FuzzTask(self, messageInfo, reqInfo, name, finding))
        except Exception, ex:
            self._logMsg("processHttpMessage error: %s" % ex)

    # ---------- IScannerCheck ----------

    def doPassiveScan(self, baseRequestResponse):
        return None

    def doActiveScan(self, baseRequestResponse, insertionPoint):
        return None

    def consolidateDuplicateIssues(self, existingIssue, newIssue):
        return 0


# ---------- Background fuzz task ----------

class FuzzTask(Runnable):
    def __init__(self, ext, base, reqInfo, paramName, finding):
        self.ext = ext
        self.base = base
        self.reqInfo = reqInfo
        self.paramName = paramName
        self.finding = finding

    def run(self):
        try:
            perform_fuzz(self.ext, self.base, self.reqInfo, self.paramName, self.finding)
        except Exception, ex:
            self.ext._logMsg("Fuzz error for %s: %s" % (self.paramName, ex))


# ---------- Table model ----------

class Finding(object):
    def __init__(self, name, conf, delta, location, attack, notes):
        self.name = name
        self.conf = conf
        self.delta = delta
        self.location = location
        self.attack = attack
        self.notes = notes

class ResultModel(AbstractTableModel):
    COLS = ["Parameter", "Confidence", "Response Delta", "Location Found", "Attack Potential", "Notes"]

    def __init__(self):
        self.rows = []

    def getRowCount(self):
        return len(self.rows)

    def getColumnCount(self):
        return len(self.COLS)

    def getColumnName(self, col):
        return self.COLS[col]

    def getValueAt(self, r, c):
        f = self.rows[r]
        if c == 0: return f.name
        if c == 1: return "%.2f" % f.conf
        if c == 2: return "%.2f" % f.delta
        if c == 3: return f.location
        if c == 4: return f.attack
        if c == 5: return f.notes
        return ""

    def isCellEditable(self, r, c):
        return False

    def add(self, f):
        self.rows.append(f)
        self.fireTableRowsInserted(len(self.rows)-1, len(self.rows)-1)

    def clear(self):
        self.rows = []
        self.fireTableDataChanged()


# ---------- ML: n‑gram + self‑learning ----------

class MlStatsStore(object):
    """
    Self‑learning store:
    - observed_good: param -> {count, avg_delta, last_tool_flag}
    - dynamic_ngrams: ngram -> weight_adjust
    Persisted to ai_parameter_miner_stats.json in current working dir.
    """

    def __init__(self):
        self.observed_good = {}
        self.dynamic_ngrams = {}
        self.loaded_from_file = False
        self._load()

    def _load(self):
        if not json:
            return
        try:
            if os.path.exists(STATS_FILE):
                f = open(STATS_FILE, "r")
                data = json.load(f)
                f.close()
                self.observed_good = data.get("observed_good", {})
                self.dynamic_ngrams = data.get("dynamic_ngrams", {})
                self.loaded_from_file = True
        except Exception:
            # ignore file errors, start clean
            self.observed_good = {}
            self.dynamic_ngrams = {}

    def save(self):
        if not json:
            return
        try:
            data = {
                "observed_good": self.observed_good,
                "dynamic_ngrams": self.dynamic_ngrams
            }
            f = open(STATS_FILE, "w")
            json.dump(data, f)
            f.close()
        except Exception:
            # ignore save failure – not critical for extension
            pass

    def update_from_finding(self, param_name, delta, anomalies, tool_flag=None):
        """
        Called when fuzzing finds anomalies; increases count, adjusts avg_delta
        and nudges dynamic n‑gram weights up.
        """
        if anomalies <= 0:
            return

        name = param_name or ""
        name_l = name.lower()
        rec = self.observed_good.get(name_l, {"count": 0, "avg_delta": 0.0, "last_tool_flag": None})
        c = rec.get("count", 0)
        avg_d = rec.get("avg_delta", 0.0)

        new_count = c + 1
        new_avg = ((avg_d * c) + delta) / float(new_count)

        rec["count"] = new_count
        rec["avg_delta"] = new_avg
        rec["last_tool_flag"] = int(tool_flag) if tool_flag is not None else rec.get("last_tool_flag")
        self.observed_good[name_l] = rec

        # n‑gram reward: any substring tokens get a small positive bump
        tokens = re.findall(r"[a-z0-9]+", name_l)
        reward = min(0.05 * anomalies, 0.2)  # cap to avoid explosion
        for t in tokens:
            if len(t) < 3:
                continue
            cur = self.dynamic_ngrams.get(t, 0.0)
            cur += reward
            if cur > 0.5:
                cur = 0.5
            self.dynamic_ngrams[t] = cur

        # persist occasionally – simple heuristic
        if new_count % 5 == 0:
            self.save()


class FullMlModel(object):
    """
    Port of Java ParameterMlModel with extra dynamic n‑gram adjustments from MlStatsStore.
    """

    COMMON_PARAMS = [
        "id", "userId", "uid", "accountId", "profileId",
        "orderId", "invoiceId", "debug", "debugMode", "trace",
        "admin", "isAdmin", "role", "roleId", "auth", "authToken",
        "session", "sessionId", "apiKey", "access_token", "jwt",
        "feature", "featureFlag", "beta", "enable", "enabled",
        "test", "sandbox", "preview", "redirect", "redirectTo",
        "next", "returnUrl", "callback", "callbackUrl", "continue",
        "limit", "offset", "page", "perPage",
        "includeDeleted", "showHidden", "internal", "backup",
        "oldVersion", "version", "v2", "v3", "legacy",
        "csrf", "xsrf", "token",
        "rateLimit", "throttle", "quota",
        "impersonate", "asUser", "sudo"
    ]

    BASE_NGRAM_WEIGHTS = {
        "id": 0.6,
        "user": 0.7,
        "admin": 0.9,
        "debug": 0.9,
        "token": 0.8,
        "auth": 0.8,
        "key": 0.7,
        "session": 0.7,
        "feature": 0.7,
        "flag": 0.6,
        "internal": 0.8,
        "backup": 0.7,
        "old": 0.5,
        "version": 0.6,
        "csrf": 0.9,
        "xsrf": 0.9,
        "limit": 0.5,
        "offset": 0.5,
        "page": 0.4,
        "beta": 0.6,
        "sandbox": 0.5,
        "preview": 0.5,
        "rate": 0.7,
        "impersonate": 0.9,
        "sudo": 0.9,
    }

    def __init__(self, stats_store):
        self.stats = stats_store

    def score(self, name):
        if not name:
            return 0.0
        n = name.strip()
        if not n:
            return 0.0

        base = 0.0
        for common in self.COMMON_PARAMS:
            c_l = common.lower()
            n_clean = re.sub(r"[^A-Za-z0-9]", "", n)
            if c_l == n.lower():
                base = max(base, 1.0)
            elif c_l == n_clean.lower():
                base = max(base, 0.95)
            elif c_l in n.lower():
                base = max(base, 0.8)

        lower = n.lower()
        gramScore = 0.0
        hits = 0

        # static base weights
        for k, w in self.BASE_NGRAM_WEIGHTS.items():
            if k in lower:
                gramScore += w
                hits += 1

        # dynamic learned weights
        for k, adj in self.stats.dynamic_ngrams.items():
            if k in lower:
                # dynamic reward on top of base
                gramScore += (0.4 + adj)  # baseline 0.4, plus learned bump
                hits += 1

        if hits > 0:
            gramScore /= float(hits)

        lenPenalty = 0.0
        if len(n) > 25:
            lenPenalty = 0.1
        if len(n) > 35:
            lenPenalty = 0.2

        score = base
        if score == 0.0:
            score = gramScore
        elif gramScore > 0:
            score = (score + gramScore) / 2.0

        score -= lenPenalty

        # bonus if param has good history
        rec = self.stats.observed_good.get(lower)
        if rec:
            c = rec.get("count", 0)
            avg_d = rec.get("avg_delta", 0.0)
            hist_boost = min(0.05 * c + avg_d * 0.1, 0.3)
            score += hist_boost

        if score < 0.0:
            score = 0.0
        if score > 1.0:
            score = 1.0
        return score


# ---------- Extraction logic (same idea as before) ----------

def extract_candidates(helpers, msg, reqStr):
    out = {}
    info = helpers.analyzeRequest(msg)
    for p in info.getParameters():
        t = p.getType()
        if t == p.PARAM_URL:
            loc = "URL query"
        elif t == p.PARAM_BODY:
            loc = "Body"
        elif t == p.PARAM_COOKIE:
            loc = "Cookie"
        elif t == p.PARAM_XML:
            loc = "XML"
        elif t == p.PARAM_MULTIPART_ATTR:
            loc = "Multipart"
        else:
            loc = "Param"
        out.setdefault(p.getName(), loc)

    body = ""
    try:
        body = reqStr[info.getBodyOffset():]
    except:
        body = ""
    if body:
        # form
        for pair in body.split("&"):
            if "=" in pair:
                n = pair.split("=", 1)[0]
                if n:
                    out.setdefault(n, "Form body")
        # json-ish
        cleaned = re.sub(r'[\{\}\[\]\s"]', "", body)
        for part in cleaned.split(","):
            if ":" in part:
                n = part.split(":", 1)[0]
                if n:
                    out.setdefault(n, "JSON body")

    try:
        resp = msg.getResponse()
        if resp:
            s = str(resp.tostring())
            # hidden inputs
            for m in re.finditer(r"<input[^>]*>", s, re.I):
                tag = m.group(0)
                name = _attr(tag, "name")
                typ = _attr(tag, "type")
                if name:
                    loc = "HTML input"
                    if typ and typ.lower() == "hidden":
                        loc = "Hidden input"
                    out.setdefault(name, loc)
            # comments
            for m in re.finditer(r"<!--(.*?)-->", s, re.S):
                comment = m.group(1)
                for tok in re.findall(r"[A-Za-z0-9_\.\-]{3,40}", comment):
                    out.setdefault(tok, "HTML comment")
            # JS blocks
            for m in re.finditer(r"<script[^>]*>(.*?)</script>", s, re.S | re.I):
                js = m.group(1)
                for tok in re.findall(r"[A-Za-z0-9_\.\-]{3,40}", js):
                    if not tok.isdigit():
                        out.setdefault(tok, "JS variable/param")
    except:
        pass
    return out

def _attr(tag, attr):
    m = re.search(attr + r'\s*=\s*["\']([^"\']+)["\']', tag, re.I)
    if m:
        return m.group(1)
    return None


# ---------- Fuzzing + self‑learning hook ----------

PAYLOADS = ["test123", "999999", "<>\"'`", "true", "false", "null", "undefined", '{"debug":1}']

def perform_fuzz(ext, base, reqInfo, paramName, finding):
    helpers = ext._helpers
    baseReq = base.getRequest()
    baseResp = base.getResponse()
    baseLen = len(baseResp) if baseResp else 0

    bestDelta = 0.0
    anomalies = 0
    notes = []

    for payload in PAYLOADS:
        try:
            modReq = build_req(helpers, baseReq, paramName, payload)
            if not modReq:
                continue
            rr = ext._callbacks.makeHttpRequest(base.getHttpService(), modReq)
            resp = rr.getResponse()
            if not resp:
                continue
            ln = len(resp)
            delta = abs(ln - baseLen) / float(baseLen) if baseLen > 0 else 0.0
            s = str(resp.tostring()).lower()
            refl = payload.lower() in s
            if delta >= ext._deltaThreshold or refl:
                anomalies += 1
                if delta > bestDelta:
                    bestDelta = delta
                notes.append("payload=%s delta=%.2f reflect=%s" % (payload, delta, refl))
        except Exception, ex:
            ext._logMsg("Fuzz error for %s: %s" % (paramName, ex))

    finding.delta = bestDelta
    if anomalies == 0:
        finding.notes = "No significant anomalies."
    else:
        finding.notes = "Anomalies=%d; %s" % (anomalies, "; ".join(notes))
    finding.attack = refine_attack(finding.attack, bestDelta, anomalies)
    ext._model.fireTableDataChanged()
    ext._logMsg("Fuzz completed for %s anomalies=%d delta=%.2f" % (paramName, anomalies, bestDelta))

    # self‑learning hook
    ext._stats.update_from_finding(paramName, bestDelta, anomalies)
    # optionally, also bump ML score cache by rescore (on next request it will use updated stats)


def build_req(helpers, baseReq, name, payload):
    info = helpers.analyzeRequest(baseReq)
    params = info.getParameters()
    for p in params:
        if p.getName() == name:
            newP = helpers.buildParameter(name, payload, p.getType())
            return helpers.updateParameter(baseReq, newP)
    newP = helpers.buildParameter(name, payload, 0)  # URL param
    return helpers.addParameter(baseReq, newP)


# ---------- Risk classification (same heuristics) ----------

def classify(name, location):
    n = (name or "").lower()
    loc = (location or "").lower()
    if "admin" in n or "role" in n or "sudo" in n or "impersonate" in n:
        return "Privilege escalation"
    if n == "id" or n.endswith("id") or "user" in n or "account" in n:
        return "IDOR candidate"
    if "debug" in n or "trace" in n or "featureflag" in n or "beta" in n:
        return "Debug/Feature toggle"
    if "api" in n or "internal" in n or "backup" in n or "legacy" in n:
        return "Hidden/legacy API"
    if "json" in loc:
        return "Mass assignment / JSON"
    return "Interesting parameter"

def refine_attack(current, delta, anomalies):
    if anomalies == 0 or delta < 0.01:
        return current
    if delta > 0.5 and anomalies > 1:
        return current + " (High impact)"
    elif delta > 0.2:
        return current + " (Medium impact)"
    else:
        return current + " (Low impact)"
