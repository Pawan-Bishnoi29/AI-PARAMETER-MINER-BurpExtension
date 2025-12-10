package burp;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;

public class BurpExtender implements IBurpExtender, IHttpListener,
        IScannerCheck, ITab {

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;

    // UI
    private JPanel mainPanel;
    private JTable resultTable;
    private ResultTableModel resultModel;
    private JTextArea logArea;
    private JTextField txtMlThreshold;
    private JTextField txtDeltaThreshold;
    private JButton btnScan;
    private JButton btnClear;
    private JButton btnExportCsv;
    private JButton btnExportJson;

    // Async executor to avoid UI freeze
    private ExecutorService executor;

    // ML model + stats
    private ParameterMlModel mlModel;
    private MlStatsStore mlStats;

    // configuration
    private double mlThreshold = 0.6;
    private double deltaThreshold = 0.15; // 15% delta in length as anomaly

    // simple cache to avoid re-processing same parameter in same URL
    private final Set<String> seenParams = Collections.synchronizedSet(new HashSet<String>());

    @Override
    public void registerExtenderCallbacks(IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();
        callbacks.setExtensionName("AI Parameter Miner");
        callbacks.printOutput("AI Parameter Miner loaded.");

        this.executor = Executors.newFixedThreadPool(4);

        // register listeners and scanner
        callbacks.registerHttpListener(this);
        callbacks.registerScannerCheck(this);

        // init ML model + stats
        this.mlStats = new MlStatsStore(callbacks);
        this.mlModel = new ParameterMlModel(mlStats);

        // build GUI on EDT
        SwingUtilities.invokeLater(new Runnable() {
            @Override
            public void run() {
                buildUi();
                callbacks.addSuiteTab(BurpExtender.this);
            }
        });
    }

    // ------------- ITab -------------

    @Override
    public String getTabCaption() {
        return "AI Parameter Miner";
    }

    @Override
    public java.awt.Component getUiComponent() {
        return mainPanel;
    }

    // ------------- UI construction -------------

    private void buildUi() {
        mainPanel = new JPanel(new BorderLayout());

        // Top controls
        JPanel topPanel = new JPanel(new GridBagLayout());
        topPanel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(2, 2, 2, 2);

        int col = 0;
        c.gridx = col++;
        c.gridy = 0;
        topPanel.add(new JLabel("ML confidence \u2265"), c);

        txtMlThreshold = new JTextField(Double.toString(mlThreshold), 4);
        c.gridx = col++;
        topPanel.add(txtMlThreshold, c);

        c.gridx = col++;
        topPanel.add(new JLabel("Response delta \u2265"), c);

        txtDeltaThreshold = new JTextField(Double.toString(deltaThreshold), 4);
        c.gridx = col++;
        topPanel.add(txtDeltaThreshold, c);

        btnScan = new JButton("Scan (Active)");
        btnClear = new JButton("Clear");
        btnExportCsv = new JButton("Export CSV");
        btnExportJson = new JButton("Export JSON");

        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
        btnPanel.add(btnScan);
        btnPanel.add(btnClear);
        btnPanel.add(btnExportCsv);
        btnPanel.add(btnExportJson);

        c.gridx = col++;
        c.weightx = 1.0;
        c.fill = GridBagConstraints.HORIZONTAL;
        topPanel.add(btnPanel, c);

        mainPanel.add(topPanel, BorderLayout.NORTH);

        // center: split with table + logs
        resultModel = new ResultTableModel();
        resultTable = new JTable(resultModel);
        resultTable.setPreferredScrollableViewportSize(new Dimension(800, 200));

        JScrollPane tableScroll = new JScrollPane(resultTable);

        logArea = new JTextArea();
        logArea.setEditable(false);
        JScrollPane logScroll = new JScrollPane(logArea);
        logScroll.setPreferredSize(new Dimension(800, 120));
        logScroll.setBorder(BorderFactory.createTitledBorder("Logs"));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, logScroll);
        split.setResizeWeight(0.7);

        mainPanel.add(split, BorderLayout.CENTER);

        // wire actions
        btnScan.addActionListener(e -> onManualScan());
        btnClear.addActionListener(e -> {
            resultModel.clear();
            log("Results cleared.");
        });
        btnExportCsv.addActionListener(e -> exportResults(false));
        btnExportJson.addActionListener(e -> exportResults(true));
    }

    private void onManualScan() {
        if (!refreshConfigFromUi()) {
            return;
        }
        log("Manual scan triggered. New traffic / active scans will use current thresholds.");
    }

    private boolean refreshConfigFromUi() {
        try {
            mlThreshold = Double.parseDouble(txtMlThreshold.getText().trim());
            deltaThreshold = Double.parseDouble(txtDeltaThreshold.getText().trim());
            if (mlThreshold < 0 || mlThreshold > 1) {
                mlThreshold = 0.6;
            }
            if (deltaThreshold < 0.01 || deltaThreshold > 1) {
                deltaThreshold = 0.15;
            }
            log("Config updated: ML≥" + mlThreshold + ", Delta≥" + deltaThreshold);
            return true;
        } catch (Exception ex) {
            log("Error parsing config fields: " + ex.getMessage());
            return false;
        }
    }

    private void exportResults(boolean json) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(json ? "Export results to JSON" : "Export results to CSV");
        int res = chooser.showSaveDialog(mainPanel);
        if (res != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(file)))) {
            List<ParameterFinding> rows = resultModel.getRows();
            if (json) {
                out.println("[");
                for (int i = 0; i < rows.size(); i++) {
                    ParameterFinding f = rows.get(i);
                    out.print("  {");
                    out.print("\"parameter\":\"" + escapeJson(f.getName()) + "\",");
                    out.print("\"confidence\":" + String.format("%.2f", f.getConfidence()) + ",");
                    out.print("\"responseDelta\":" + String.format("%.2f", f.getResponseDelta()) + ",");
                    out.print("\"location\":\"" + escapeJson(f.getLocation()) + "\",");
                    out.print("\"attackPotential\":\"" + escapeJson(f.getAttackPotential()) + "\",");
                    out.print("\"notes\":\"" + escapeJson(f.getNotes()) + "\"");
                    out.print("}");
                    if (i < rows.size() - 1) {
                        out.println(",");
                    } else {
                        out.println();
                    }
                }
                out.println("]");
            } else {
                out.println("Parameter,Confidence,ResponseDelta,Location,AttackPotential,Notes");
                for (ParameterFinding f : rows) {
                    out.printf("\"%s\",%.2f,%.2f,\"%s\",\"%s\",\"%s\"%n",
                            f.getName().replace("\"", "'"),
                            f.getConfidence(),
                            f.getResponseDelta(),
                            f.getLocation().replace("\"", "'"),
                            f.getAttackPotential().replace("\"", "'"),
                            f.getNotes().replace("\"", "'"));
                }
            }
            log((json ? "JSON" : "CSV") + " exported to " + file.getAbsolutePath());
        } catch (Exception ex) {
            log("Error exporting: " + ex.getMessage());
        }
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }

    private void log(String msg) {
        callbacks.printOutput(msg);
        SwingUtilities.invokeLater(() -> {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    // ------------- IHttpListener (traffic analysis + fuzz trigger) -------------

    @Override
    public void processHttpMessage(int toolFlag, boolean messageIsRequest, IHttpRequestResponse messageInfo) {
        if (!messageIsRequest) {
            return;
        }
        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(messageInfo);
            URL url = reqInfo.getUrl();
            String hostKey = url.getProtocol() + "://" + url.getHost() + ":" + url.getPort();
            byte[] reqBytes = messageInfo.getRequest();
            String reqStr = new String(reqBytes, StandardCharsets.ISO_8859_1);

            Map<String, String> candidates = ParameterExtractor.extractCandidates(helpers, messageInfo, reqStr);
            if (candidates.isEmpty()) {
                return;
            }

            for (String paramName : candidates.keySet()) {
                String cacheKey = hostKey + "|" + paramName;
                if (seenParams.contains(cacheKey)) {
                    continue;
                }
                seenParams.add(cacheKey);
                double score = mlModel.scoreParameter(paramName);
                if (score < mlThreshold) {
                    continue;
                }
                String location = candidates.get(paramName);
                String risk = RiskClassifier.classify(paramName, location);
                ParameterFinding baseFinding = new ParameterFinding(paramName, score, 0.0, location, risk, "Pending fuzz");
                resultModel.addRow(baseFinding);

                executor.submit(() -> {
                    try {
                        performFuzzing(messageInfo, reqInfo, paramName, baseFinding);
                    } catch (Exception ex) {
                        log("Fuzz error for " + paramName + ": " + ex.getMessage());
                    }
                });
            }
        } catch (Exception ex) {
            log("processHttpMessage error: " + ex.getMessage());
        }
    }

    // ------------- Smart fuzzing engine -------------

    private static final List<String> PAYLOADS = Arrays.asList(
            "test123",
            "999999",
            "<>\"'`",
            "true",
            "false",
            "null",
            "undefined",
            "{\"debug\":1}"
    );

    private void performFuzzing(IHttpRequestResponse base, IRequestInfo baseInfo,
                                String paramName, ParameterFinding baseFinding) {

        try {
            if (!refreshConfigFromUi()) {
                // keep previous config if parsing fails
            }
        } catch (Exception ignored) {
        }

        byte[] baseReq = base.getRequest();
        IResponseInfo baseRespInfo = null;
        int baseLen = 0;
        try {
            byte[] baseResp = base.getResponse();
            if (baseResp != null) {
                baseLen = baseResp.length;
                baseRespInfo = helpers.analyzeResponse(baseResp);
            }
        } catch (Exception ignored) {
        }

        int bestDeltaLen = 0;
        StringBuilder notes = new StringBuilder();
        int anomalyCount = 0;

        for (String payload : PAYLOADS) {
            try {
                byte[] modReq = buildRequestWithParam(baseReq, baseInfo, paramName, payload);
                if (modReq == null) {
                    continue;
                }
                IHttpRequestResponse resp = callbacks.makeHttpRequest(
                        base.getHttpService(), modReq);
                byte[] respBytes = resp.getResponse();
                if (respBytes == null) {
                    continue;
                }
                int len = respBytes.length;
                double delta = computeDelta(baseLen, len);
                IResponseInfo ri = helpers.analyzeResponse(respBytes);
                int statusCode = ri.getStatusCode();

                boolean reflect = responseReflects(respBytes, payload);
                if (delta >= deltaThreshold || reflect) {
                    anomalyCount++;
                    if (len > bestDeltaLen) {
                        bestDeltaLen = len;
                    }
                    notes.append("payload=").append(payload)
                            .append(" code=").append(statusCode)
                            .append(" len=").append(len)
                            .append(" delta=").append(String.format("%.2f", delta))
                            .append(" reflect=").append(reflect)
                            .append("; ");
                }
            } catch (Exception ex) {
                log("Error fuzzing " + paramName + " with payload " + payload + ": " + ex.getMessage());
            }
        }

        double usedDelta = anomalyCount == 0 ? 0.0 : computeDelta(baseLen, bestDeltaLen);
        String extraNote = anomalyCount == 0 ? "No significant anomalies." : "Anomalies=" + anomalyCount + ". ";
        baseFinding.setResponseDelta(usedDelta);
        baseFinding.setNotes(extraNote + notes.toString());
        String updatedAttackPotential = RiskClassifier.refineWithDelta(
                baseFinding.getAttackPotential(), usedDelta, anomalyCount);
        baseFinding.setAttackPotential(updatedAttackPotential);

        // self‑learning hook
        if (anomalyCount > 0 && mlStats != null) {
            mlStats.updateFromFinding(paramName, usedDelta, anomalyCount);
        }

        resultModel.fireTableDataChanged();
        log("Fuzzing completed for " + paramName + " – anomalies=" + anomalyCount + ", delta=" + String.format("%.2f", usedDelta));
    }

    private double computeDelta(int baseLen, int newLen) {
        if (baseLen <= 0) return 0.0;
        return Math.abs(newLen - baseLen) / (double) baseLen;
    }

    private boolean responseReflects(byte[] respBytes, String payload) {
        try {
            String s = new String(respBytes, StandardCharsets.ISO_8859_1).toLowerCase();
            String p = payload.toLowerCase();
            return s.contains(p);
        } catch (Exception ex) {
            return false;
        }
    }

    private byte[] buildRequestWithParam(byte[] baseReq, IRequestInfo baseInfo,
                                         String paramName, String payload) {
        try {
            List<IParameter> params = helpers.analyzeRequest(baseReq).getParameters();
            for (IParameter p : params) {
                if (p.getName().equals(paramName)) {
                    IParameter newP = helpers.buildParameter(paramName, payload, p.getType());
                    return helpers.updateParameter(baseReq, newP);
                }
            }

            // if not found, try adding as query parameter
            IParameter newP = helpers.buildParameter(paramName, payload, IParameter.PARAM_URL);
            return helpers.addParameter(baseReq, newP);
        } catch (Exception ex) {
            log("buildRequestWithParam error: " + ex.getMessage());
            return null;
        }
    }

    // ------------- IScannerCheck (passive/active) -------------

    @Override
    public List<IScanIssue> doPassiveScan(IHttpRequestResponse baseRequestResponse) {
        return null;
    }

    @Override
    public List<IScanIssue> doActiveScan(IHttpRequestResponse baseRequestResponse,
                                         IScannerInsertionPoint insertionPoint) {
        return null;
    }

    @Override
    public int consolidateDuplicateIssues(IScanIssue existingIssue, IScanIssue newIssue) {
        return 0;
    }

    // ------------- Inner: Result table model -------------

    static class ParameterFinding {
        private String name;
        private double confidence;
        private double responseDelta;
        private String location;
        private String attackPotential;
        private String notes;

        ParameterFinding(String name, double confidence, double responseDelta,
                         String location, String attackPotential, String notes) {
            this.name = name;
            this.confidence = confidence;
            this.responseDelta = responseDelta;
            this.location = location;
            this.attackPotential = attackPotential;
            this.notes = notes;
        }

        public String getName() { return name; }
        public double getConfidence() { return confidence; }
        public double getResponseDelta() { return responseDelta; }
        public String getLocation() { return location; }
        public String getAttackPotential() { return attackPotential; }
        public String getNotes() { return notes; }

        public void setResponseDelta(double d) { this.responseDelta = d; }
        public void setNotes(String n) { this.notes = n; }
        public void setAttackPotential(String ap) { this.attackPotential = ap; }
    }

    static class ResultTableModel extends AbstractTableModel {
        private final String[] cols = {
                "Parameter", "Confidence", "Response Delta", "Location Found", "Attack Potential", "Notes"
        };
        private final List<ParameterFinding> rows = Collections.synchronizedList(new ArrayList<ParameterFinding>());

        public void addRow(ParameterFinding f) {
            rows.add(f);
            int idx = rows.size() - 1;
            fireTableRowsInserted(idx, idx);
        }

        public void clear() {
            rows.clear();
            fireTableDataChanged();
        }

        public List<ParameterFinding> getRows() {
            return new ArrayList<ParameterFinding>(rows);
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            ParameterFinding f = rows.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return f.getName();
                case 1:
                    return String.format("%.2f", f.getConfidence());
                case 2:
                    return String.format("%.2f", f.getResponseDelta());
                case 3:
                    return f.getLocation();
                case 4:
                    return f.getAttackPotential();
                case 5:
                    return f.getNotes();
                default:
                    return "";
            }
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return false;
        }
    }

    // ------------- Inner: Parameter extractor -------------

    static class ParameterExtractor {

        public static Map<String, String> extractCandidates(IExtensionHelpers helpers,
                                                            IHttpRequestResponse msg,
                                                            String reqStr) {
            Map<String, String> result = new HashMap<>();

            IRequestInfo info = helpers.analyzeRequest(msg);
            List<IParameter> params = info.getParameters();

            for (IParameter p : params) {
                String loc = locationFromType(p.getType());
                result.putIfAbsent(p.getName(), loc);
            }

            try {
                String body = reqStr.substring(info.getBodyOffset());
                parseJsonLike(body, result);
                parseFormLike(body, result);
            } catch (Exception ignored) {
            }

            try {
                byte[] resp = msg.getResponse();
                if (resp != null && resp.length > 0) {
                    String respStr = new String(resp, StandardCharsets.ISO_8859_1);
                    parseHtml(respStr, result);
                    parseJs(respStr, result);
                }
            } catch (Exception ignored) {
            }

            return result;
        }

        private static String locationFromType(byte t) {
            switch (t) {
                case IParameter.PARAM_URL:
                    return "URL query";
                case IParameter.PARAM_BODY:
                    return "Body";
                case IParameter.PARAM_COOKIE:
                    return "Cookie";
                case IParameter.PARAM_XML:
                    return "XML";
                case IParameter.PARAM_MULTIPART_ATTR:
                    return "Multipart";
                default:
                    return "Unknown";
            }
        }

        private static void parseFormLike(String body, Map<String, String> out) {
            if (body == null || body.indexOf('=') < 0) return;
            String[] pairs = body.split("&");
            for (String p : pairs) {
                int idx = p.indexOf('=');
                if (idx <= 0) continue;
                String name = p.substring(0, idx);
                if (!name.isEmpty()) {
                    out.putIfAbsent(name, "Form body");
                }
            }
        }

        private static void parseJsonLike(String body, Map<String, String> out) {
            if (body == null || body.indexOf('{') < 0) return;
            String cleaned = body.replaceAll("[\\{\\}\\[\\]\\s\"]", "");
            String[] parts = cleaned.split(",");
            for (String part : parts) {
                int idx = part.indexOf(':');
                if (idx <= 0) continue;
                String name = part.substring(0, idx);
                if (!name.isEmpty()) {
                    out.putIfAbsent(name, "JSON body");
                }
            }
        }

        private static void parseHtml(String resp, Map<String, String> out) {
            String lower = resp.toLowerCase();
            int idx = 0;
            while (true) {
                idx = lower.indexOf("<input", idx);
                if (idx < 0) break;
                int end = lower.indexOf(">", idx);
                if (end < 0) break;
                String tag = resp.substring(idx, end + 1);
                String name = getAttrValue(tag, "name");
                String type = getAttrValue(tag, "type");
                if (name != null) {
                    String loc = "HTML input";
                    if ("hidden".equalsIgnoreCase(type)) {
                        loc = "Hidden input";
                    }
                    out.putIfAbsent(name, loc);
                }
                idx = end + 1;
            }

            int cidx = 0;
            while (true) {
                cidx = lower.indexOf("<!--", cidx);
                if (cidx < 0) break;
                int cend = lower.indexOf("-->", cidx);
                if (cend < 0) break;
                String comment = resp.substring(cidx + 4, cend);
                for (String token : tokenize(comment)) {
                    if (looksLikeParamName(token)) {
                        out.putIfAbsent(token, "HTML comment");
                    }
                }
                cidx = cend + 3;
            }
        }

        private static void parseJs(String resp, Map<String, String> out) {
            String lower = resp.toLowerCase();
            int idx = 0;
            while (true) {
                idx = lower.indexOf("<script", idx);
                if (idx < 0) break;
                int start = lower.indexOf(">", idx);
                if (start < 0) break;
                int end = lower.indexOf("</script", start);
                if (end < 0) break;
                String js = resp.substring(start + 1, end);
                for (String token : tokenize(js)) {
                    if (looksLikeParamName(token)) {
                        out.putIfAbsent(token, "JS variable/param");
                    }
                }
                idx = end + 8;
            }
        }

        private static String getAttrValue(String tag, String attr) {
            String lower = tag.toLowerCase();
            String key = attr.toLowerCase() + "=";
            int idx = lower.indexOf(key);
            if (idx < 0) return null;
            int start = idx + key.length();
            char quote = tag.charAt(start);
            if (quote == '"' || quote == '\'') {
                int end = tag.indexOf(quote, start + 1);
                if (end > start) {
                    return tag.substring(start + 1, end);
                }
            } else {
                int end = start;
                while (end < tag.length() && !Character.isWhitespace(tag.charAt(end)) && tag.charAt(end) != '>') {
                    end++;
                }
                return tag.substring(start, end);
            }
            return null;
        }

        private static List<String> tokenize(String s) {
            List<String> res = new ArrayList<>();
            StringBuilder cur = new StringBuilder();
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                if (Character.isLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.') {
                    cur.append(ch);
                } else {
                    if (cur.length() > 0) {
                        res.add(cur.toString());
                        cur.setLength(0);
                    }
                }
            }
            if (cur.length() > 0) res.add(cur.toString());
            return res;
        }

        private static boolean looksLikeParamName(String token) {
            if (token.length() < 3 || token.length() > 40) return false;
            if (token.matches("\\d+")) return false;
            if (token.toLowerCase().startsWith("var")) return false;
            return token.matches("[A-Za-z0-9_\\.\\-]+");
        }
    }

    // ------------- Inner: MlStatsStore (self-learning) -------------

    static class MlStatsStore {
        // key: param name (lowercase) -> "count:avgDelta"
        private static final String PREFIX_PARAM = "AIPM_PARAM_";
        // key: ngram token -> "adj"
        private static final String PREFIX_NGRAM = "AIPM_NGRAM_";

        private final IBurpExtenderCallbacks callbacks;

        MlStatsStore(IBurpExtenderCallbacks callbacks) {
            this.callbacks = callbacks;
        }

        void updateFromFinding(String paramName, double delta, int anomalies) {
            if (paramName == null || anomalies <= 0) {
                return;
            }
            String name = paramName.toLowerCase();
            String key = PREFIX_PARAM + name;
            String existing = callbacks.loadExtensionSetting(key);
            int count = 0;
            double avg = 0.0;
            if (existing != null && existing.contains(":")) {
                try {
                    String[] parts = existing.split(":", 2);
                    count = Integer.parseInt(parts[0]);
                    avg = Double.parseDouble(parts[1]);
                } catch (Exception ignored) {
                }
            }
            int newCount = count + 1;
            double newAvg = ((avg * count) + delta) / (double) newCount;
            callbacks.saveExtensionSetting(key, newCount + ":" + newAvg);

            // reward n-grams
            String lower = name;
            String[] tokens = lower.split("[^a-z0-9]+");
            double reward = Math.min(0.05 * anomalies, 0.2);
            for (String t : tokens) {
                if (t.length() < 3) continue;
                String k = PREFIX_NGRAM + t;
                String curStr = callbacks.loadExtensionSetting(k);
                double cur = 0.0;
                if (curStr != null) {
                    try {
                        cur = Double.parseDouble(curStr);
                    } catch (Exception ignored) {
                    }
                }
                cur += reward;
                if (cur > 0.5) cur = 0.5;
                callbacks.saveExtensionSetting(k, Double.toString(cur));
            }
        }

        double getParamBoost(String paramName) {
            if (paramName == null) return 0.0;
            String key = PREFIX_PARAM + paramName.toLowerCase();
            String val = callbacks.loadExtensionSetting(key);
            if (val == null || !val.contains(":")) return 0.0;
            try {
                String[] parts = val.split(":", 2);
                int count = Integer.parseInt(parts[0]);
                double avg = Double.parseDouble(parts[1]);
                double histBoost = Math.min(0.05 * count + avg * 0.1, 0.3);
                return histBoost;
            } catch (Exception e) {
                return 0.0;
            }
        }

        double getDynamicNgramAdj(String token) {
            if (token == null) return 0.0;
            String key = PREFIX_NGRAM + token.toLowerCase();
            String val = callbacks.loadExtensionSetting(key);
            if (val == null) return 0.0;
            try {
                return Double.parseDouble(val);
            } catch (Exception e) {
                return 0.0;
            }
        }
    }

    // ------------- Inner: Simple ML model -------------

    static class ParameterMlModel {

        private final MlStatsStore stats;

        ParameterMlModel(MlStatsStore stats) {
            this.stats = stats;
        }

        // internal dataset of common and interesting parameter names
        private static final String[] COMMON_PARAMS = {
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
        };

        // n-gram base frequencies
        private static final Map<String, Double> NGRAM_WEIGHTS = new HashMap<>();
        static {
            NGRAM_WEIGHTS.put("id", 0.6);
            NGRAM_WEIGHTS.put("user", 0.7);
            NGRAM_WEIGHTS.put("admin", 0.9);
            NGRAM_WEIGHTS.put("debug", 0.9);
            NGRAM_WEIGHTS.put("token", 0.8);
            NGRAM_WEIGHTS.put("auth", 0.8);
            NGRAM_WEIGHTS.put("key", 0.7);
            NGRAM_WEIGHTS.put("session", 0.7);
            NGRAM_WEIGHTS.put("feature", 0.7);
            NGRAM_WEIGHTS.put("flag", 0.6);
            NGRAM_WEIGHTS.put("internal", 0.8);
            NGRAM_WEIGHTS.put("backup", 0.7);
            NGRAM_WEIGHTS.put("old", 0.5);
            NGRAM_WEIGHTS.put("version", 0.6);
            NGRAM_WEIGHTS.put("csrf", 0.9);
            NGRAM_WEIGHTS.put("xsrf", 0.9);
            NGRAM_WEIGHTS.put("limit", 0.5);
            NGRAM_WEIGHTS.put("offset", 0.5);
            NGRAM_WEIGHTS.put("page", 0.4);
            NGRAM_WEIGHTS.put("beta", 0.6);
            NGRAM_WEIGHTS.put("sandbox", 0.5);
            NGRAM_WEIGHTS.put("preview", 0.5);
            NGRAM_WEIGHTS.put("rate", 0.7);
            NGRAM_WEIGHTS.put("impersonate", 0.9);
            NGRAM_WEIGHTS.put("sudo", 0.9);
        }

        public double scoreParameter(String name) {
            if (name == null) return 0.0;
            String n = name.trim();
            if (n.isEmpty()) return 0.0;

            double base = 0.0;

            for (String common : COMMON_PARAMS) {
                String commonLower = common.toLowerCase();
                String lower = n.toLowerCase();
                String clean = lower.replaceAll("[^a-z0-9]", "");
                if (commonLower.equals(lower)) {
                    base = Math.max(base, 1.0);
                } else if (commonLower.equals(clean)) {
                    base = Math.max(base, 0.95);
                } else if (lower.contains(commonLower)) {
                    base = Math.max(base, 0.8);
                }
            }

            String lower = n.toLowerCase();
            double gramScore = 0.0;
            int hits = 0;

            // static base weights
            for (Map.Entry<String, Double> e : NGRAM_WEIGHTS.entrySet()) {
                if (lower.contains(e.getKey())) {
                    gramScore += e.getValue();
                    hits++;
                }
            }

            // dynamic learned weights
            String[] tokens = lower.split("[^a-z0-9]+");
            if (stats != null) {
                for (String t : tokens) {
                    if (t.length() < 3) continue;
                    double adj = stats.getDynamicNgramAdj(t);
                    if (adj > 0) {
                        gramScore += (0.4 + adj);
                        hits++;
                    }
                }
            }

            if (hits > 0) gramScore /= hits;

            double lenPenalty = 0.0;
            if (n.length() > 25) lenPenalty = 0.1;
            if (n.length() > 35) lenPenalty = 0.2;

            double score = base;
            if (score == 0.0) {
                score = gramScore;
            } else if (gramScore > 0) {
                score = (score + gramScore) / 2.0;
            }

            score -= lenPenalty;

            // history boost per-parameter
            if (stats != null) {
                score += stats.getParamBoost(n);
            }

            if (score < 0.0) score = 0.0;
            if (score > 1.0) score = 1.0;
            return score;
        }
    }

    // ------------- Inner: Risk classifier -------------

    static class RiskClassifier {

        public static String classify(String name, String location) {
            String n = name.toLowerCase();
            String loc = location.toLowerCase();
            if (n.contains("admin") || n.contains("role") || n.contains("sudo") || n.contains("impersonate")) {
                return "Privilege escalation";
            }
            if (n.equals("id") || n.endsWith("id") || n.contains("user") || n.contains("account")) {
                return "IDOR candidate";
            }
            if (n.contains("debug") || n.contains("trace") || n.contains("featureflag") || n.contains("beta")) {
                return "Debug/Feature toggle";
            }
            if (n.contains("api") || n.contains("internal") || n.contains("backup") || n.contains("legacy")) {
                return "Hidden/legacy API";
            }
            if (loc.contains("json")) {
                return "Mass assignment / JSON";
            }
            return "Interesting parameter";
        }

        public static String refineWithDelta(String current, double delta, int anomalies) {
            if (anomalies == 0 || delta < 0.01) {
                return current;
            }
            if (delta > 0.5 && anomalies > 1) {
                return current + " (High impact)";
            } else if (delta > 0.2) {
                return current + " (Medium impact)";
            } else {
                return current + " (Low impact)";
            }
        }
    }
}
