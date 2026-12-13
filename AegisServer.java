package com.aegis;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-dependency Java 21 HTTP + REST Server for AEGIS Cyber Defence Portal.
 * Serves static HTML/CSS/JS/3D assets and exposes /api/health & /api/analyze endpoints.
 */
public class AegisServer {

    private static final int PORT = 8080;
    private static Path webRoot;
    private static final List<String> AUDIT_LOG = new CopyOnWriteArrayList<>();

    private record Rule(String id, String name, Pattern pattern, int weight, String explanation) {}

    private static final List<Rule> RULES = List.of(
        new Rule("R-URGENCY", "Urgency / Panic Trigger",
            Pattern.compile("\\b(urgent|immediately|suspended|blocked|within\\s+\\d+\\s*(hours?|hrs?|minutes?)|final\\s+warning|action\\s+required)\\b", Pattern.CASE_INSENSITIVE),
            26, "Attackers create artificial time pressure to rush victims into bypassing verification."),
        new Rule("R-CREDENTIAL", "Credential / KYC / OTP Solicitation",
            Pattern.compile("\\b(kyc|otp|pin|cvv|password|verify\\s+(your\\s+)?account|update\\s+pan|aadhaar|ssn|login\\s+now)\\b", Pattern.CASE_INSENSITIVE),
            28, "Legitimate institutions never ask for OTPs, PINs, or urgent credential re-entry via unsolicited links."),
        new Rule("R-PRIZE", "Financial Bait / Refund / Lottery",
            Pattern.compile("\\b(won|lottery|cashback|prize|refund\\s+pending|claim\\s+now|bonus|free\\s+gift)\\b", Pattern.CASE_INSENSITIVE),
            22, "Unsolicited rewards or fake refund alerts frequently lure users into approve-to-pay traps."),
        new Rule("R-SHORTLINK", "Shortened / Obfuscated URL",
            Pattern.compile("(https?://)?(bit\\.ly|tinyurl\\.com|t\\.co|rb\\.gy|is\\.gd|cutt\\.ly|goo\\.gl)/\\S+", Pattern.CASE_INSENSITIVE),
            24, "URL shorteners conceal the real destination domain from inspection."),
        new Rule("R-REMOTE", "Remote Access / Screen-Share Tool",
            Pattern.compile("\\b(anydesk|teamviewer|quicksupport|rustdesk|screen\\s*share)\\b", Pattern.CASE_INSENSITIVE),
            32, "Scammers request remote access apps to steal banking sessions or OTPs live.")
    );

    private static final Map<String, String> MIME_TYPES = Map.ofEntries(
        Map.entry(".html", "text/html; charset=utf-8"),
        Map.entry(".css", "text/css; charset=utf-8"),
        Map.entry(".js", "application/javascript; charset=utf-8"),
        Map.entry(".json", "application/json; charset=utf-8"),
        Map.entry(".jpg", "image/jpeg"),
        Map.entry(".jpeg", "image/jpeg"),
        Map.entry(".png", "image/png"),
        Map.entry(".svg", "image/svg+xml")
    );

    public static void main(String[] args) throws IOException {
        webRoot = resolveWebRoot(args);
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.createContext("/api/health", AegisServer::handleHealth);
        server.createContext("/api/analyze", AegisServer::handleAnalyze);
        server.createContext("/", AegisServer::handleStatic);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("AEGIS Java 21 Server running on http://localhost:" + PORT);
        System.out.println("Serving static root: " + webRoot.toAbsolutePath());
    }

    private static Path resolveWebRoot(String[] args) {
        if (args.length > 0) return Paths.get(args[0]).normalize();
        Path cwd = Paths.get("").toAbsolutePath();
        if (Files.exists(cwd.resolve("index.html"))) return cwd;
        Path parent = cwd.getParent();
        if (parent != null && Files.exists(parent.resolve("index.html"))) return parent;
        return cwd;
    }

    private static void handleHealth(HttpExchange ex) throws IOException {
        String json = "{\"status\":\"ok\",\"runtime\":\"Java 21 Engine\",\"auditCount\":" + AUDIT_LOG.size() + "}";
        sendJson(ex, 200, json);
    }

    private static void handleAnalyze(HttpExchange ex) throws IOException {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String body = readBody(ex.getRequestBody());
        String text = extractJsonField(body, "text");
        String channel = extractJsonField(body, "channel");
        String engine = extractJsonField(body, "engine");
        if (channel.isEmpty()) channel = "SMS / WhatsApp";
        if (engine.isEmpty()) engine = "hybrid";

        int score = 0;
        List<String> indicatorJsons = new ArrayList<>();
        for (Rule rule : RULES) {
            Matcher m = rule.pattern().matcher(text);
            List<String> hits = new ArrayList<>();
            while (m.find() && hits.size() < 4) {
                String hit = m.group().trim();
                if (!hits.contains(hit)) hits.add(hit);
            }
            if (!hits.isEmpty()) {
                score += rule.weight();
                String severity = rule.weight() >= 28 ? "HIGH" : "MEDIUM";
                indicatorJsons.add(String.format(
                    "{\"id\":\"%s\",\"title\":\"%s\",\"severity\":\"%s\",\"weight\":%d,\"matched\":\"%s\",\"explanation\":\"%s\"}",
                    rule.id(), escapeJson(rule.name()), severity, rule.weight(),
                    escapeJson(String.join(", ", hits)), escapeJson(rule.explanation())
                ));
            }
        }

        score = Math.min(100, score);
        String riskLevel = score >= 55 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
        String verdict = score >= 55 ? "FLAGGED_HIGH_RISK" : score >= 25 ? "FLAGGED_SUSPICIOUS" : "SAFE";

        boolean officialDomain = Pattern.compile("https://([a-z0-9-]+\\.)*(gov\\.in|edu|ac\\.in|sbi\\.co\\.in|hdfcbank\\.com|icicibank\\.com|microsoft\\.com)\\b", Pattern.CASE_INSENSITIVE)
            .matcher(text).find();
        boolean warnsNoOtp = Pattern.compile("never\\s+(shares?|asks?\\s+for)\\s+(otp|pin|password)", Pattern.CASE_INSENSITIVE)
            .matcher(text).find();
        boolean fpHint = "hybrid".equalsIgnoreCase(engine) && (officialDomain || warnsNoOtp);

        String ibmNote = fpHint
            ? "Java + IBM Context Signal: Verified institutional domain or anti-fraud disclaimer detected; high chance of FALSE POSITIVE — human review recommended."
            : (score >= 45 ? "Java + IBM Context Signal: High coercive urgency detected." : "Java + IBM Context Signal: Low social-engineering pressure.");

        AUDIT_LOG.add("Analyzed " + channel + " -> " + verdict + " (" + score + ")");

        String json = String.format(
            "{\"score\":%d,\"riskLevel\":\"%s\",\"automatedVerdict\":\"%s\",\"channel\":\"%s\",\"engine\":\"%s\",\"falsePositiveHint\":%s,\"ibmNluNote\":\"%s\",\"indicators\":[%s]}",
            score, riskLevel, verdict, escapeJson(channel), escapeJson(engine),
            fpHint, escapeJson(ibmNote), String.join(",", indicatorJsons)
        );
        sendJson(ex, 200, json);
    }

    private static void handleStatic(HttpExchange ex) throws IOException {
        String reqPath = ex.getRequestURI().getPath();
        if ("/".equals(reqPath)) reqPath = "/index.html";
        Path resolved = webRoot.resolve(reqPath.substring(1)).normalize();
        if (!resolved.startsWith(webRoot) || !Files.exists(resolved) || Files.isDirectory(resolved)) {
            byte[] notFound = "404 Not Found".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(404, notFound.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(notFound); }
            return;
        }
        String fileName = resolved.getFileName().toString().toLowerCase();
        String mime = "application/octet-stream";
        int dot = fileName.lastIndexOf('.');
        if (dot >= 0) mime = MIME_TYPES.getOrDefault(fileName.substring(dot), mime);

        byte[] data = Files.readAllBytes(resolved);
        ex.getResponseHeaders().set("Content-Type", mime);
        ex.sendResponseHeaders(200, data.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(data); }
    }

    private static String readBody(InputStream is) throws IOException {
        return new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }

    private static String extractJsonField(String json, String field) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher m = p.matcher(json);
        if (!m.find()) return "";
        return m.group(1)
            .replace("\\\"", "\"")
            .replace("\\n", "\n")
            .replace("\\\\", "\\");
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "");
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }
}
