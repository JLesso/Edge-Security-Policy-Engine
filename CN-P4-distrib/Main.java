import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class Main {

    public static final class Request {
        public final int seq;
        public final long timestampMs;
        public final String ip;
        public final String token;
        public final String method;
        public final String path;
        public final String body;

        public Request(int seq, long timestampMs, String ip, String token,
                       String method, String path, String body) {
            this.seq = seq;
            this.timestampMs = timestampMs;
            this.ip = ip;
            this.token = token;
            this.method = method;
            this.path = path;
            this.body = body;
        }
    }

    public static final class Decision {
        public final boolean allowed;
        public final int statusCode;
        public final String reason;
        public final String userId;

        public Decision(boolean allowed, int statusCode, String reason, String userId) {
            this.allowed = allowed;
            this.statusCode = statusCode;
            this.reason = reason;
            this.userId = userId;
        }
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("Usage: java Main <trace_file>");
            System.exit(2);
        }

        EdgePolicy policy = new EdgePolicy();
        List<Request> requests = new ArrayList<>();

        try (BufferedReader br = new BufferedReader(new FileReader(args[0]))) {
            String line;
            int seq = 0;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\\s+");
                switch (parts[0]) {
                    case "BUCKET":
                        if (parts.length != 3) {
                            System.err.println("Invalid BUCKET line: " + line);
                            System.exit(2);
                        }
                        policy.configureBucket(
                            Integer.parseInt(parts[1]),
                            Double.parseDouble(parts[2])
                        );
                        break;
                    case "TOKEN":
                        if (parts.length != 4) {
                            System.err.println("Invalid TOKEN line: " + line);
                            System.exit(2);
                        }
                        policy.registerToken(parts[1], parts[2], parts[3]);
                        break;
                    case "REQ":
                        if (parts.length < 6 || parts.length > 7) {
                            System.err.println("Invalid REQ line: " + line);
                            System.exit(2);
                        }
                        String body = (parts.length == 7) ? parts[6] : "-";
                        requests.add(new Request(
                            seq++,
                            Long.parseLong(parts[1]),
                            parts[2],
                            parts[3],
                            parts[4],
                            parts[5],
                            body
                        ));
                        break;
                    default:
                        System.err.println("Unknown directive: " + parts[0]);
                        System.exit(2);
                }
            }
        } catch (IOException | NumberFormatException e) {
            System.err.println("Main: failed to read trace '" + args[0] + "': " + e.getMessage());
            System.exit(2);
        }

        int total = 0;
        int allowed = 0;
        int denied = 0;
        int rateLimited = 0;
        int authDenied = 0;
        int schemaDenied = 0;

        for (Request req : requests) {
            Decision d = policy.evaluate(req);
            if (d == null) {
                System.err.println("TODO EdgePolicy.java: evaluate() returned null");
                System.exit(1);
            }
            total++;
            if (d.allowed) {
                allowed++;
                System.out.printf("ALLOW req=%d ip=%s user=%s method=%s path=%s status=%d%n",
                    req.seq, req.ip, d.userId, req.method, req.path, d.statusCode);
            } else {
                denied++;
                if (d.statusCode == 429) {
                    rateLimited++;
                } else if (d.statusCode == 401 || d.statusCode == 403) {
                    authDenied++;
                } else if (d.statusCode == 400) {
                    schemaDenied++;
                }
                System.out.printf("DENY req=%d ip=%s method=%s path=%s status=%d reason=%s%n",
                    req.seq, req.ip, req.method, req.path, d.statusCode, d.reason);
            }
        }

        System.out.printf(
            "STATS total=%d allowed=%d denied=%d rate_limited=%d auth_denied=%d schema_denied=%d%n",
            total, allowed, denied, rateLimited, authDenied, schemaDenied);
    }
}
