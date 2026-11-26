import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * TODO (Stage 1): Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {
        if(!buckets.containsKey(ip)){
            buckets.put(ip,new TokenBucket(bucketCapacity,nowMs));
        }
        else{
            long lastMs = buckets.get(ip).lastMs;
            double elapsedSec = Math.max(0.0,(nowMs - lastMs)/ 1000.0);
            double token = buckets.get(ip).tokens;
            token = Math.min(token + (elapsedSec * refillPerSec), bucketCapacity);
            buckets.get(ip).tokens = token;
            buckets.get(ip).lastMs = nowMs;
        }
        double token = buckets.get(ip).tokens;
        if (token >= 1.0){
            token -= 1.0;
            buckets.get(ip).tokens = token;
            return true;
        }
        return false;
    }

    /*
     * TODO (Stage 2): Authentication and BOLA ownership check.
     * - Return "UNAUTHENTICATED" if token is null, "-", or not in 'tokens'.
     * - Parse path segments after leading '/'. Valid routes start with "users"
     *   or "orders" and have a non-empty second segment (<owner>). Otherwise
     *   return "UNKNOWN_ROUTE".
     * - Fail closed: return "BOLA_FORBIDDEN" unless info.role.equals("admin")
     *   or info.userId.equals(owner).
     * - Return "OK" when authorized.
     */
    public String checkAuthAndBola(String token, String path) {
        if(token==null || token.equals("-") || !tokens.containsKey(token)){
            return "UNAUTHENTICATED";
        }
        String role = tokens.get(token).role;
        String userId = tokens.get(token).userId;
        if(path==null ||!path.startsWith("/")){
            return "UNKNOWN_ROUTE";
        }
        String[] segs = path.substring(1).split("/",-1);
        if(segs.length>=2){
            if(segs[0].equals("users")  || segs[0].equals("orders")){
                if(segs[1].equals("")){
                    return "UNKNOWN_ROUTE";
                }
                if(role.equals("admin")||userId.equals(segs[1])){
                    return "OK";
                }
                else{
                    return "BOLA_FORBIDDEN";
                }
            }
            return "UNKNOWN_ROUTE";
        }
        
        return "UNKNOWN_ROUTE";
    }

    /*
     * TODO (Stage 3): Positive-allowlist schema validation.
     * - For GET: return true only if body is null, empty, or "-".
     * - For POST to "/orders/...": body must contain semicolon-separated
     *   key=value pairs with no duplicate keys and ONLY the keys "item" and
     *   "amount" (both required).
     *   - "item": 1..32 characters, only [A-Za-z0-9_-].
     *   - "amount": integer in [1, 10000].
     * - Any other method, route, or malformed body returns false.
     */
    public boolean validateSchema(String method, String path, String body) {
        if(method.equals("GET")){
            if(body == null || body.isEmpty() || body.equals("-")){
                return true;
            }
        }
        if(method.equals("POST") && path.startsWith("/orders/")){
            if(body == null || body.isEmpty() || body.equals("-")){
                return false;
            }
            String[] pairs = body.split(";",-1);
            Set<String> seen = new HashSet<>();
            for(String pair : pairs){
                int eq = pair.indexOf("=");
                if(eq > 0 && eq < pair.length() -1){
                    String Key = pair.substring(0, eq);
                    String Value = pair.substring(eq+1);
                    if(!Key.equals("item")&& !Key.equals("amount")){
                        return false;
                    }
                    if(!seen.add(Key)){
                        return false;
                    }
                    if(Key.equals("item")){
                        if(Value.length() > 32){
                            return false;
                        }
                        for(int i = 0; i < Value.length(); i++){
                            char c = Value.charAt(i);
                            boolean ok = (c>='a'&& c<='z') ||(c=='_'|| c=='-')||(c>='A'&& c<='Z')||(c>='0'&& c<='9');
                            if(!ok){
                                return false;
                            }
                        }
                    }
                    if(Key.equals("amount")){
                        try{
                            int amount = Integer.parseInt(Value);
                            if(!(amount>=1 && amount<=10000)){
                                return false;
                            }
                        } catch(NumberFormatException e){
                            return false;
                        }
                    }
                }
                else{
                    return false;
                }
            }
            if(seen.size() != 2){
                        return false;
                    }
            return true;
        }
        return false;
    }

    /*
     * TODO (Stage 4): Evaluate the full defense-in-depth pipeline in order:
     * 1. allowRateLimit(req.ip, req.timestampMs) -> false => DENY 429 "RATE_LIMIT"
     * 2. checkAuthAndBola(req.token, req.path):
     *      "UNAUTHENTICATED" => DENY 401 "UNAUTHENTICATED"
     *      any non-"OK"      => DENY 403 <reason>
     * 3. validateSchema(req.method, req.path, req.body) -> false => DENY 400 "SCHEMA_INVALID"
     * 4. Otherwise => ALLOW 200 "OK" with the authenticated user's userId.
     */
    public Main.Decision evaluate(Main.Request req) {
        if(!allowRateLimit(req.ip, req.timestampMs)){
            return new Main.Decision(false ,429 ,"RATE_LIMIT","-");
        }
        
        String Authentication = checkAuthAndBola(req.token, req.path);
        if(Authentication.equals("UNAUTHENTICATED")){
            return new Main.Decision(false ,401 ,"UNAUTHENTICATED","-");
        }
        if(!Authentication.equals("OK")){
            return new Main.Decision(false ,403 ,Authentication,"-");
        }
            
            

        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false ,400 ,"SCHEMA_INVALID","-");
        }
        else{
            return new Main.Decision(true ,200 ,"OK",tokens.get(req.token).userId);
        }
    }
}
