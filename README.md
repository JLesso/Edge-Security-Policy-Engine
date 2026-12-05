# Edge API Security Policy Engine

This project is the security check at the edge of an API, kind of like TSA at an airport or a front desk with bodyguards. Every request has to go through it before it gets in. First it limits how many requests each person can send, then it checks if they are allowed in, and then it checks what they are carrying in the request body. The hard part is that the checks have to run in a specific order, and each one has to be exactly right.

Built for CSC 138 (Computer Networks) at Sacramento State, Fall 2026. Plain Java, no libraries.

## How a request flows

Every request goes through three checks in this order. The first check that fails decides the answer.

```mermaid
flowchart TD
    R["Request (ip, token, method, path, body)"] --> A{"1 · Rate limit<br/>per-IP token bucket"}
    A -- "bucket empty" --> D1["DENY 429 RATE_LIMIT"]
    A -- "token used" --> B{"2 · Auth + BOLA"}
    B -- "missing / unknown token" --> D2["DENY 401 UNAUTHENTICATED"]
    B -- "bad route or not the owner" --> D3["DENY 403 UNKNOWN_ROUTE / BOLA_FORBIDDEN"]
    B -- "OK" --> C{"3 · Schema allowlist"}
    C -- "body not on the allowlist" --> D4["DENY 400 SCHEMA_INVALID"]
    C -- "valid" --> OK["ALLOW 200 (with the user's id)"]
```

| Stage | Method | Fails with |
|---|---|---|
| 1. Rate limit | `allowRateLimit(ip, nowMs)` | 429 `RATE_LIMIT` |
| 2. Auth + BOLA | `checkAuthAndBola(token, path)` | 401 `UNAUTHENTICATED`, 403 `UNKNOWN_ROUTE` or `BOLA_FORBIDDEN` |
| 3. Schema | `validateSchema(method, path, body)` | 400 `SCHEMA_INVALID` |
| All passed | `evaluate(req)` | 200 `OK` |

## Why this order

The rate limit goes first because it catches the spammers and bots right away. It's also the simplest check, since it's just a little math, while authentication and BOLA have to look up the token every time. Authentication goes before the schema check because it makes sure the token is actually valid first. Otherwise, people without a valid token could just spam the body and make things more hectic.

## How each check works

**Rate limit (token bucket).** Each IP gets its own bucket, and every request costs 1 token. A new IP starts with a full bucket, and the bucket can only hold up to its capacity. The tokens slowly drip back in at 1 per second, so if the capacity is 10, an empty bucket needs 10 seconds to fill back up. If there's less than 1 token left, the request gets a 429. It works this way so one IP can't just flood the gateway, but a normal person can still send quick bursts.

**Auth + BOLA.** BOLA stands for Broken Object Level Authorization. An API has to ask 2 different questions: who are you, and are you allowed to touch this object? The BOLA bug is when the API only asks the first question and not the second one. That means someone can log in with their own token and still get other people's information. For example, Joe logs in with their token, but then they switch the URL to Mike's profile, and they can see Mike's stuff. So first my code checks authentication (is the token real?), and then it checks if they're allowed to touch that data. An admin gets in no matter what, but for a normal user, the name from their token has to be the same as the name in the URL path. If it isn't, they get a 403 `BOLA_FORBIDDEN`. This is the line that does it (`segs[1]` is the name in the path):

```java
if(role.equals("admin")||userId.equals(segs[1])){
    return "OK";
}
```

**Schema (positive allowlist).** A POST to `/orders/<owner>` has to look exactly like `item=<name>;amount=<number>`. Only those two keys, no duplicates, `item` is 1 to 32 characters from `[A-Za-z0-9_-]`, and `amount` is a whole number from 1 to 10000. A GET has to have no body. I only allow item and amount so nobody can inject anything else into the request. It's basically default deny: nothing is allowed except those two keys.

## What was provided vs. what I wrote

| Provided by the instructor (Prof. Posnett) | Written by me |
|---|---|
| `Main.java`: reads a trace file, calls `evaluate()` on each request, prints ALLOW/DENY lines and the final STATS line | The bodies of the 4 methods in `EdgePolicy.java`: `allowRateLimit`, `checkAuthAndBola`, `validateSchema`, `evaluate` |
| `Makefile` and the 5 test traces in `test_tr/` | |
| The `EdgePolicy.java` skeleton: the fields, `configureBucket`, `registerToken`, and a TODO comment for each method with the required behavior and the check order | |

## Build and run

Needs a JDK (Java 8 or newer).

```sh
cd CN-P4-distrib
javac -Xlint:all -Werror Main.java EdgePolicy.java
java Main test_tr/mixed.trace
```

With `make` installed, `make test` builds and runs all 5 traces. `-Werror` turns any compiler warning into a failed build.

**Trace format** (one line each, `#` starts a comment):

```
BUCKET <capacity> <refill per second>
TOKEN  <token> <userId> <role>
REQ    <timeMs> <ip> <token> <method> <path> [body]
```

## Sample run (`test_tr/mixed.trace`)

The bucket holds 2 tokens. An attacker IP sends 3 bad requests in 20 ms, and then a normal user on another IP sends a valid order:

```
$ java Main test_tr/mixed.trace
DENY req=0 ip=10.0.0.9 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN
DENY req=1 ip=10.0.0.9 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=2 ip=10.0.0.9 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=3 ip=10.0.0.2 user=bob method=POST path=/orders/bob status=200
STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1
```

The attacker's first two requests used up its 2 tokens even though they failed later checks. So the third request got stopped at the rate limit before the gateway looked up the token or read the path.

## How I tested it

| Trace | What it checks | STATS |
|---|---|---|
| `clean.trace` | normal traffic, nothing denied | allowed=5 denied=0 |
| `ratelimit.trace` | the bucket empties and refills | allowed=5 denied=2 rate_limited=2 |
| `bola.trace` | bad tokens, bad routes, other users' data | allowed=2 denied=5 auth_denied=5 |
| `schema.trace` | bad bodies | allowed=1 denied=6 schema_denied=6 |
| `mixed.trace` | all three checks together | allowed=1 denied=3 (1 of each) |

All 5 match the expected output, with zero compiler warnings under `-Xlint:all -Werror`.

**A bug I fixed:** My first version of `validateSchema` returned true when a POST had an empty body. That was backwards, because GET is the one that is supposed to have no body. A POST to `/orders` is placing an order, so it has to have an actual body. So I changed it to return false when a POST body is empty. This bug got caught when I went over my code with Claude, not by the tests. None of the 5 traces sends a POST with an empty body, so the old version would have still passed all 5 of them.

## What I'd improve next

I would make the route check stricter. Right now it only checks the first 2 pieces of the path, so I would keep checking the rest of the route too. I would also write my own test trace with edge cases the given tests don't have, like a POST with nothing after the path, or keys with no values:

```
REQ 1000 10.0.0.1 tok_alice POST /orders/alice
REQ 1010 10.0.0.1 tok_alice POST /orders/alice item=;amount=
```

Both of these should get a 400 `SCHEMA_INVALID`.

## Notes

The check order, reason codes and status codes come from the assignment spec. The code in the 4 methods is mine. I used Claude as a tutor while learning the concepts, and to help me edit this README.
