package ua.obs.messaging.contract;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

/** A participant's answer: SUCCESS with an opaque body, or REJECTED with a safe UPPER_SNAKE_CASE code as its body. */
public final class Reply {
    private final String outcome;
    private final byte[] body;

    private Reply(String outcome, byte[] body) {
        this.outcome = outcome;
        this.body = Objects.requireNonNull(body).clone();
        if (body.length > Protocol.MAX_BODY_BYTES) throw new IllegalArgumentException("MESSAGING_BODY_TOO_LARGE");
    }

    public static Reply success(byte[] body) { return new Reply(Protocol.SUCCESS, body); }

    /** A permanent domain decision. The code is visible to the coordinator, so it must not carry personal data. */
    public static Reply rejected(String safeCode) {
        if (safeCode == null || !safeCode.matches("[A-Z][A-Z0-9_]{0,127}")) throw new IllegalArgumentException("MESSAGING_UNSAFE_REJECTION_CODE");
        return new Reply(Protocol.REJECTED, safeCode.getBytes(StandardCharsets.UTF_8));
    }

    public String outcome() { return outcome; }
    public byte[] body() { return body.clone(); }
    @Override public String toString() { return "Reply[outcome=" + outcome + ", body=REDACTED]"; }
}
