package ua.obs.messaging.contract;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Strict JSON form, validation and identity of envelopes. Every failure is an IllegalArgumentException with a stable code. */
public final class Envelopes {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private Envelopes() { }

    public static String encode(Envelope envelope) {
        validate(envelope);
        var encoded = JSON.writeValueAsString(envelope);
        if (encoded.getBytes(StandardCharsets.UTF_8).length > Protocol.MAX_ENVELOPE_BYTES)
            throw new IllegalArgumentException("MESSAGING_ENVELOPE_TOO_LARGE");
        return encoded;
    }

    /** Rejects unknown or duplicate fields, trailing content and oversize input before validating routing. */
    public static Envelope decode(String encoded) {
        if (encoded == null || encoded.length() > Protocol.MAX_ENVELOPE_BYTES
                || encoded.getBytes(StandardCharsets.UTF_8).length > Protocol.MAX_ENVELOPE_BYTES)
            throw new IllegalArgumentException("MESSAGING_INVALID_ENVELOPE");
        try {
            var result = JSON.readValue(encoded, Envelope.class);
            validate(result);
            return result;
        } catch (RuntimeException ex) { throw new IllegalArgumentException("MESSAGING_INVALID_ENVELOPE"); }
    }

    /** SHA-256 hex of the canonical encoding; one message id may only ever carry one fingerprint. */
    public static String fingerprint(Envelope envelope) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(encode(envelope).getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException ex) { throw new IllegalStateException("MESSAGING_FINGERPRINT_FAILED"); }
    }

    public static void validate(Envelope envelope) {
        validateRouting(envelope);
        EnvelopeProtection.parse(envelope.payload());
    }

    /** Commands go from the coordinator to one participant with commandId == messageId; replies go back with a new id. */
    static void validateRouting(Envelope m) {
        if (m == null) throw new IllegalArgumentException("MESSAGING_INVALID_ENVELOPE");
        validateUuid(m.messageId()); validateUuid(m.workflowId()); validateUuid(m.commandId());
        validateService(m.source()); validateService(m.target());
        if (m.operation() == null || !m.operation().matches("[A-Za-z][A-Za-z0-9._-]{0,127}"))
            throw new IllegalArgumentException("MESSAGING_INVALID_OPERATION");
        if (Protocol.COMMAND.equals(m.outcome())) {
            if (!m.source().equals(Protocol.COORDINATOR) || m.target().equals(Protocol.COORDINATOR) || !m.commandId().equals(m.messageId()))
                throw new IllegalArgumentException("MESSAGING_INVALID_COMMAND_ROUTING");
        } else if (Protocol.SUCCESS.equals(m.outcome()) || Protocol.REJECTED.equals(m.outcome())) {
            if (m.source().equals(Protocol.COORDINATOR) || !m.target().equals(Protocol.COORDINATOR) || m.messageId().equals(m.commandId()))
                throw new IllegalArgumentException("MESSAGING_INVALID_REPLY_ROUTING");
        } else throw new IllegalArgumentException("MESSAGING_INVALID_OUTCOME");
    }

    public static void validateService(String service) {
        if (service == null || !service.matches("[a-z][a-z0-9-]{0,62}")) throw new IllegalArgumentException("MESSAGING_INVALID_SERVICE");
    }

    /** Canonical lower-case UUIDv7 only. */
    public static UUID validateUuid(String value) {
        try {
            var id = UUID.fromString(value);
            if (id.version() != 7 || id.variant() != 2 || !id.toString().equals(value)) throw new IllegalArgumentException();
            return id;
        } catch (RuntimeException ex) { throw new IllegalArgumentException("MESSAGING_INVALID_UUID"); }
    }

    public static UUID newId() {
        long millis = Instant.now().toEpochMilli();
        return new UUID((millis << 16) | 0x7000L | (RANDOM.nextInt(4096)),
                (RANDOM.nextLong() & 0x3fffffffffffffffL) | 0x8000000000000000L);
    }
}
