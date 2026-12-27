package ua.obs.messaging.contract;

import java.util.regex.Pattern;

/** A bare Base64 V1 payload cannot contain dots. The V2 header is also part of the AEAD context. */
record EnvelopeProtection(String algorithm, String kid) {
    static final EnvelopeProtection V1 = new EnvelopeProtection(null, null);
    private static final Pattern KEY_ID = Pattern.compile("[a-z0-9][a-z0-9-]{0,63}");
    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/]+={0,2}");
    private static final int MAX_BASE64 = ((Protocol.MAX_BODY_BYTES + Protocol.SEAL_OVERHEAD_BYTES + 2) / 3) * 4;

    EnvelopeProtection {
        if (algorithm != null || kid != null) {
            if (!"A256GCM".equals(algorithm) || kid == null || !KEY_ID.matcher(kid).matches())
                throw new IllegalArgumentException("MESSAGING_INVALID_PROTECTION");
        }
    }

    String header() {
        return kid == null ? "" : Protocol.VERSION_V2 + "." + algorithm + "." + kid + ".";
    }

    static EnvelopeProtection parse(String payload) {
        if (payload == null || payload.length() > MAX_BASE64 + 128)
            throw new IllegalArgumentException("MESSAGING_INVALID_ENCRYPTED_PAYLOAD");
        EnvelopeProtection protection = V1;
        int offset = 0;
        if (payload.startsWith(Protocol.VERSION_V2 + ".")) {
            int start = Protocol.VERSION_V2.length() + 1;
            int separator = payload.indexOf('.', start);
            int end = payload.indexOf('.', separator + 1);
            if (separator < start || end <= separator || end > 128)
                throw new IllegalArgumentException("MESSAGING_INVALID_ENCRYPTED_PAYLOAD");
            protection = new EnvelopeProtection(payload.substring(start, separator), payload.substring(separator + 1, end));
            offset = end + 1;
        }
        int length = payload.length() - offset;
        if (length < 40 || length > MAX_BASE64 || !BASE64.matcher(payload).region(offset, payload.length()).matches())
            throw new IllegalArgumentException("MESSAGING_INVALID_ENCRYPTED_PAYLOAD");
        return protection;
    }
}
