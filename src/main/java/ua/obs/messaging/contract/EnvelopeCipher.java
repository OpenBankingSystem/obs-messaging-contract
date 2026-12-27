package ua.obs.messaging.contract;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Seals and opens envelopes for one service. A command is encrypted with the target participant's key, a reply with the
 * replying participant's key: the coordinator holds every participant key, a participant only its own. The AAD binds
 * all identifiers, routing, operation and outcome, so changing any of them fails authentication.
 */
public final class EnvelopeCipher {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final String service;
    private record KeyRef(String peer, EnvelopeProtection protection) { }
    private final Map<KeyRef, SecretKeySpec> keys = new HashMap<>();
    private final Map<String, EnvelopeProtection> writers = new HashMap<>();

    /** Only the algorithm and id are published. Secrets are Base64 of 32 independent random bytes. */
    public record Key(String algorithm, String secret) {
        @Override public String toString() { return "Key[algorithm=" + algorithm + ", secret=REDACTED]"; }
    }

    /** Missing active id stages V2 reads while continuing V1 writes. */
    public record KeyRing(String active, Map<String, Key> keys) { }

    public EnvelopeCipher(String service, Map<String, String> keys) {
        this(service, keys, Map.of());
    }

    public EnvelopeCipher(String service, Map<String, String> legacy, Map<String, KeyRing> rings) {
        Envelopes.validateService(service);
        this.service = service;
        legacy.forEach((peer, encoded) -> {
            Envelopes.validateService(peer);
            // Spring applications may declare an empty V1 placeholder after retirement.
            if ("".equals(encoded) && rings.containsKey(peer)) return;
            keys.put(new KeyRef(peer, EnvelopeProtection.V1), aesKey(encoded));
            writers.put(peer, EnvelopeProtection.V1);
        });
        var distinct = new HashSet<>(keys.values());
        rings.forEach((peer, ring) -> {
            Envelopes.validateService(peer);
            if (Protocol.COORDINATOR.equals(peer) || (!Protocol.COORDINATOR.equals(service) && !peer.equals(service))
                    || ring == null || ring.keys() == null || ring.keys().isEmpty())
                throw new IllegalArgumentException("MESSAGING_INVALID_KEY_RING");
            ring.keys().forEach((kid, entry) -> {
                if (kid == null || entry == null) throw new IllegalArgumentException("MESSAGING_INVALID_KEY_RING");
                var protection = new EnvelopeProtection(entry.algorithm(), kid);
                var key = aesKey(entry.secret());
                if (!distinct.add(key)) throw new IllegalArgumentException("MESSAGING_REUSED_KEY");
                keys.put(new KeyRef(peer, protection), key);
                if (kid.equals(ring.active())) writers.put(peer, protection);
            });
            if (ring.active() == null ? !writers.containsKey(peer) : !ring.keys().containsKey(ring.active()))
                throw new IllegalArgumentException("MESSAGING_MISSING_ACTIVE_KEY");
        });
        if (writers.isEmpty() || (!Protocol.COORDINATOR.equals(service) && !writers.containsKey(service)))
            throw new IllegalArgumentException("MESSAGING_MISSING_PARTICIPANT_KEY");
    }

    private static SecretKeySpec aesKey(String encoded) {
        try {
            var bytes = Base64.getDecoder().decode(encoded);
            if (bytes.length != 32) throw new IllegalArgumentException();
            return new SecretKeySpec(bytes, "AES");
        } catch (IllegalArgumentException | NullPointerException ex) {
            throw new IllegalArgumentException("MESSAGING_INVALID_KEY");
        }
    }

    public String service() { return service; }

    public Envelope createCommand(UUID workflow, String target, String operation, byte[] body) {
        return createCommand(workflow, target, operation, ignored -> body);
    }

    /** The body factory receives the generated command id, so a domain idempotency key can equal it. */
    public Envelope createCommand(UUID workflow, String target, String operation, Function<String, byte[]> bodyFactory) {
        if (!Protocol.COORDINATOR.equals(service)) throw new IllegalStateException("MESSAGING_COMMAND_REQUIRES_COORDINATOR");
        var id = Envelopes.newId().toString();
        return seal(new Envelope(id, workflow.toString(), id, Protocol.COORDINATOR, target, operation, Protocol.COMMAND, ""),
                bodyFactory.apply(id), randomNonce());
    }

    /** {@code replyId} must be allocated once per received command and reused for every re-send of the reply. */
    public Envelope createReply(Envelope command, UUID replyId, Reply reply) {
        Envelopes.validate(command);
        if (!command.outcome().equals(Protocol.COMMAND) || !command.target().equals(service))
            throw new IllegalArgumentException("MESSAGING_INVALID_REPLY");
        return seal(new Envelope(replyId.toString(), command.workflowId(), command.commandId(), service, Protocol.COORDINATOR,
                command.operation(), reply.outcome(), ""), reply.body(), randomNonce());
    }

    public byte[] open(Envelope envelope) {
        Envelopes.validateRouting(envelope);
        try {
            var protection = EnvelopeProtection.parse(envelope.payload());
            String encoded = envelope.payload().substring(protection.header().length());
            byte[] packed = Base64.getDecoder().decode(encoded);
            if (protection.kid() != null && !Base64.getEncoder().encodeToString(packed).equals(encoded))
                throw new GeneralSecurityException();
            if (packed.length < Protocol.SEAL_OVERHEAD_BYTES || packed.length > Protocol.MAX_BODY_BYTES + Protocol.SEAL_OVERHEAD_BYTES)
                throw new GeneralSecurityException();
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(envelope, protection), new GCMParameterSpec(128, packed, 0, 12));
            cipher.updateAAD(aad(envelope, protection));
            return cipher.doFinal(packed, 12, packed.length - 12);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new IllegalArgumentException("MESSAGING_INVALID_ENCRYPTED_PAYLOAD");
        }
    }

    /** Deterministic sealing with a given nonce; only for producing reference vectors, never for real traffic. */
    Envelope seal(Envelope envelope, byte[] body, byte[] nonce) {
        Envelopes.validateRouting(envelope);
        Objects.requireNonNull(body);
        if (body.length > Protocol.MAX_BODY_BYTES) throw new IllegalArgumentException("MESSAGING_BODY_TOO_LARGE");
        var protection = writers.get(peer(envelope));
        if (protection == null) throw new IllegalArgumentException("MESSAGING_UNKNOWN_KEY");
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(envelope, protection), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(aad(envelope, protection));
            byte[] ciphertext = cipher.doFinal(body);
            byte[] packed = ByteBuffer.allocate(nonce.length + ciphertext.length).put(nonce).put(ciphertext).array();
            return new Envelope(envelope.messageId(), envelope.workflowId(), envelope.commandId(), envelope.source(), envelope.target(),
                    envelope.operation(), envelope.outcome(), protection.header() + Base64.getEncoder().encodeToString(packed));
        } catch (GeneralSecurityException ex) { throw new IllegalStateException("MESSAGING_ENCRYPTION_FAILED"); }
    }

    private static byte[] randomNonce() {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        return nonce;
    }

    private static String peer(Envelope envelope) {
        return envelope.outcome().equals(Protocol.COMMAND) ? envelope.target() : envelope.source();
    }

    private SecretKeySpec key(Envelope envelope, EnvelopeProtection protection) {
        var key = keys.get(new KeyRef(peer(envelope), protection));
        if (key == null) throw new IllegalArgumentException("MESSAGING_UNKNOWN_KEY");
        return key;
    }

    private static byte[] aad(Envelope m, EnvelopeProtection protection) {
        String context = protection.kid() == null ? Protocol.VERSION
                : String.join("\n", Protocol.VERSION_V2, protection.algorithm(), protection.kid());
        return String.join("\n", context, m.messageId(), m.workflowId(), m.commandId(), m.source(), m.target(), m.operation(),
                m.outcome()).getBytes(StandardCharsets.UTF_8);
    }
}
