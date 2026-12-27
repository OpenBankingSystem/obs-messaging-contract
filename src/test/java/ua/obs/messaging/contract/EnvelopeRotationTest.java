package ua.obs.messaging.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static ua.obs.messaging.contract.GoldenEnvelopesTest.key;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import ua.obs.messaging.contract.EnvelopeCipher.Key;
import ua.obs.messaging.contract.EnvelopeCipher.KeyRing;

class EnvelopeRotationTest {
    private static final Map<String,String> LEGACY = Map.of("auth", key(1), "corporate", key(2));
    private static final Key FIRST = new Key("A256GCM", key(3));
    private static final Key NEXT = new Key("A256GCM", key(4));
    private static final Map<String,Key> BOTH = Map.of("jan", FIRST, "feb", NEXT);
    private static final byte[] BODY = {1, 2, 3};

    @Test void stageReadersThenRotatePerPeerWithoutChangingStoredFingerprints() {
        var legacy = new EnvelopeCipher("onboarding", LEGACY);
        var staged = new EnvelopeCipher("auth", Map.of("auth", key(1)), ring(null, BOTH));
        var jan = new EnvelopeCipher("onboarding", LEGACY, ring("jan", BOTH));
        var feb = new EnvelopeCipher("auth", Map.of("auth", key(1)), ring("feb", BOTH));
        var previous = command(legacy);
        var current = command(jan);
        var stored = Envelopes.encode(current);
        var fingerprint = Envelopes.fingerprint(current);
        assertThat(Protocol.topic(previous)).isEqualTo("obs.onboarding.commands.auth.v1");
        assertThat(Protocol.topic(current)).isEqualTo("obs.onboarding.commands.auth.v2");
        assertThat(Protocol.topic(jan.createCommand(Envelopes.newId(), "corporate", "X", BODY))).endsWith(".v1");
        assertThat(staged.open(current)).isEqualTo(BODY);
        assertThat(feb.open(previous)).isEqualTo(BODY);
        assertThat(feb.open(Envelopes.decode(stored))).isEqualTo(BODY);
        assertThat(Envelopes.fingerprint(Envelopes.decode(stored))).isEqualTo(fingerprint);
        var oldReply = staged.createReply(previous, Envelopes.newId(), Reply.success(BODY));
        assertThat(Protocol.topic(oldReply)).isEqualTo("obs.onboarding.replies.v1");
        var reply = feb.createReply(current, Envelopes.newId(), Reply.success(BODY));
        assertThat(Protocol.topic(reply)).isEqualTo("obs.onboarding.replies.v2");
        assertThat(reply.payload()).startsWith("OBS-MESSAGING-V2.A256GCM.feb.");
        assertThat(jan.open(reply)).isEqualTo(BODY);
        var retired = new EnvelopeCipher("auth", Map.of("auth", ""), ring("feb", Map.of("feb", NEXT)));
        reject(retired, previous);
        reject(retired, current);
        reject(legacy, current);
    }

    @Test void headerIsAuthenticatedEvenWithSameKeyUnderAnIncorrectIdOrLegacyConfig() {
        var message = command(new EnvelopeCipher("onboarding", LEGACY, ring("jan", BOTH)));
        var encoded = Envelopes.encode(message);
        var mislabeled = new EnvelopeCipher("auth", Map.of(), ring("feb", Map.of("feb", FIRST)));
        reject(mislabeled, Envelopes.decode(encoded.replace(".jan.", ".feb.")));
        var sameMaterial = new EnvelopeCipher("auth", Map.of("auth", FIRST.secret()));
        reject(sameMaterial, Envelopes.decode(encoded.replace("OBS-MESSAGING-V2.A256GCM.jan.", "")));
        for (String prefix : List.of("OBS-MESSAGING-V3.A256GCM.jan.", "OBS-MESSAGING-V2.none.jan.",
                "OBS-MESSAGING-V2.A256GCM..", "OBS-MESSAGING-V2.A256GCM.bad/id.", "OBS-MESSAGING-V2.")) {
            assertThatThrownBy(() -> Envelopes.decode(encoded.replace("OBS-MESSAGING-V2.A256GCM.jan.", prefix)))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test void keyMaterialAndPolicyMustBeUnambiguousAndNeverPrinted() {
        assertThat(BOTH.toString()).doesNotContain(FIRST.secret(), NEXT.secret());
        for (var invalid : List.of(ring("absent", BOTH), ring("jan", Map.of("jan", new Key("AES", key(4)))),
                ring("jan", Map.of("jan", new Key("A256GCM", key(1)))),
                ring("jan", Map.of("jan", new Key("A256GCM", "not-a-secret"))),
                ring("jan", Map.of("jan", FIRST, "feb", FIRST)), ring("oops.kid", Map.of("oops.kid", FIRST)))) {
            assertThatThrownBy(() -> new EnvelopeCipher("onboarding", LEGACY, invalid))
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> new EnvelopeCipher("auth", Map.of(), ring(null, BOTH)))
                .hasMessage("MESSAGING_MISSING_ACTIVE_KEY");
        assertThatThrownBy(() -> new EnvelopeCipher("corporate", LEGACY, ring("jan", BOTH)))
                .hasMessage("MESSAGING_INVALID_KEY_RING");
    }

    @Test void largestBodyFitsV2AtMaximumKidLength() {
        String id = "a".repeat(64);
        var cipher = new EnvelopeCipher("onboarding", Map.of(), ring(id, Map.of(id, FIRST)));
        var max = cipher.createCommand(Envelopes.newId(), "auth", "X", new byte[Protocol.MAX_BODY_BYTES]);
        assertThat(cipher.open(Envelopes.decode(Envelopes.encode(max)))).hasSize(Protocol.MAX_BODY_BYTES);
    }

    private static Map<String,KeyRing> ring(String active, Map<String,Key> entries) {
        return Map.of("auth", new KeyRing(active, entries));
    }

    private static Envelope command(EnvelopeCipher cipher) {
        return cipher.createCommand(Envelopes.newId(), "auth", "PROVISION", BODY);
    }

    private static void reject(EnvelopeCipher cipher, Envelope message) {
        assertThatThrownBy(() -> cipher.open(message)).hasMessage("MESSAGING_INVALID_ENCRYPTED_PAYLOAD");
    }
}
