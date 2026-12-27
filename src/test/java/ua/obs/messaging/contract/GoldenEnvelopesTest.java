package ua.obs.messaging.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The shipped vectors are exactly what this implementation produces, and every vector behaves as recorded.
 * Regenerate deliberately with {@code mvn test -Dgolden.write=true}; a changed file means a changed wire format.
 */
class GoldenEnvelopesTest {
    static final Map<String, String> KEYS = keys();
    static final String WORKFLOW = "01920000-0000-7000-8000-00000000a001";
    static final String COMMAND_ID = "01920000-0000-7000-8000-00000000c001";
    static final String REPLY_ID = "01920000-0000-7000-8000-00000000d001";
    static final String EMPTY_COMMAND_ID = "01920000-0000-7000-8000-00000000c002";

    @Test void shippedVectorsAreReproducedByteForByte() throws Exception {
        String generated = generate();
        Path source = Path.of("src/main/resources" + GoldenEnvelopes.RESOURCE);
        if (Boolean.getBoolean("golden.write")) Files.writeString(source, generated);
        assertThat(Files.readString(source)).isEqualTo(generated);
    }

    @Test void validVectorsDecodeOpenFingerprintAndRoute() {
        var golden = GoldenEnvelopes.load();
        assertThat(golden.protocol()).isEqualTo(Protocol.VERSION);
        assertThat(golden.valid()).hasSizeGreaterThanOrEqualTo(4);
        for (var v : golden.valid()) {
            var envelope = Envelopes.decode(v.envelope());
            assertThat(Envelopes.encode(envelope)).as(v.name()).isEqualTo(v.envelope());
            assertThat(new EnvelopeCipher(v.receiver(), golden.keys()).open(envelope)).as(v.name()).isEqualTo(v.body());
            assertThat(Envelopes.fingerprint(envelope)).as(v.name()).isEqualTo(v.fingerprint());
            assertThat(Protocol.topic(envelope)).as(v.name()).isEqualTo(v.topic());
            assertThat(envelope.workflowId()).as(v.name()).isEqualTo(v.recordKey());
        }
    }

    @Test void invalidVectorsFailAtTheRecordedStageWithTheRecordedCode() {
        var golden = GoldenEnvelopes.load();
        assertThat(golden.invalid()).isNotEmpty();
        for (var v : golden.invalid()) {
            if (v.stage() == GoldenEnvelopes.Stage.DECODE) {
                assertThatThrownBy(() -> Envelopes.decode(v.envelope())).as(v.name()).hasMessage(v.error());
            } else {
                var envelope = Envelopes.decode(v.envelope());
                assertThatThrownBy(() -> new EnvelopeCipher(v.receiver(), v.receiverKeys()).open(envelope)).as(v.name()).hasMessage(v.error());
            }
        }
    }

    private static String generate() throws Exception {
        var coordinator = new EnvelopeCipher(Protocol.COORDINATOR, KEYS);
        var command = coordinator.seal(new Envelope(COMMAND_ID, WORKFLOW, COMMAND_ID, "onboarding", "auth", "AUTH_PROVISION", "COMMAND", ""),
                utf8("golden command body"), nonce(1));
        var success = coordinator.seal(new Envelope(REPLY_ID, WORKFLOW, COMMAND_ID, "auth", "onboarding", "AUTH_PROVISION", "SUCCESS", ""),
                utf8("golden reply body"), nonce(2));
        var rejected = coordinator.seal(new Envelope("01920000-0000-7000-8000-00000000d002", WORKFLOW, COMMAND_ID, "auth", "onboarding",
                "AUTH_PROVISION", "REJECTED", ""), Reply.rejected("ROLE_NOT_ALLOWED").body(), nonce(3));
        var empty = coordinator.seal(new Envelope(EMPTY_COMMAND_ID, WORKFLOW, EMPTY_COMMAND_ID, "onboarding", "corporate", "CORPORATE_CHECK",
                "COMMAND", ""), new byte[0], nonce(4));

        var nodes = JsonNodeFactory.instance;
        ObjectNode root = nodes.objectNode();
        root.put("protocol", Protocol.VERSION);
        root.put("comment", "Test-only keys and identifiers. Regenerate with: mvn test -Dgolden.write=true");
        var keys = root.putObject("keys");
        KEYS.forEach(keys::put);
        var valid = root.putArray("valid");
        valid.add(valid(nodes, "command to participant", command, "auth", utf8("golden command body")));
        valid.add(valid(nodes, "success reply to coordinator", success, "onboarding", utf8("golden reply body")));
        valid.add(valid(nodes, "rejected reply carries a safe code", rejected, "onboarding", utf8("ROLE_NOT_ALLOWED")));
        valid.add(valid(nodes, "command with empty body", empty, "corporate", new byte[0]));

        var invalid = root.putArray("invalid");
        String json = Envelopes.encode(command);
        invalid.add(decodeFails(nodes, "unknown field", json.replace("\"payload\":", "\"unknown\":\"x\",\"payload\":")));
        invalid.add(decodeFails(nodes, "duplicate field", json.replace("\"payload\":", "\"operation\":\"AUTH_PROVISION\",\"payload\":")));
        invalid.add(decodeFails(nodes, "trailing content", json + "{}"));
        invalid.add(decodeFails(nodes, "identifier is not a UUIDv7", json.replace(WORKFLOW, UUID.nameUUIDFromBytes(new byte[] {1}).toString())));
        invalid.add(decodeFails(nodes, "upper-case identifier", json.replace(WORKFLOW, WORKFLOW.toUpperCase())));
        invalid.add(decodeFails(nodes, "command whose commandId differs from messageId",
                Envelopes.encode(new Envelope(COMMAND_ID, WORKFLOW, COMMAND_ID, "onboarding", "auth", "AUTH_PROVISION", "COMMAND",
                        command.payload())).replaceFirst("\"commandId\":\"" + COMMAND_ID, "\"commandId\":\"" + EMPTY_COMMAND_ID)));
        invalid.add(decodeFails(nodes, "reply sent by the coordinator", Envelopes.encode(success).replace("\"source\":\"auth\"", "\"source\":\"onboarding\"")
                .replace("\"target\":\"onboarding\"", "\"target\":\"auth\"")));
        invalid.add(decodeFails(nodes, "unknown outcome", json.replace("\"outcome\":\"COMMAND\"", "\"outcome\":\"CONSUMED\"")));
        invalid.add(openFails(nodes, "operation changed after sealing", json.replace("AUTH_PROVISION", "AUTH_DEPROVISION"), "auth", KEYS));
        invalid.add(openFails(nodes, "workflow changed after sealing", json.replace(WORKFLOW, "01920000-0000-7000-8000-00000000a002"), "auth", KEYS));
        invalid.add(openFails(nodes, "opened with another participant key", json, "auth", Map.of("auth", key(99))));
        return JsonMapper.builder().build().writerWithDefaultPrettyPrinter().writeValueAsString(root) + "\n";
    }

    private static ObjectNode valid(JsonNodeFactory nodes, String name, Envelope envelope, String receiver, byte[] body) {
        var node = nodes.objectNode();
        node.put("name", name);
        node.put("envelope", Envelopes.encode(envelope));
        node.put("receiver", receiver);
        node.put("body", Base64.getEncoder().encodeToString(body));
        node.put("fingerprint", Envelopes.fingerprint(envelope));
        node.put("topic", Protocol.topic(envelope));
        node.put("recordKey", envelope.workflowId());
        return node;
    }

    private static ObjectNode decodeFails(JsonNodeFactory nodes, String name, String envelope) {
        var node = nodes.objectNode();
        node.put("name", name);
        node.put("envelope", envelope);
        node.put("stage", "DECODE");
        node.put("error", "MESSAGING_INVALID_ENVELOPE");
        return node;
    }

    private static ObjectNode openFails(JsonNodeFactory nodes, String name, String envelope, String receiver, Map<String, String> keys) {
        var node = nodes.objectNode();
        node.put("name", name);
        node.put("envelope", envelope);
        node.put("stage", "OPEN");
        node.put("error", "MESSAGING_INVALID_ENCRYPTED_PAYLOAD");
        node.put("receiver", receiver);
        var k = node.putObject("receiverKeys");
        keys.forEach(k::put);
        return node;
    }

    private static Map<String, String> keys() {
        var keys = new LinkedHashMap<String, String>();
        keys.put("auth", key(1));
        keys.put("corporate", key(2));
        return keys;
    }

    /** 32 bytes filled with one value: obviously not a real key. */
    static String key(int fill) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) fill);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static byte[] nonce(int fill) {
        byte[] nonce = new byte[12];
        Arrays.fill(nonce, (byte) fill);
        return nonce;
    }

    private static byte[] utf8(String text) { return text.getBytes(StandardCharsets.UTF_8); }
}
