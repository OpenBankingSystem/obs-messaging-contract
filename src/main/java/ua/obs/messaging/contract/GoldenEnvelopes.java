package ua.obs.messaging.contract;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reference vectors of protocol v1, shipped as {@code obs/messaging/contract/v1/golden-envelopes.json}. Each implementation
 * proves in its own tests that it decodes, opens, fingerprints and routes every valid vector exactly as recorded and refuses
 * every invalid one at the recorded stage with the recorded code. The keys are test-only and never valid anywhere else.
 */
public final class GoldenEnvelopes {
    public static final String RESOURCE = "/obs/messaging/contract/v1/golden-envelopes.json";

    public enum Stage { DECODE, OPEN }

    /** {@code receiver} opens the envelope with {@link #keys()}; topic and record key are where it is published. */
    public record Valid(String name, String envelope, String receiver, byte[] body, String fingerprint, String topic, String recordKey) { }

    /** {@code receiver} and {@code receiverKeys} are set for OPEN-stage vectors only. */
    public record Invalid(String name, String envelope, Stage stage, String error, String receiver, Map<String, String> receiverKeys) { }

    private final String protocol;
    private final Map<String, String> keys;
    private final List<Valid> valid;
    private final List<Invalid> invalid;

    private GoldenEnvelopes(String protocol, Map<String, String> keys, List<Valid> valid, List<Invalid> invalid) {
        this.protocol = protocol;
        this.keys = Map.copyOf(keys);
        this.valid = List.copyOf(valid);
        this.invalid = List.copyOf(invalid);
    }

    public static GoldenEnvelopes load() {
        try (InputStream input = GoldenEnvelopes.class.getResourceAsStream(RESOURCE)) {
            if (input == null) throw new IllegalStateException("MESSAGING_GOLDEN_VECTORS_MISSING");
            JsonNode root = JsonMapper.builder().build().readTree(input);
            var keys = strings(root.get("keys"));
            var valid = new ArrayList<Valid>();
            for (JsonNode v : root.get("valid").values())
                valid.add(new Valid(v.get("name").stringValue(), v.get("envelope").stringValue(), v.get("receiver").stringValue(),
                        Base64.getDecoder().decode(v.get("body").stringValue()), v.get("fingerprint").stringValue(),
                        v.get("topic").stringValue(), v.get("recordKey").stringValue()));
            var invalid = new ArrayList<Invalid>();
            for (JsonNode v : root.get("invalid").values())
                invalid.add(new Invalid(v.get("name").stringValue(), v.get("envelope").stringValue(), Stage.valueOf(v.get("stage").stringValue()),
                        v.get("error").stringValue(), v.has("receiver") ? v.get("receiver").stringValue() : null,
                        v.has("receiverKeys") ? strings(v.get("receiverKeys")) : Map.of()));
            return new GoldenEnvelopes(root.get("protocol").stringValue(), keys, valid, invalid);
        } catch (IOException ex) { throw new IllegalStateException("MESSAGING_GOLDEN_VECTORS_UNREADABLE", ex); }
    }

    public String protocol() { return protocol; }
    /** Test-only participant keys (base64, 32 bytes) the valid vectors were sealed with. */
    public Map<String, String> keys() { return keys; }
    public List<Valid> valid() { return valid; }
    public List<Invalid> invalid() { return invalid; }

    private static Map<String, String> strings(JsonNode node) {
        var map = new LinkedHashMap<String, String>();
        node.properties().forEach(e -> map.put(e.getKey(), e.getValue().stringValue()));
        return map;
    }
}
