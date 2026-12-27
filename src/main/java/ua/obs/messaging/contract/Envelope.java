package ua.obs.messaging.contract;

/**
 * The record carried by Kafka, serialized as a JSON object with exactly these fields in this order.
 * The payload carries a sealed body, with an authenticated algorithm and key id prefix for V2.
 */
public record Envelope(String messageId, String workflowId, String commandId, String source, String target, String operation,
        String outcome, String payload) {
    @Override public String toString() {
        return "Envelope[id=" + messageId + ", source=" + source + ", target=" + target + ", payload=REDACTED]";
    }
}
