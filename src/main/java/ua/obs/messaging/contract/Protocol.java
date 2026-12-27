package ua.obs.messaging.contract;

/** V1 names and consumer groups are stable. V2 traffic uses dedicated topics. */
public final class Protocol {
    public static final String VERSION = "OBS-MESSAGING-V1";
    public static final String VERSION_V2 = "OBS-MESSAGING-V2";
    /** The only service that issues commands and receives replies. */
    public static final String COORDINATOR = "onboarding";
    public static final String COMMAND = "COMMAND";
    public static final String SUCCESS = "SUCCESS";
    public static final String REJECTED = "REJECTED";
    public static final String REPLY_TOPIC = "obs.onboarding.replies.v1";
    public static final int MAX_BODY_BYTES = 512 * 1024;
    public static final int MAX_ENVELOPE_BYTES = 1024 * 1024;
    /** 12-byte GCM nonce plus 16-byte tag around the body. */
    public static final int SEAL_OVERHEAD_BYTES = 28;

    private Protocol() { }

    public static String commandTopic(String participant) {
        Envelopes.validateService(participant);
        if (COORDINATOR.equals(participant)) throw new IllegalArgumentException("MESSAGING_INVALID_SERVICE");
        return "obs.onboarding.commands." + participant + ".v1";
    }

    /** Topic a service consumes: its command topic, or the reply topic for the coordinator. */
    public static String receiveTopic(String service) {
        return COORDINATOR.equals(service) ? REPLY_TOPIC : commandTopic(service);
    }

    public static String receiveTopicV2(String service) {
        Envelopes.validateService(service);
        return COORDINATOR.equals(service) ? "obs.onboarding.replies.v2" : "obs.onboarding.commands." + service + ".v2";
    }

    /** Topic an envelope is published to; the Kafka record key is always its workflowId. */
    public static String topic(Envelope envelope) {
        Envelopes.validate(envelope);
        return envelope.payload().startsWith(VERSION_V2 + ".") ? receiveTopicV2(envelope.target()) : receiveTopic(envelope.target());
    }

    public static String consumerGroup(String service) {
        Envelopes.validateService(service);
        return COORDINATOR.equals(service) ? "obs-onboarding-coordinator-v1" : "obs-onboarding-" + service + "-v1";
    }
}
