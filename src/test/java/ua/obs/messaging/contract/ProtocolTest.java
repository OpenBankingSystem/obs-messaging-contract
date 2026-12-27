package ua.obs.messaging.contract;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ProtocolTest {
    static final Map<String, String> KEYS = Map.of("auth", GoldenEnvelopesTest.key(1), "corporate", GoldenEnvelopesTest.key(2));

    @Test void commandAndStableReplyRoundTripWithoutExposingTheBody() {
        var coordinator = new EnvelopeCipher("onboarding", KEYS);
        var participant = new EnvelopeCipher("auth", Map.of("auth", KEYS.get("auth")));
        var command = coordinator.createCommand(Envelopes.newId(), "auth", "AUTH_PROVISION",
                id -> ("activation-secret/" + id).getBytes(StandardCharsets.UTF_8));
        assertThat(command.commandId()).isEqualTo(command.messageId());
        assertThat(Envelopes.encode(command)).doesNotContain("activation-secret");
        assertThat(new String(participant.open(command), StandardCharsets.UTF_8)).endsWith(command.commandId());
        var replyId = Envelopes.newId();
        var reply = participant.createReply(command, replyId, Reply.success("result".getBytes(StandardCharsets.UTF_8)));
        assertThat(reply.messageId()).isEqualTo(replyId.toString());
        assertThat(coordinator.open(Envelopes.decode(Envelopes.encode(reply)))).isEqualTo("result".getBytes(StandardCharsets.UTF_8));
        assertThat(reply.toString()).doesNotContain(reply.payload());
    }

    @Test void participantsCannotIssueCommandsOrReplyToOthers() {
        var participant = new EnvelopeCipher("auth", Map.of("auth", KEYS.get("auth")));
        assertThatThrownBy(() -> participant.createCommand(Envelopes.newId(), "corporate", "X", new byte[0]))
                .hasMessage("MESSAGING_COMMAND_REQUIRES_COORDINATOR");
        var command = new EnvelopeCipher("onboarding", KEYS).createCommand(Envelopes.newId(), "corporate", "X", new byte[0]);
        assertThatThrownBy(() -> participant.createReply(command, Envelopes.newId(), Reply.success(new byte[0])))
                .hasMessage("MESSAGING_INVALID_REPLY");
        assertThatThrownBy(() -> new EnvelopeCipher("auth", Map.of("corporate", KEYS.get("corporate"))))
                .hasMessage("MESSAGING_MISSING_PARTICIPANT_KEY");
    }

    @Test void topicsGroupsAndSafeCodes() {
        assertThat(Protocol.receiveTopic("auth")).isEqualTo("obs.onboarding.commands.auth.v1");
        assertThat(Protocol.receiveTopic("onboarding")).isEqualTo("obs.onboarding.replies.v1");
        assertThat(Protocol.consumerGroup("rules")).isEqualTo("obs-onboarding-rules-v1");
        assertThat(Protocol.consumerGroup("onboarding")).isEqualTo("obs-onboarding-coordinator-v1");
        assertThatThrownBy(() -> Protocol.commandTopic("onboarding")).hasMessage("MESSAGING_INVALID_SERVICE");
        assertThatThrownBy(() -> Reply.rejected("email user@example.test")).hasMessage("MESSAGING_UNSAFE_REJECTION_CODE");
        assertThatThrownBy(() -> new EnvelopeCipher("onboarding", KEYS).createCommand(Envelopes.newId(), "auth", "X",
                new byte[Protocol.MAX_BODY_BYTES + 1])).hasMessage("MESSAGING_BODY_TOO_LARGE");
    }
}
