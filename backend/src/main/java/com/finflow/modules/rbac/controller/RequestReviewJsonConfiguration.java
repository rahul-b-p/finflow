package com.finflow.modules.rbac.controller;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;
import com.finflow.modules.rbac.generated.dto.DecisionAction;
import com.finflow.modules.rbac.generated.dto.QueueItem;
import com.finflow.modules.rbac.generated.dto.ReviewDecision;
import com.finflow.modules.rbac.generated.dto.ReviewDetail;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;
import java.time.OffsetDateTime;

@Configuration(proxyBeanMethods = false)
class RequestReviewJsonConfiguration {
    @Bean
    Jackson2ObjectMapperBuilderCustomizer requestReviewJson() {
        return builder -> builder.mixIn(QueueItem.class, SummaryJson.class)
                .mixIn(ReviewDetail.class, SummaryJson.class)
                .mixIn(ReviewDecision.class, DecisionJson.class);
    }

    interface SummaryJson {
        @JsonInclude(JsonInclude.Include.NON_NULL)
        OffsetDateTime getDecidedAt();
    }

    @JsonDeserialize(using = DecisionDeserializer.class)
    interface DecisionJson {}

    static class DecisionDeserializer extends StdDeserializer<ReviewDecision> {
        DecisionDeserializer() {
            super(ReviewDecision.class);
        }

        @Override
        public ReviewDecision deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            JsonNode body = parser.getCodec().readTree(parser);
            if (body.isObject() && body.size() == 1 && body.path("decision").isTextual()) {
                return switch (body.get("decision").textValue()) {
                    case "APPROVE" -> new ReviewDecision(DecisionAction.APPROVE);
                    case "REJECT" -> new ReviewDecision(DecisionAction.REJECT);
                    default -> context.reportInputMismatch(ReviewDecision.class, "Expected APPROVE or REJECT");
                };
            }
            return context.reportInputMismatch(ReviewDecision.class, "Expected only the decision string field");
        }
    }
}
