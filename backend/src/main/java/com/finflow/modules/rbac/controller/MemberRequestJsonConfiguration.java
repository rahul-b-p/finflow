package com.finflow.modules.rbac.controller;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;
import com.finflow.modules.rbac.generated.dto.CreateRequest;
import com.finflow.modules.rbac.generated.dto.RequestSummary;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;
import java.time.OffsetDateTime;

@Configuration(proxyBeanMethods = false)
class MemberRequestJsonConfiguration {
    @Bean
    Jackson2ObjectMapperBuilderCustomizer memberRequestJson() {
        return builder -> builder.mixIn(RequestSummary.class, SummaryJson.class)
                .mixIn(CreateRequest.class, CreateJson.class);
    }

    interface SummaryJson {
        @JsonInclude(JsonInclude.Include.NON_NULL)
        OffsetDateTime getDecidedAt();
    }

    @JsonDeserialize(using = CreateDeserializer.class)
    interface CreateJson {}

    // Enforce the closed request schema without changing Jackson's behavior for other modules.
    static class CreateDeserializer extends StdDeserializer<CreateRequest> {
        CreateDeserializer() {
            super(CreateRequest.class);
        }

        @Override
        public CreateRequest deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            JsonNode body = parser.getCodec().readTree(parser);
            if (!body.isObject() || body.size() != 2 || !body.path("privilege").isTextual() || !body.path("reason").isTextual()) {
                return context.reportInputMismatch(CreateRequest.class, "Expected only privilege and reason string fields");
            }
            return new CreateRequest(body.get("privilege").textValue(), body.get("reason").textValue());
        }
    }
}
