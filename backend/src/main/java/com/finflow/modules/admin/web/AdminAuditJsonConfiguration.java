package com.finflow.modules.admin.web;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;
import com.finflow.modules.admin.generated.dto.AuditDetail;
import com.finflow.modules.admin.generated.dto.AuditPage;
import com.finflow.modules.admin.generated.dto.AuditSummary;
import com.finflow.modules.admin.generated.dto.FieldValue;
import com.finflow.modules.admin.generated.dto.FieldValue.StateEnum;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;

@Configuration(proxyBeanMethods = false)
class AdminAuditJsonConfiguration {

    @Bean
    Jackson2ObjectMapperBuilderCustomizer adminAuditJson() {
        return builder -> builder
                .mixIn(FieldValue.class, FieldValueJson.class)
                .mixIn(AuditSummary.class, NonNullFieldsJson.class)
                .mixIn(AuditPage.class, NonNullFieldsJson.class)
                .mixIn(AuditDetail.class, NonNullFieldsJson.class);
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    interface NonNullFieldsJson {}

    @JsonSerialize(using = FieldValueSerializer.class)
    interface FieldValueJson {}

    static class FieldValueSerializer extends StdSerializer<FieldValue> {
        FieldValueSerializer() {
            super(FieldValue.class);
        }

        @Override
        public void serialize(FieldValue value, JsonGenerator gen, SerializerProvider provider) throws IOException {
            gen.writeStartObject();
            gen.writeStringField("state", value.getState().getValue());
            // Preserve explicit null only for recorded VALUE entries; omit displayValue for all other states.
            if (value.getState() == StateEnum.VALUE) {
                if (value.getDisplayValue() == null) {
                    gen.writeNullField("displayValue");
                } else {
                    gen.writeStringField("displayValue", value.getDisplayValue());
                }
            }
            gen.writeEndObject();
        }
    }
}
