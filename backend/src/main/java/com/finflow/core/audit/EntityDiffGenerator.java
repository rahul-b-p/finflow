package com.finflow.core.audit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.Map;
import java.util.Locale;

@Component
public class EntityDiffGenerator {

    private static final Logger log = LoggerFactory.getLogger(EntityDiffGenerator.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    public Map<String, Object> generateInsertDiff(Object entity) {
        Map<String, Object> diff = new HashMap<>();
        if (entity == null) {
            return diff;
        }

        Field[] fields = entity.getClass().getDeclaredFields();
        for (Field field : fields) {
            field.setAccessible(true);
            try {
                String fieldName = field.getName();
                Object value = field.get(entity);
                if (value != null) {
                    Object sanitizedValue = sanitizeValue(fieldName, value);
                    Map<String, Object> change = new HashMap<>();
                    change.put("old", null);
                    change.put("new", sanitizedValue);
                    diff.put(fieldName, change);
                }
            } catch (IllegalAccessException e) {
                log.warn("Failed to access field: {}", field.getName(), e);
            }
        }
        return diff;
    }

    public String toJsonString(Map<String, Object> diff) {
        try {
            return OBJECT_MAPPER.writeValueAsString(diff);
        } catch (JsonProcessingException e) {
            log.error("Failed to serialize diff map to JSON", e);
            return "{}";
        }
    }

    private Object sanitizeValue(String fieldName, Object value) {
        String lower = fieldName.toLowerCase(Locale.ROOT).replace("_", "");
        if (lower.contains("password")) {
            return "[PASSWORD_MASKED]";
        }
        if (lower.contains("secret")) {
            return "[SECRET_MASKED]";
        }
        if (lower.equals("userid") || lower.equals("providersubjectid") || lower.contains("email") || lower.contains("phone") || lower.contains("name")) {
            return "[PII_MASKED]";
        }
        return value;
    }
}
