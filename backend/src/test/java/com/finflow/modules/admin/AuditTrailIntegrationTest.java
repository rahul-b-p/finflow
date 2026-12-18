package com.finflow.modules.admin;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuditTrailIntegrationTest extends AdminFixtures {
    private static final String REVISIONS = "/api/v1/admin/audit/revisions";

    @Autowired private JdbcTemplate jdbc;

    @Test
    void inspectsEveryRegisteredSourceBreaksEqualTimestampTiesAndProtectsLegacyAndDeletedRevisions() throws Exception {
        var superAdmin = superAdmin();
        var applicant = registerApplicant("Legacy", "Target");
        JsonNode pending = ok(mvc.perform(get("/api/v1/admin/registrations")
                .header(AUTHORIZATION, superAdmin.authorization())));
        String regRef = pending.path("items").get(0).path("registrationRef").asText();
        ok(mvc.perform(put("/api/v1/admin/registrations/{ref}/decision", regRef)
                .header(AUTHORIZATION, superAdmin.authorization())
                .contentType(APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("outcome", "APPROVED")))));

        // Seed tied-timestamp revisions across foundation, auth, rbac, and admin sources
        OffsetDateTime tied = OffsetDateTime.of(2026, 7, 1, 12, 30, 0, 0, ZoneOffset.UTC);
        String verifiedActor = "v1:" + "V".repeat(43);
        UUID deletedUserId = UUID.randomUUID();
        UUID federatedId = UUID.randomUUID();
        UUID totpId = UUID.randomUUID();

        // 1. Deleted target in users_aud with NO row in live users table (diff + explicit null + masked PII)
        jdbc.update("""
                INSERT INTO users_aud (id, rev_type, diff_data, modified_by, ip_address, rev_timestamp)
                VALUES (?, 'UPDATE', '{"email":{"old":"[PII_MASKED]","new":"[PII_MASKED]"},"phone":{"old":null,"new":"[PII_MASKED]"},"status":{"old":"ACTIVE","new":"DELETED"}}', ?, '192.0.2.0/24', ?),
                       (?, 'INSERT', '{"email":"raw.secret@example.com","status":"ACTIVE","rawToken":"DO_NOT_EXPOSE"}', 'MIGRATION:v1.0.0', '203.0.113.42', ?),
                       (?, 'UPDATE', 'corrupt-non-json-legacy-payload', ?, 'invalid-ip', ?)
                """,
                deletedUserId, verifiedActor, tied,
                deletedUserId, tied,
                deletedUserId, "550e8400-e29b-41d4-a716-446655440000", tied);

        // 2. Auth sources with tied timestamps
        jdbc.update("""
                INSERT INTO federated_identities_aud (id, rev_type, diff_data, modified_by, ip_address, rev_timestamp)
                VALUES (?, 'INSERT', '{"email":{"old":null,"new":"[PII_MASKED]"},"provider":{"old":null,"new":"GOOGLE"}}', ?, '192.0.2.0/24', ?)
                """, federatedId, verifiedActor, tied);
        jdbc.update("""
                INSERT INTO user_totp_credentials_aud (id, rev_type, diff_data, modified_by, ip_address, rev_timestamp)
                VALUES (?, 'UPDATE', '{"secret":{"old":"[SECRET_MASKED]","new":"[SECRET_MASKED]"},"confirmedAt":{"old":null,"new":"2026-07-01T12:30:00Z"}}', ?, '192.0.2.0/24', ?)
                """, totpId, verifiedActor, tied);

        // 3. RBAC sources (verify e.g. privilege request with tied timestamp)
        jdbc.update("""
                INSERT INTO rbac_requests_aud (entity_id, rev_type, modified_by, diff_data, ip_address, rev_timestamp)
                VALUES (?, 'UPDATE', ?, '{"before":{"status":"REQUESTED"},"after":{"status":"APPROVED"}}'::jsonb, '192.0.2.0/24', ?)
                """, UUID.randomUUID().toString(), verifiedActor, tied);

        // Walk ALL pages of 2026-07-01 with size=2; verify strict non-overlapping complete order
        List<String> seenRefs = new ArrayList<>();
        Set<String> seenEntities = new HashSet<>();
        String cursor = null;
        do {
            var req = get(REVISIONS)
                    .param("from", "2026-07-01").param("to", "2026-07-01").param("size", "2")
                    .header(AUTHORIZATION, superAdmin.authorization());
            if (cursor != null) {
                req.param("cursor", cursor);
            }
            JsonNode page = ok(mvc.perform(req));
            for (JsonNode item : page.path("items")) {
                String ref = item.path("revisionRef").asText();
                assertThat(seenRefs).doesNotContain(ref);
                seenRefs.add(ref);
                seenEntities.add(item.path("module").asText() + ":" + item.path("entityType").asText());
            }
            cursor = page.hasNonNull("nextCursor") ? page.path("nextCursor").asText() : null;
        } while (cursor != null);

        assertThat(seenRefs).hasSize(6);
        assertThat(seenEntities).contains(
                "FOUNDATION:ACCOUNT",
                "AUTH:FEDERATED_IDENTITY",
                "AUTH:TOTP_CREDENTIAL",
                "RBAC:PRIVILEGE_REQUEST");

        // Unverified actorRefs ("MIGRATION:v1.0.0", raw UUID) and unmasked IPs ("203.0.113.42") must NOT leak or match filters
        JsonNode unverifiedLookup = ok(mvc.perform(get(REVISIONS)
                .param("actorRef", "550e8400-e29b-41d4-a716-446655440000")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(unverifiedLookup.path("items")).isEmpty();

        JsonNode unmaskedIpLookup = ok(mvc.perform(get(REVISIONS)
                .param("maskedIp", "203.0.113.42")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(unmaskedIpLookup.path("items")).isEmpty();

        // Inspect all 3 foundation rows to verify DIFF, SNAPSHOT, and METADATA_ONLY contracts + deleted target independence
        JsonNode foundationPage = ok(mvc.perform(get(REVISIONS)
                .param("module", "FOUNDATION").param("entityType", "ACCOUNT")
                .param("from", "2026-07-01").param("to", "2026-07-01")
                .header(AUTHORIZATION, superAdmin.authorization())));
        List<JsonNode> details = new ArrayList<>();
        for (JsonNode item : foundationPage.path("items")) {
            JsonNode detail = ok(mvc.perform(get(REVISIONS + "/{ref}", item.path("revisionRef").asText())
                    .header(AUTHORIZATION, superAdmin.authorization())));
            details.add(detail);
        }
        String combinedJson = json.writeValueAsString(details);
        assertThat(combinedJson).doesNotContain("raw.secret@example.com", "DO_NOT_EXPOSE", "corrupt-non-json",
                "203.0.113.42", "550e8400-e29b-41d4-a716-446655440000", "MIGRATION:v1.0.0", deletedUserId.toString());

        JsonNode diffDetail = details.stream()
                .filter(d -> d.path("capture").asText().equals("DIFF") && d.path("operation").asText().equals("UPDATE"))
                .findFirst().orElseThrow();
        JsonNode phoneChange = changeNamed(diffDetail, "phone");
        assertThat(phoneChange.path("before").path("state").asText()).isEqualTo("VALUE");
        assertThat(phoneChange.path("before").has("displayValue")).isTrue();
        assertThat(phoneChange.path("before").path("displayValue").isNull()).isTrue();
        assertThat(phoneChange.path("after").path("state").asText()).isEqualTo("MASKED");
        assertThat(phoneChange.path("after").has("displayValue")).isFalse();

        JsonNode snapshotDetail = details.stream()
                .filter(d -> d.path("capture").asText().equals("SNAPSHOT"))
                .findFirst().orElseThrow();
        assertThat(snapshotDetail.hasNonNull("actorRef")).isFalse();
        assertThat(snapshotDetail.hasNonNull("maskedIp")).isFalse();
        JsonNode legacyEmail = changeNamed(snapshotDetail, "email");
        assertThat(legacyEmail.path("before").path("state").asText()).isEqualTo("NOT_APPLICABLE");
        assertThat(legacyEmail.path("after").path("state").asText()).isEqualTo("MASKED");
        assertThat(legacyEmail.path("after").has("displayValue")).isFalse();
        assertThat(snapshotDetail.path("changes")).extracting(c -> c.path("field").asText()).doesNotContain("rawToken");

        JsonNode metadataOnlyDetail = details.stream()
                .filter(d -> d.path("capture").asText().equals("METADATA_ONLY"))
                .findFirst().orElseThrow();
        assertThat(metadataOnlyDetail.path("changes")).isEmpty();
        assertThat(metadataOnlyDetail.hasNonNull("actorRef")).isFalse();
        assertThat(metadataOnlyDetail.hasNonNull("maskedIp")).isFalse();

        // Check real registration decision & lifecycle action sources emitted during approve()
        JsonNode adminRevisions = ok(mvc.perform(get(REVISIONS)
                .param("module", "ADMIN").param("entityType", "REGISTRATION_DECISION")
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(adminRevisions.path("items")).isNotEmpty();
        JsonNode regDetail = ok(mvc.perform(get(REVISIONS + "/{ref}",
                adminRevisions.path("items").get(0).path("revisionRef").asText())
                .header(AUTHORIZATION, superAdmin.authorization())));
        assertThat(regDetail.path("capture").asText()).isEqualTo("DIFF");
        JsonNode outcomeChange = changeNamed(regDetail, "outcome");
        assertThat(outcomeChange.path("before").path("state").asText()).isEqualTo("NOT_APPLICABLE");
        assertThat(outcomeChange.path("after").path("state").asText()).isEqualTo("VALUE");
        assertThat(outcomeChange.path("after").path("displayValue").asText()).isEqualTo("APPROVED");

        // Auth TOTP verified explicit-null old value
        JsonNode totpPage = ok(mvc.perform(get(REVISIONS)
                .param("module", "AUTH").param("entityType", "TOTP_CREDENTIAL")
                .param("from", "2026-07-01").param("to", "2026-07-01")
                .header(AUTHORIZATION, superAdmin.authorization())));
        JsonNode totpDetail = ok(mvc.perform(get(REVISIONS + "/{ref}",
                totpPage.path("items").get(0).path("revisionRef").asText())
                .header(AUTHORIZATION, superAdmin.authorization())));
        JsonNode confirmedAt = changeNamed(totpDetail, "confirmedAt");
        assertThat(confirmedAt.path("before").path("state").asText()).isEqualTo("VALUE");
        assertThat(confirmedAt.path("before").path("displayValue").isNull()).isTrue();
        assertThat(confirmedAt.path("after").path("displayValue").asText()).isEqualTo("2026-07-01T12:30:00Z");
    }

    private static JsonNode changeNamed(JsonNode detail, String field) {
        for (JsonNode change : detail.path("changes")) {
            if (field.equals(change.path("field").asText())) {
                return change;
            }
        }
        throw new AssertionError("Missing field change: " + field);
    }

    private JsonNode ok(ResultActions actions) throws Exception {
        String body = actions.andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }
}
