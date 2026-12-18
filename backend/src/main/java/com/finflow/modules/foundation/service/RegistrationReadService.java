package com.finflow.modules.foundation.service;

import com.finflow.core.crypto.CryptoUtils;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Service
public class RegistrationReadService implements RegistrationReadPort {
    private static final String APPLICANTS = """
            SELECT u.id, u.first_name, u.last_name, u.created_at, u.status FROM users u
            """;
    private static final String PENDING = """
            u.status = 'PENDING_APPROVAL'
            AND EXISTS (SELECT 1 FROM user_roles r WHERE r.user_id = u.id AND r.role_name = 'END_USER')
            """;
    private static final String PAGE_END = " ORDER BY u.created_at, u.id LIMIT :limit";
    private static final RowMapper<Applicant> APPLICANT = (rs, row) -> {
        String status = rs.getString("status");
        boolean deleted = "DELETED".equals(status);
        return new Applicant(rs.getObject("id", UUID.class),
                deleted ? "" : CryptoUtils.decrypt(rs.getString("first_name")),
                deleted ? "" : CryptoUtils.decrypt(rs.getString("last_name")),
                rs.getObject("created_at", OffsetDateTime.class), status);
    };

    private final NamedParameterJdbcTemplate jdbc;

    public RegistrationReadService(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public long countPending() {
        return jdbc.queryForObject("SELECT count(*) FROM users u WHERE " + PENDING, Map.of(), Long.class);
    }

    @Override
    public List<Applicant> listPending(Position after, int limit) {
        String query = APPLICANTS + "WHERE " + PENDING;
        if (after == null) {
            return jdbc.query(query + PAGE_END, Map.of("limit", limit), APPLICANT);
        }
        return jdbc.query(query + " AND (u.created_at, u.id) > (:createdAt, :id)" + PAGE_END,
                Map.of("createdAt", after.createdAt(), "id", after.id(), "limit", limit), APPLICANT);
    }

    @Override
    public Optional<Position> findPosition(UUID id) {
        return jdbc.query("SELECT id, created_at FROM users WHERE id = :id", Map.of("id", id),
                (rs, row) -> new Position(rs.getObject("id", UUID.class),
                        rs.getObject("created_at", OffsetDateTime.class))).stream().findFirst();
    }

    @Override
    public Optional<Applicant> findPending(UUID id) {
        return jdbc.query(APPLICANTS + "WHERE u.id = :id AND " + PENDING, Map.of("id", id), APPLICANT)
                .stream().findFirst();
    }

    @Override
    public Optional<Applicant> findDecidedApplicant(UUID id) {
        return jdbc.query(APPLICANTS + "WHERE u.id = :id", Map.of("id", id), APPLICANT).stream().findFirst();
    }
}
