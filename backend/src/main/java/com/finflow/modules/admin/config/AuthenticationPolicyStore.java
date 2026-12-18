package com.finflow.modules.admin.config;

import com.finflow.config.JwtProperties;
import com.finflow.modules.auth.service.AuthenticationPolicyReader;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

@Repository
public class AuthenticationPolicyStore implements AuthenticationPolicyReader {

    static final RowMapper<SavedRow> ROW_MAPPER = (rs, rowNum) -> new SavedRow(
            rs.getInt("session_lifetime_minutes"),
            TwoFactorPolicyMode.valueOf(rs.getString("two_factor_mode")),
            rs.getLong("enforcement_generation"),
            rs.getLong("revision"));

    private final JdbcTemplate jdbc;
    private final JwtProperties jwtProperties;

    public AuthenticationPolicyStore(JdbcTemplate jdbc, JwtProperties jwtProperties) {
        this.jdbc = jdbc;
        this.jwtProperties = jwtProperties;
    }

    @Override
    @Transactional(readOnly = true)
    public EffectivePolicy readPolicy() {
        final Optional<SavedRow> saved;
        try {
            saved = jdbc.query("""
                    SELECT session_lifetime_minutes, two_factor_mode, enforcement_generation, revision
                    FROM admin_authentication_policy
                    WHERE id = 1
                    """, ROW_MAPPER).stream().findFirst();
        } catch (DataAccessException ex) {
            throw new IllegalStateException("Authentication policy store unavailable", ex);
        }
        return saved.map(row -> new EffectivePolicy(
                        true,
                        row.twoFactorMode(),
                        row.sessionLifetimeMinutes(),
                        row.enforcementGeneration(),
                        row.revision()))
                .orElseGet(this::deployedDefault);
    }

    Optional<SavedRow> lockExisting() {
        return jdbc.query("""
                SELECT session_lifetime_minutes, two_factor_mode, enforcement_generation, revision
                FROM admin_authentication_policy
                WHERE id = 1
                FOR UPDATE
                """, ROW_MAPPER).stream().findFirst();
    }

    int insertInitial(int minutes, TwoFactorPolicyMode mode, long generation, UUID actorId) {
        return jdbc.update("""
                INSERT INTO admin_authentication_policy
                    (id, session_lifetime_minutes, two_factor_mode, enforcement_generation, revision, updated_by)
                VALUES (1, ?, ?, ?, 1, ?)
                ON CONFLICT (id) DO NOTHING
                """, ps -> {
            ps.setInt(1, minutes);
            ps.setString(2, mode.name());
            ps.setLong(3, generation);
            ps.setObject(4, actorId);
        });
    }

    int updatePolicy(int minutes, TwoFactorPolicyMode mode, long generation, long nextRevision, UUID actorId, long expectedRevision) {
        return jdbc.update("""
                UPDATE admin_authentication_policy
                SET session_lifetime_minutes = ?,
                    two_factor_mode = ?,
                    enforcement_generation = ?,
                    revision = ?,
                    updated_at = CURRENT_TIMESTAMP,
                    updated_by = ?
                WHERE id = 1 AND revision = ?
                """, ps -> {
            ps.setInt(1, minutes);
            ps.setString(2, mode.name());
            ps.setLong(3, generation);
            ps.setLong(4, nextRevision);
            ps.setObject(5, actorId);
            ps.setLong(6, expectedRevision);
        });
    }

    private EffectivePolicy deployedDefault() {
        long refreshMs = jwtProperties.getRefreshExpirationMs();
        Integer inheritedMinutes = null;
        if (refreshMs > 0 && refreshMs % 60_000L == 0L) {
            long mins = refreshMs / 60_000L;
            if (mins >= 1L && mins <= Integer.MAX_VALUE) {
                inheritedMinutes = (int) mins;
            }
        }
        return new EffectivePolicy(false, TwoFactorPolicyMode.OPTIONAL, inheritedMinutes, 1L, 0L);
    }

    record SavedRow(int sessionLifetimeMinutes,
                    TwoFactorPolicyMode twoFactorMode,
                    long enforcementGeneration,
                    long revision) {}
}
