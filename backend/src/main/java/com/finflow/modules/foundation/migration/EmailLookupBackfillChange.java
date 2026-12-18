package com.finflow.modules.foundation.migration;

import com.finflow.core.crypto.CryptoUtils;
import com.finflow.modules.foundation.service.EmailLookupKey;
import liquibase.change.custom.CustomTaskChange;
import liquibase.change.custom.CustomTaskRollback;
import liquibase.database.Database;
import liquibase.database.jvm.JdbcConnection;
import liquibase.exception.CustomChangeException;
import liquibase.exception.RollbackImpossibleException;
import liquibase.exception.SetupException;
import liquibase.exception.ValidationErrors;
import liquibase.resource.ResourceAccessor;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Liquibase backfill task that preflights canonical email collisions and populates
 * the blind index column from encrypted {@code users.email} records.
 */
public class EmailLookupBackfillChange implements CustomTaskChange, CustomTaskRollback {

    @Override
    public void execute(Database database) throws CustomChangeException {
        if (!(database.getConnection() instanceof JdbcConnection conn)) {
            throw new CustomChangeException("Email lookup backfill requires a JDBC connection");
        }
        try {
            try (Statement lock = conn.createStatement()) {
                lock.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE");
            }

            Map<UUID, String> updates = new HashMap<>();
            Set<String> seenHashes = new HashSet<>();
            try (PreparedStatement select = conn.prepareStatement("SELECT id, email FROM users ORDER BY id");
                 ResultSet rs = select.executeQuery()) {
                while (rs.next()) {
                    UUID id = rs.getObject("id", UUID.class);
                    String encryptedEmail = rs.getString("email");
                    String plaintextEmail = CryptoUtils.decrypt(encryptedEmail);
                    String canonical = EmailLookupKey.normalize(plaintextEmail);
                    if (canonical.isEmpty()) {
                        throw new CustomChangeException("Email index preflight failed: blank email encountered");
                    }
                    String hash = EmailLookupKey.hash(canonical);
                    if (!seenHashes.add(hash)) {
                        throw new CustomChangeException("Email index preflight failed: duplicate normalized email detected");
                    }
                    updates.put(id, hash);
                }
            }

            if (!updates.isEmpty()) {
                try (PreparedStatement update = conn.prepareStatement(
                        "UPDATE users SET email_lookup_hash = ? WHERE id = ?")) {
                    for (var entry : updates.entrySet()) {
                        update.setString(1, entry.getValue());
                        update.setObject(2, entry.getKey());
                        update.addBatch();
                    }
                    update.executeBatch();
                }
            }
        } catch (CustomChangeException e) {
            throw e;
        } catch (Exception e) {
            throw new CustomChangeException("Email index backfill failed: " + e.getMessage(), e);
        }
    }

    @Override
    public void rollback(Database database) throws RollbackImpossibleException {
        if (!(database.getConnection() instanceof JdbcConnection conn)) {
            throw new RollbackImpossibleException("Email lookup rollback requires a JDBC connection");
        }
        try (Statement stmt = conn.createStatement()) {
            stmt.executeUpdate("UPDATE users SET email_lookup_hash = NULL");
        } catch (Exception e) {
            throw new RollbackImpossibleException("Failed to clear email_lookup_hash on rollback", e);
        }
    }

    @Override
    public String getConfirmationMessage() {
        return "Preflighted and backfilled canonical email lookup hashes";
    }

    @Override
    public void setUp() throws SetupException {
    }

    @Override
    public void setFileOpener(ResourceAccessor resourceAccessor) {
    }

    @Override
    public ValidationErrors validate(Database database) {
        return new ValidationErrors();
    }
}
