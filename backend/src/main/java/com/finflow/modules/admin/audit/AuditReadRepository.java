package com.finflow.modules.admin.audit;

import com.finflow.core.audit.AuditCoverageRegistry;
import com.finflow.core.audit.ModuleAuditCoverage.AuditedTable;
import com.finflow.modules.admin.audit.AuditProjection.SourceTemplate;
import com.finflow.modules.admin.generated.dto.AuditOperation;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Repository
public class AuditReadRepository {

    private static final Comparator<AuditRow> DESCENDING_KEYSET = Comparator
            .comparing(AuditRow::occurredAt)
            .thenComparingInt(row -> row.source().ordinal())
            .thenComparingLong(AuditRow::auditId)
            .reversed();

    private final JdbcTemplate jdbc;
    private final List<SourceTemplate> activeSources;
    private final Map<Integer, SourceTemplate> byOrdinal;
    private final Map<String, List<SourceTemplate>> byModule;

    public AuditReadRepository(AuditCoverageRegistry coverageRegistry, JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        List<SourceTemplate> sources = new ArrayList<>();
        Map<Integer, SourceTemplate> ordinalMap = new LinkedHashMap<>();
        Map<String, List<SourceTemplate>> moduleMap = new LinkedHashMap<>();
        for (AuditedTable registered : coverageRegistry.allTables()) {
            SourceTemplate template = AuditProjection.resolveTemplate(registered);
            if (ordinalMap.putIfAbsent(template.ordinal(), template) != null) {
                throw new IllegalStateException("Duplicate audit source ordinal: " + template.ordinal());
            }
            sources.add(template);
            moduleMap.computeIfAbsent(template.module(), unused -> new ArrayList<>()).add(template);
        }
        sources.sort(Comparator.comparingInt(SourceTemplate::ordinal));
        this.activeSources = List.copyOf(sources);
        this.byOrdinal = Map.copyOf(ordinalMap);
        Map<String, List<SourceTemplate>> frozenByModule = new LinkedHashMap<>();
        moduleMap.forEach((mod, list) -> frozenByModule.put(mod, List.copyOf(list)));
        this.byModule = Map.copyOf(frozenByModule);
    }

    public List<SourceTemplate> activeSources() {
        return activeSources;
    }

    public Map<String, List<SourceTemplate>> sourcesByModule() {
        return byModule;
    }

    public Optional<SourceTemplate> findByOrdinal(int ordinal) {
        return Optional.ofNullable(byOrdinal.get(ordinal));
    }

    public Optional<SourceTemplate> findActiveSource(String module, String entityType) {
        if (module == null || entityType == null) {
            return Optional.empty();
        }
        List<SourceTemplate> list = byModule.get(module);
        if (list == null) {
            return Optional.empty();
        }
        return list.stream().filter(s -> s.entityType().equals(entityType)).findFirst();
    }

    public boolean hasModule(String module) {
        return byModule.containsKey(module);
    }

    public PageResult search(AuditFilter filter, CursorAnchor cursor, int size) {
        List<SourceTemplate> targets;
        if (filter.entityType() != null) {
            targets = findActiveSource(filter.module(), filter.entityType()).map(List::of).orElse(List.of());
        } else if (filter.module() != null) {
            targets = byModule.getOrDefault(filter.module(), List.of());
        } else {
            targets = activeSources;
        }
        if (targets.isEmpty()) {
            return new PageResult(List.of(), Optional.empty());
        }

        List<AuditRow> collected = new ArrayList<>();
        int fetchLimit = size + 1;
        for (SourceTemplate source : targets) {
            collected.addAll(querySingleSource(source, filter, cursor, fetchLimit));
        }
        collected.sort(DESCENDING_KEYSET);
        if (collected.size() <= size) {
            return new PageResult(List.copyOf(collected), Optional.empty());
        }
        List<AuditRow> items = List.copyOf(collected.subList(0, size));
        AuditRow last = items.get(size - 1);
        return new PageResult(items, Optional.of(new CursorAnchor(last.source().ordinal(), last.occurredAt(), last.auditId())));
    }

    public Optional<AuditDetailRow> findDetail(SourceTemplate source, long auditId) {
        String sql = "SELECT audit_id, " + source.keyColumn() + "::text AS entity_key, rev_type, rev_timestamp, "
                + "modified_by, ip_address, diff_data::text AS raw_diff "
                + "FROM " + source.shadowTable() + " WHERE audit_id = ?";
        RowMapper<AuditDetailRow> mapper = (rs, rowNum) -> new AuditDetailRow(
                new AuditRow(
                        source,
                        rs.getLong("audit_id"),
                        rs.getString("entity_key"),
                        AuditOperation.fromValue(rs.getString("rev_type")),
                        rs.getObject("rev_timestamp", OffsetDateTime.class).toInstant(),
                        rs.getString("modified_by"),
                        rs.getString("ip_address")),
                rs.getString("raw_diff"));
        return jdbc.query(sql, statement -> statement.setLong(1, auditId), mapper).stream().findFirst();
    }

    private List<AuditRow> querySingleSource(SourceTemplate source, AuditFilter filter, CursorAnchor cursor, int limit) {
        StringBuilder sql = new StringBuilder("SELECT audit_id, ")
                .append(source.keyColumn()).append("::text AS entity_key, rev_type, rev_timestamp, modified_by, ip_address FROM ")
                .append(source.shadowTable()).append(" WHERE 1=1");
        List<Object> params = new ArrayList<>();

        if (filter.operation() != null) {
            sql.append(" AND rev_type = ?");
            params.add(filter.operation().name());
        }
        if (filter.actorRef() != null) {
            sql.append(" AND modified_by = ?");
            params.add(filter.actorRef());
        }
        if (filter.maskedIp() != null) {
            sql.append(" AND ip_address = ?");
            params.add(filter.maskedIp());
        }
        if (filter.from() != null) {
            sql.append(" AND rev_timestamp >= ?");
            params.add(filter.from().atStartOfDay().atOffset(ZoneOffset.UTC));
        }
        if (filter.to() != null) {
            sql.append(" AND rev_timestamp < ?");
            params.add(filter.to().plusDays(1).atStartOfDay().atOffset(ZoneOffset.UTC));
        }
        if (cursor != null) {
            OffsetDateTime anchorTs = cursor.occurredAt().atOffset(ZoneOffset.UTC);
            if (source.ordinal() == cursor.sourceOrdinal()) {
                sql.append(" AND (rev_timestamp, audit_id) < (?, ?)");
                params.add(anchorTs);
                params.add(cursor.auditId());
            } else if (source.ordinal() < cursor.sourceOrdinal()) {
                sql.append(" AND rev_timestamp <= ?");
                params.add(anchorTs);
            } else {
                sql.append(" AND rev_timestamp < ?");
                params.add(anchorTs);
            }
        }
        sql.append(" ORDER BY rev_timestamp DESC, audit_id DESC LIMIT ?");
        params.add(limit);

        RowMapper<AuditRow> mapper = (rs, rowNum) -> new AuditRow(
                source,
                rs.getLong("audit_id"),
                rs.getString("entity_key"),
                AuditOperation.fromValue(rs.getString("rev_type")),
                rs.getObject("rev_timestamp", OffsetDateTime.class).toInstant(),
                rs.getString("modified_by"),
                rs.getString("ip_address"));
        return jdbc.query(sql.toString(), statement -> {
            for (int i = 0; i < params.size(); i++) {
                statement.setObject(i + 1, params.get(i));
            }
        }, mapper);
    }

    public record AuditFilter(
            String module,
            String entityType,
            String actorRef,
            AuditOperation operation,
            LocalDate from,
            LocalDate to,
            String maskedIp
    ) {}

    public record CursorAnchor(int sourceOrdinal, Instant occurredAt, long auditId) {}

    public record AuditRow(
            SourceTemplate source,
            long auditId,
            String entityKey,
            AuditOperation operation,
            Instant occurredAt,
            String rawModifiedBy,
            String rawIpAddress
    ) {}

    public record AuditDetailRow(AuditRow summary, String rawDiff) {}

    public record PageResult(List<AuditRow> items, Optional<CursorAnchor> nextCursor) {}
}
