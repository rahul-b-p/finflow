package com.finflow.core.audit;

import com.finflow.core.audit.ModuleAuditCoverage.AuditedTable;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Central startup registry of module-declared shadow audit tables ({@code *_aud}).
 */
@Component
public class AuditCoverageRegistry {

    private final List<AuditedTable> allTables;
    private final Map<String, AuditedTable> byShadowTable;

    public AuditCoverageRegistry(List<ModuleAuditCoverage> contributions) {
        List<AuditedTable> tables = new ArrayList<>();
        Map<String, AuditedTable> index = new LinkedHashMap<>();
        for (ModuleAuditCoverage coverage : contributions) {
            String module = coverage.moduleName();
            if (module == null || module.isBlank()) {
                throw new IllegalStateException("ModuleAuditCoverage moduleName must not be blank");
            }
            List<AuditedTable> moduleTables = coverage.tables();
            if (moduleTables == null || moduleTables.isEmpty()) {
                throw new IllegalStateException("ModuleAuditCoverage for " + module + " must register at least one table");
            }
            for (AuditedTable table : moduleTables) {
                if (!module.equals(table.module())) {
                    throw new IllegalStateException("AuditedTable module mismatch: expected " + module + " but got " + table.module());
                }
                AuditedTable existing = index.putIfAbsent(table.shadowTable(), table);
                if (existing != null) {
                    throw new IllegalStateException("Duplicate shadow audit table registration: " + table.shadowTable());
                }
                tables.add(table);
            }
        }
        this.allTables = List.copyOf(tables);
        this.byShadowTable = Collections.unmodifiableMap(index);
    }

    public List<AuditedTable> allTables() {
        return allTables;
    }

    public Set<String> shadowTables() {
        return byShadowTable.keySet();
    }

    public List<AuditedTable> tablesForModule(String module) {
        return allTables.stream().filter(table -> table.module().equals(module)).toList();
    }

    public Optional<AuditedTable> findByShadowTable(String shadowTable) {
        return Optional.ofNullable(byShadowTable.get(shadowTable));
    }

    public boolean covers(String shadowTable) {
        return byShadowTable.containsKey(shadowTable);
    }
}
